[CmdletBinding()]
param(
    [string]$PlatformStackName = "finlogix-platform",
    [string]$EcrStackName = "finlogix-ecr",
    [string]$Region = "us-east-1",
    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Write-Utf8NoBomFile {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Content
    )
    $encoding = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $encoding)
}

function Invoke-AwsCli {
    param(
        [Parameter(Mandatory = $true)][string[]]$Arguments
    )
    $previousPref = $ErrorActionPreference
    try {
        $ErrorActionPreference = "Continue"
        $raw = & aws @Arguments 2>&1
        $exitCode = $LASTEXITCODE
        $text = ($raw | ForEach-Object { $_.ToString() }) -join [Environment]::NewLine
        return [pscustomobject]@{
            ExitCode = $exitCode
            Output   = $text.Trim()
        }
    }
    finally {
        $ErrorActionPreference = $previousPref
    }
}

function Get-StackStatus {
    param(
        [Parameter(Mandatory = $true)][string]$RegionName,
        [Parameter(Mandatory = $true)][string]$StackName
    )
    $res = Invoke-AwsCli -Arguments @(
        "cloudformation", "describe-stacks",
        "--region", $RegionName,
        "--stack-name", $StackName,
        "--query", "Stacks[0].StackStatus",
        "--output", "text"
    )
    if ($res.ExitCode -ne 0) {
        return "DOES_NOT_EXIST"
    }
    return $res.Output.Trim()
}

Write-Host "=== FinLogix Austral SpA - Limpieza Segura de Laboratorio ($Region) ===" -ForegroundColor Cyan

# 1. Validar identidad STS y asegurar que no es LabRole
Write-Host "[1/6] Validando identidad AWS STS..." -ForegroundColor Yellow
$stsRes = Invoke-AwsCli -Arguments @("sts", "get-caller-identity", "--region", $Region, "--output", "json")
if ($stsRes.ExitCode -ne 0) {
    throw "No hay credenciales AWS activas en $Region. Ejecuta .\scripts\sync_lab_creds.ps1. Detalle: $($stsRes.Output)"
}
$caller = $stsRes.Output | ConvertFrom-Json
$accountId = [string]$caller.Account
$callerArn = [string]$caller.Arn
Write-Host "  Cuenta: $accountId | ARN: $callerArn"

if ($callerArn -match ":assumed-role/LabRole/|:role/LabRole$") {
    throw "Identidad actual es LabRole ($callerArn). La politica DenyDeleteFromLabRole bloquea el borrado de S3; ejecuta este script con las credenciales de consola del Learner Lab (voclabs)."
}

if (-not $Force) {
    $confirm = Read-Host "Esta accion vaciara S3/ECR y eliminara los stacks '$PlatformStackName' y '$EcrStackName' en $Region. Continuar? (s/N)"
    if ($confirm -notin @("s", "S", "si", "SI", "y", "Y", "yes", "YES")) {
        Write-Host "Limpieza cancelada por el usuario." -ForegroundColor Yellow
        exit 0
    }
}

# 2. Resolver nombre del bucket y detener logging de CloudTrail
Write-Host "[2/6] Resolviendo recursos de auditoria y deteniendo CloudTrail..." -ForegroundColor Yellow
$bucketName = "finlogix-audit-logs-$accountId-$Region"
$trailName = "finlogix-audit-trail"

$platformStatus = Get-StackStatus -RegionName $Region -StackName $PlatformStackName
if ($platformStatus -ne "DOES_NOT_EXIST") {
    $stackRes = Invoke-AwsCli -Arguments @("cloudformation", "describe-stacks", "--region", $Region, "--stack-name", $PlatformStackName, "--output", "json")
    if ($stackRes.ExitCode -eq 0) {
        $stackObj = ($stackRes.Output | ConvertFrom-Json).Stacks[0]
        foreach ($o in $stackObj.Outputs) {
            if ($o.OutputKey -in @("S3BucketName", "AuditBucketName") -and -not [string]::IsNullOrWhiteSpace($o.OutputValue)) {
                $bucketName = [string]$o.OutputValue
            }
        }
    }

    $trailRes = Invoke-AwsCli -Arguments @(
        "cloudformation", "describe-stack-resource",
        "--region", $Region,
        "--stack-name", $PlatformStackName,
        "--logical-resource-id", "AuditTrail",
        "--query", "StackResourceDetail.PhysicalResourceId",
        "--output", "text"
    )
    if ($trailRes.ExitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($trailRes.Output) -and $trailRes.Output -ne "None") {
        $trailName = $trailRes.Output.Trim()
    }
}

$stopTrailRes = Invoke-AwsCli -Arguments @("cloudtrail", "stop-logging", "--region", $Region, "--name", $trailName)
if ($stopTrailRes.ExitCode -eq 0) {
    Write-Host "  CloudTrail '$trailName' detenido para evitar escrituras concurrentes en S3."
}
else {
    Write-Host "  CloudTrail '$trailName' no activo o ya eliminado (continuando)."
}

# 3. Vaciar todas las versiones y marcadores de eliminacion del bucket S3
Write-Host "[3/6] Vaciando bucket S3 '$bucketName' (versiones y delete markers)..." -ForegroundColor Yellow
$headBucketRes = Invoke-AwsCli -Arguments @("s3api", "head-bucket", "--bucket", $bucketName, "--region", $Region)
if ($headBucketRes.ExitCode -eq 0) {
    $totalDeleted = 0
    while ($true) {
        $listRes = Invoke-AwsCli -Arguments @("s3api", "list-object-versions", "--bucket", $bucketName, "--region", $Region, "--output", "json")
        if ($listRes.ExitCode -ne 0) {
            throw "Error listando versiones en bucket '$bucketName': $($listRes.Output)"
        }
        if ([string]::IsNullOrWhiteSpace($listRes.Output)) { break }

        $verData = $listRes.Output | ConvertFrom-Json
        $toDelete = New-Object System.Collections.Generic.List[object]

        if ($verData.PSObject.Properties["Versions"] -and $null -ne $verData.Versions) {
            foreach ($v in @($verData.Versions)) {
                if ($null -ne $v.Key -and $null -ne $v.VersionId) {
                    $toDelete.Add([ordered]@{ Key = [string]$v.Key; VersionId = [string]$v.VersionId })
                }
            }
        }
        if ($verData.PSObject.Properties["DeleteMarkers"] -and $null -ne $verData.DeleteMarkers) {
            foreach ($dm in @($verData.DeleteMarkers)) {
                if ($null -ne $dm.Key -and $null -ne $dm.VersionId) {
                    $toDelete.Add([ordered]@{ Key = [string]$dm.Key; VersionId = [string]$dm.VersionId })
                }
            }
        }

        if ($toDelete.Count -eq 0) {
            break
        }

        for ($offset = 0; $offset -lt $toDelete.Count; $offset += 1000) {
            $count = [Math]::Min(1000, $toDelete.Count - $offset)
            $batch = @($toDelete.GetRange($offset, $count))
            $payload = [ordered]@{
                Objects = $batch
                Quiet   = $true
            } | ConvertTo-Json -Depth 5

            $tempDeletePath = Join-Path ([System.IO.Path]::GetTempPath()) ("finlogix-s3-del-{0}.json" -f ([guid]::NewGuid().ToString("N")))
            try {
                Write-Utf8NoBomFile -Path $tempDeletePath -Content $payload
                $delRes = Invoke-AwsCli -Arguments @(
                    "s3api", "delete-objects",
                    "--bucket", $bucketName,
                    "--delete", "file://$tempDeletePath",
                    "--region", $Region
                )
                if ($delRes.ExitCode -ne 0) {
                    throw "Error eliminando objetos en '$bucketName': $($delRes.Output)"
                }
                $totalDeleted += $batch.Count
            }
            finally {
                Remove-Item -Path $tempDeletePath -Force -ErrorAction SilentlyContinue
            }
        }
    }
    Write-Host "  Bucket '$bucketName' vaciado ($totalDeleted versiones/marcadores eliminados)." -ForegroundColor Green
}
else {
    Write-Host "  Bucket '$bucketName' no existe o ya fue eliminado."
}

# 4. Purgar imagenes (incluidas sin etiqueta) y forzar borrado de repositorios ECR
Write-Host "[4/6] Eliminando imagenes y repositorios ECR (logix-frontend, logix-backend)..." -ForegroundColor Yellow
foreach ($repo in @("logix-frontend", "logix-backend")) {
    $descRepo = Invoke-AwsCli -Arguments @("ecr", "describe-repositories", "--repository-names", $repo, "--region", $Region)
    if ($descRepo.ExitCode -ne 0) {
        Write-Host "  Repositorio ECR '$repo' no existe (omitiendo)."
        continue
    }

    $listImg = Invoke-AwsCli -Arguments @("ecr", "list-images", "--repository-name", $repo, "--region", $Region, "--query", "imageIds", "--output", "json")
    if ($listImg.ExitCode -ne 0) {
        throw "Error listando imagenes en ECR '$repo': $($listImg.Output)"
    }

    $rawIds = @($listImg.Output | ConvertFrom-Json)
    $imageIds = New-Object System.Collections.Generic.List[object]
    $seenDigests = New-Object System.Collections.Generic.HashSet[string]
    foreach ($img in $rawIds) {
        if ($null -eq $img) { continue }
        if ($img.PSObject.Properties["imageDigest"] -and -not [string]::IsNullOrWhiteSpace($img.imageDigest)) {
            $digest = [string]$img.imageDigest
            if ($seenDigests.Add($digest)) {
                $imageIds.Add([ordered]@{ imageDigest = $digest })
            }
        }
        elseif ($img.PSObject.Properties["imageTag"] -and -not [string]::IsNullOrWhiteSpace($img.imageTag)) {
            $imageIds.Add([ordered]@{ imageTag = [string]$img.imageTag })
        }
    }

    if ($imageIds.Count -gt 0) {
        for ($offset = 0; $offset -lt $imageIds.Count; $offset += 100) {
            $count = [Math]::Min(100, $imageIds.Count - $offset)
            $batch = @($imageIds.GetRange($offset, $count))
            $batchJson = ConvertTo-Json -InputObject @($batch) -Depth 5
            $tempEcrPath = Join-Path ([System.IO.Path]::GetTempPath()) ("finlogix-ecr-del-{0}.json" -f ([guid]::NewGuid().ToString("N")))
            try {
                Write-Utf8NoBomFile -Path $tempEcrPath -Content $batchJson
                $delImg = Invoke-AwsCli -Arguments @(
                    "ecr", "batch-delete-image",
                    "--repository-name", $repo,
                    "--image-ids", "file://$tempEcrPath",
                    "--region", $Region,
                    "--output", "json"
                )
                if ($delImg.ExitCode -ne 0) {
                    Write-Host "  Advertencia al purgar digest en '$repo': $($delImg.Output)" -ForegroundColor Yellow
                }
            }
            finally {
                Remove-Item -Path $tempEcrPath -Force -ErrorAction SilentlyContinue
            }
        }
    }

    $forceDelRepo = Invoke-AwsCli -Arguments @("ecr", "delete-repository", "--repository-name", $repo, "--force", "--region", $Region, "--output", "json")
    if ($forceDelRepo.ExitCode -ne 0) {
        throw "Error forzando borrado del repositorio ECR '$repo': $($forceDelRepo.Output)"
    }
    Write-Host "  Repositorio ECR '$repo' eliminado con --force ($($imageIds.Count) digests purgados)." -ForegroundColor Green
}

# 5. Eliminar stack finlogix-platform y esperar stack-delete-complete
Write-Host "[5/6] Eliminando stack '$PlatformStackName'..." -ForegroundColor Yellow
$platformStatus = Get-StackStatus -RegionName $Region -StackName $PlatformStackName
if ($platformStatus -ne "DOES_NOT_EXIST") {
    $delPlat = Invoke-AwsCli -Arguments @("cloudformation", "delete-stack", "--region", $Region, "--stack-name", $PlatformStackName)
    if ($delPlat.ExitCode -ne 0) {
        throw "Error iniciando delete-stack para '$PlatformStackName': $($delPlat.Output)"
    }
    Write-Host "  Esperando stack-delete-complete para '$PlatformStackName' (puede tardar varios minutos por ALB/EC2)..."
    $waitPlat = Invoke-AwsCli -Arguments @("cloudformation", "wait", "stack-delete-complete", "--region", $Region, "--stack-name", $PlatformStackName)
    if ($waitPlat.ExitCode -ne 0) {
        throw "Error esperando stack-delete-complete de '$PlatformStackName': $($waitPlat.Output)"
    }
    Write-Host "  Stack '$PlatformStackName' eliminado completamente." -ForegroundColor Green
}
else {
    Write-Host "  Stack '$PlatformStackName' no existe."
}

# 6. Eliminar stack finlogix-ecr y esperar stack-delete-complete
Write-Host "[6/6] Eliminando stack '$EcrStackName'..." -ForegroundColor Yellow
$ecrStatus = Get-StackStatus -RegionName $Region -StackName $EcrStackName
if ($ecrStatus -ne "DOES_NOT_EXIST") {
    $delEcr = Invoke-AwsCli -Arguments @("cloudformation", "delete-stack", "--region", $Region, "--stack-name", $EcrStackName)
    if ($delEcr.ExitCode -ne 0) {
        throw "Error iniciando delete-stack para '$EcrStackName': $($delEcr.Output)"
    }
    Write-Host "  Esperando stack-delete-complete para '$EcrStackName'..."
    $waitEcr = Invoke-AwsCli -Arguments @("cloudformation", "wait", "stack-delete-complete", "--region", $Region, "--stack-name", $EcrStackName)
    if ($waitEcr.ExitCode -ne 0) {
        throw "Error esperando stack-delete-complete de '$EcrStackName': $($waitEcr.Output)"
    }
    Write-Host "  Stack '$EcrStackName' eliminado completamente." -ForegroundColor Green
}
else {
    Write-Host "  Stack '$EcrStackName' no existe."
}

$finalPlatform = Get-StackStatus -RegionName $Region -StackName $PlatformStackName
$finalEcr = Get-StackStatus -RegionName $Region -StackName $EcrStackName
Write-Host "`nResumen final:" -ForegroundColor Cyan
Write-Host "  $PlatformStackName : $finalPlatform"
Write-Host "  $EcrStackName      : $finalEcr"
Write-Host "Entorno limpio (gasto en `$0)." -ForegroundColor Green
