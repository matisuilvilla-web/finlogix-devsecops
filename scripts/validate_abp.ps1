[CmdletBinding()]
param(
    [string]$StackName = "finlogix-platform",
    [string]$Region = "us-east-1",
    [string]$EvidenceDir = (Join-Path (Split-Path -Parent $PSScriptRoot) "docs\evidencias"),
    [ValidateSet("All", "2", "3", "4")]
    [string]$OnlyTest = "All",
    [int]$PreFailoverRequests = 10,
    [int]$FailoverRequests = 25,
    [int]$FailoverIntervalSeconds = 2,
    [int]$DirectTimeoutSeconds = 4,
    [int]$CloudTrailWaitSeconds = 15
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Write-Utf8NoBomFile {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Content
    )
    $parent = Split-Path -Parent $Path
    if ($parent -and -not (Test-Path $parent)) {
        [void](New-Item -ItemType Directory -Path $parent -Force)
    }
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

function Get-SafeProperty {
    param(
        [Parameter(Mandatory = $false)]$Object,
        [Parameter(Mandatory = $true)][string]$Name,
        [string]$Default = "N/A"
    )
    if ($null -eq $Object) {
        return $Default
    }
    $prop = $Object.PSObject.Properties[$Name]
    if ($null -eq $prop -or $null -eq $prop.Value -or [string]::IsNullOrWhiteSpace([string]$prop.Value)) {
        return $Default
    }
    return [string]$prop.Value
}

function Invoke-HealthProbe {
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [int]$TimeoutSec = 5
    )
    $ts = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    try {
        $resp = Invoke-WebRequest -Uri $Url -Method Get -TimeoutSec $TimeoutSec -UseBasicParsing -ErrorAction Stop
        $statusCode = [int]$resp.StatusCode
        $body = [string]$resp.Content
        $az = "N/A"
        $nodeHost = "N/A"
        try {
            $json = $body | ConvertFrom-Json
            $az = Get-SafeProperty -Object $json -Name "availability_zone" -Default "N/A"
            $nodeHost = Get-SafeProperty -Object $json -Name "hostname" -Default "N/A"
        }
        catch {
            # Respuesta no JSON (ej. HTML de frontend)
        }
        return [pscustomobject]@{
            Timestamp        = $ts
            StatusCode       = $statusCode
            AvailabilityZone = $az
            Hostname         = $nodeHost
            RawBody          = $body
            Error            = $null
        }
    }
    catch {
        $errStatus = 0
        $respProp = $_.Exception.PSObject.Properties["Response"]
        if ($null -ne $respProp -and $null -ne $respProp.Value) {
            $scProp = $respProp.Value.PSObject.Properties["StatusCode"]
            if ($null -ne $scProp -and $null -ne $scProp.Value) {
                $errStatus = [int]$scProp.Value
            }
        }
        return [pscustomobject]@{
            Timestamp        = $ts
            StatusCode       = $errStatus
            AvailabilityZone = "ERROR"
            Hostname         = "ERROR"
            RawBody          = ""
            Error            = $_.Exception.Message
        }
    }
}

function Test-TcpPortTimeout {
    param(
        [Parameter(Mandatory = $true)][string]$TargetHost,
        [Parameter(Mandatory = $true)][int]$Port,
        [int]$TimeoutMs = 4000
    )
    $client = New-Object System.Net.Sockets.TcpClient
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $asyncResult = $client.BeginConnect($TargetHost, $Port, $null, $null)
        $completed = $asyncResult.AsyncWaitHandle.WaitOne($TimeoutMs, $false)
        $sw.Stop()
        if (-not $completed) {
            return [pscustomobject]@{
                Connected = $false
                Status    = "TIMEOUT"
                ElapsedMs = $sw.ElapsedMilliseconds
                Detail    = "Sin respuesta TCP tras $($TimeoutMs)ms (bloqueado por Security Group)"
            }
        }
        $client.EndConnect($asyncResult)
        return [pscustomobject]@{
            Connected = $true
            Status    = "OPEN"
            ElapsedMs = $sw.ElapsedMilliseconds
            Detail    = "Conexion TCP establecida inesperadamente"
        }
    }
    catch {
        $sw.Stop()
        return [pscustomobject]@{
            Connected = $false
            Status    = "BLOCKED_OR_REFUSED"
            ElapsedMs = $sw.ElapsedMilliseconds
            Detail    = $_.Exception.Message
        }
    }
    finally {
        $client.Close()
        $client.Dispose()
    }
}

function Wait-TargetGroupsHealthy {
    param(
        [Parameter(Mandatory = $true)][string]$RegionName,
        [Parameter(Mandatory = $true)][string[]]$TargetGroupArns,
        [Parameter(Mandatory = $true)][string[]]$InstanceIds,
        [int]$MaxAttempts = 30,
        [int]$DelaySeconds = 10
    )
    for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
        $allHealthy = $true
        $summaryParts = New-Object System.Collections.Generic.List[string]

        foreach ($tgArn in $TargetGroupArns) {
            if ([string]::IsNullOrWhiteSpace($tgArn)) { continue }
            $res = Invoke-AwsCli -Arguments @("elbv2", "describe-target-health", "--region", $RegionName, "--target-group-arn", $tgArn, "--output", "json")
            if ($res.ExitCode -ne 0) {
                $allHealthy = $false
                $summaryParts.Add("${tgArn}:ERROR")
                continue
            }
            $data = $res.Output | ConvertFrom-Json
            foreach ($id in $InstanceIds) {
                $match = $data.TargetHealthDescriptions | Where-Object { $_.Target.Id -eq $id } | Select-Object -First 1
                $state = if ($match) { Get-SafeProperty -Object $match.TargetHealth -Name "State" -Default "missing" } else { "missing" }
                $summaryParts.Add("$id=$state")
                if ($state -ne "healthy") {
                    $allHealthy = $false
                }
            }
        }

        Write-Host ("  [TargetHealth {0}/{1}] {2}" -f $attempt, $MaxAttempts, ($summaryParts -join ", "))
        if ($allHealthy) {
            return $true
        }
        if ($attempt -lt $MaxAttempts) {
            Start-Sleep -Seconds $DelaySeconds
        }
    }
    return $false
}

function Extract-Section {
    param(
        [Parameter(Mandatory = $true)][string]$Text,
        [Parameter(Mandatory = $true)][string]$Marker
    )
    $startTag = "===BEGIN_${Marker}==="
    $endTag = "===END_${Marker}==="
    $startIdx = $Text.IndexOf($startTag)
    $endIdx = $Text.IndexOf($endTag)
    if ($startIdx -lt 0 -or $endIdx -lt 0 -or $endIdx -le $startIdx) {
        return [pscustomobject]@{
            ExitCode = -1
            RawText  = ""
        }
    }
    $inner = $Text.Substring($startIdx + $startTag.Length, $endIdx - ($startIdx + $startTag.Length)).Trim()
    $exitCode = -1
    if ($inner -match "(?m)^EXIT_CODE=(\d+)\s*$") {
        $exitCode = [int]$Matches[1]
        $inner = ($inner -replace "(?m)^EXIT_CODE=\d+\r?\n?", "").Trim()
    }
    return [pscustomobject]@{
        ExitCode = $exitCode
        RawText  = $inner
    }
}

Write-Host "=== FinLogix Austral SpA - Bateria de Validacion Paso 5 ===" -ForegroundColor Cyan

if (-not (Test-Path $EvidenceDir)) {
    [void](New-Item -ItemType Directory -Path $EvidenceDir -Force)
}

Write-Host "[0/4] Validando sesion AWS STS en $Region..." -ForegroundColor Yellow
$stsRes = Invoke-AwsCli -Arguments @("sts", "get-caller-identity", "--region", $Region, "--output", "json")
if ($stsRes.ExitCode -ne 0) {
    throw "Fallo aws sts get-caller-identity. Ejecuta .\scripts\sync_lab_creds.ps1 o renueva credenciales del Learner Lab. Detalle: $($stsRes.Output)"
}
$caller = $stsRes.Output | ConvertFrom-Json
Write-Host "  Cuenta: $($caller.Account) | Identidad: $($caller.Arn)"

Write-Host "[0/4] Leyendo Outputs del stack '$StackName'..." -ForegroundColor Yellow
$stackRes = Invoke-AwsCli -Arguments @("cloudformation", "describe-stacks", "--region", $Region, "--stack-name", $StackName, "--output", "json")
if ($stackRes.ExitCode -ne 0) {
    throw "No se pudo describir el stack '$StackName' en $Region. Detalle: $($stackRes.Output)"
}
$stackObj = ($stackRes.Output | ConvertFrom-Json).Stacks[0]
$outputs = @{}
foreach ($o in $stackObj.Outputs) {
    $outputs[$o.OutputKey] = [string]$o.OutputValue
}

$ALBDNSName        = $outputs["ALBDNSName"]
$InstanceAZ1Id     = $outputs["InstanceAZ1Id"]
$InstanceAZ2Id     = $outputs["InstanceAZ2Id"]
$InstanceAZ1PublicIp = $outputs["InstanceAZ1PublicIp"]
$InstanceAZ2PublicIp = $outputs["InstanceAZ2PublicIp"]
$AuditBucketName   = if ($outputs.ContainsKey("S3BucketName")) { $outputs["S3BucketName"] } elseif ($outputs.ContainsKey("AuditBucketName")) { $outputs["AuditBucketName"] } else { "" }
$SecretArn         = $outputs["SecretArn"]

$CloudTrailName = ""
if ($outputs.ContainsKey("CloudTrailName") -and -not [string]::IsNullOrWhiteSpace($outputs["CloudTrailName"])) {
    $CloudTrailName = $outputs["CloudTrailName"]
}
else {
    $trailRes = Invoke-AwsCli -Arguments @(
        "cloudformation", "describe-stack-resource",
        "--region", $Region,
        "--stack-name", $StackName,
        "--logical-resource-id", "AuditTrail",
        "--query", "StackResourceDetail.PhysicalResourceId",
        "--output", "text"
    )
    if ($trailRes.ExitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($trailRes.Output) -and $trailRes.Output -ne "None") {
        $CloudTrailName = $trailRes.Output.Trim()
    }
    else {
        $CloudTrailName = "finlogix-audit-trail"
    }
}

$resourcesRes = Invoke-AwsCli -Arguments @("cloudformation", "describe-stack-resources", "--region", $Region, "--stack-name", $StackName, "--output", "json")
$FrontendTgArn = ""
$BackendTgArn = ""
if ($resourcesRes.ExitCode -eq 0) {
    $stackResources = ($resourcesRes.Output | ConvertFrom-Json).StackResources
    $feRes = $stackResources | Where-Object { $_.LogicalResourceId -eq "FrontendTargetGroup" } | Select-Object -First 1
    $beRes = $stackResources | Where-Object { $_.LogicalResourceId -eq "BackendTargetGroup" } | Select-Object -First 1
    if ($feRes) { $FrontendTgArn = [string]$feRes.PhysicalResourceId }
    if ($beRes) { $BackendTgArn = [string]$beRes.PhysicalResourceId }
}

foreach ($required in @(
    @{ Name = "ALBDNSName"; Value = $ALBDNSName },
    @{ Name = "InstanceAZ1Id"; Value = $InstanceAZ1Id },
    @{ Name = "InstanceAZ2Id"; Value = $InstanceAZ2Id },
    @{ Name = "InstanceAZ1PublicIp"; Value = $InstanceAZ1PublicIp },
    @{ Name = "InstanceAZ2PublicIp"; Value = $InstanceAZ2PublicIp },
    @{ Name = "S3BucketName/AuditBucketName"; Value = $AuditBucketName },
    @{ Name = "SecretArn"; Value = $SecretArn }
)) {
    if ([string]::IsNullOrWhiteSpace($required.Value)) {
        throw "Output requerido '$($required.Name)' no encontrado en el stack '$StackName'."
    }
}

Write-Host "  ALBDNSName        : $ALBDNSName"
Write-Host "  InstanceAZ1Id     : $InstanceAZ1Id (PublicIp output: $InstanceAZ1PublicIp)"
Write-Host "  InstanceAZ2Id     : $InstanceAZ2Id (PublicIp output: $InstanceAZ2PublicIp)"
Write-Host "  AuditBucketName   : $AuditBucketName"
Write-Host "  SecretArn         : $SecretArn"
Write-Host "  CloudTrailName    : $CloudTrailName"

# =============================================================================
# PRUEBA 2: ALTA DISPONIBILIDAD (FAILOVER MULTI-AZ)
# =============================================================================
if ($OnlyTest -in @("All", "2")) {
    Write-Host "`n[1/4] Ejecutando Prueba 2 - Alta Disponibilidad (Failover Multi-AZ)..." -ForegroundColor Yellow
    $healthUrl = "http://$ALBDNSName/health"
    $lines2 = New-Object System.Collections.Generic.List[string]
    $lines2.Add("================================================================================")
    $lines2.Add("FINLOGIX AUSTRAL SPA - PRUEBA 2: ALTA DISPONIBILIDAD (FAILOVER MULTI-AZ)")
    $lines2.Add("================================================================================")
    $lines2.Add("Fecha UTC           : $((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))")
    $lines2.Add("Stack               : $StackName ($Region)")
    $lines2.Add("ALB Health URL      : $healthUrl")
    $lines2.Add("Instancia AZ1       : $InstanceAZ1Id")
    $lines2.Add("Instancia AZ2       : $InstanceAZ2Id")
    $lines2.Add("")

    $lines2.Add("--- FASE 2.1: LINEA BASE PRE-FALLA ($PreFailoverRequests peticiones) ---")
    $preAzCounts = @{}
    for ($i = 1; $i -le $PreFailoverRequests; $i++) {
        $probe = Invoke-HealthProbe -Url $healthUrl -TimeoutSec 5
        if (-not $preAzCounts.ContainsKey($probe.AvailabilityZone)) { $preAzCounts[$probe.AvailabilityZone] = 0 }
        $preAzCounts[$probe.AvailabilityZone]++
        $line = ("[{0:D2}/{1:D2}] {2} | HTTP {3} | AZ={4} | Host={5}" -f $i, $PreFailoverRequests, $probe.Timestamp, $probe.StatusCode, $probe.AvailabilityZone, $probe.Hostname)
        if ($probe.Error) { $line += " | Err=$($probe.Error)" }
        $lines2.Add($line)
        Write-Host "  $line"
        Start-Sleep -Milliseconds 300
    }
    $lines2.Add("Resumen Pre-Falla por AZ: $(($preAzCounts.GetEnumerator() | Sort-Object Name | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ', ')")
    $lines2.Add("")

    $stoppedAZ1 = $false
    $failoverAzCounts = @{}
    $failover200Count = 0

    try {
        Write-Host "  Deteniendo forzosamente $InstanceAZ1Id..." -ForegroundColor DarkYellow
        $stopRes = Invoke-AwsCli -Arguments @("ec2", "stop-instances", "--region", $Region, "--instance-ids", $InstanceAZ1Id, "--output", "json")
        if ($stopRes.ExitCode -ne 0) {
            throw "No se pudo detener $InstanceAZ1Id : $($stopRes.Output)"
        }
        $stoppedAZ1 = $true

        $lines2.Add("--- FASE 2.2: FAILOVER CON INSTANCE AZ1 DETENIDA ($FailoverRequests peticiones cada ${FailoverIntervalSeconds}s) ---")
        $lines2.Add("Accion ejecutada: aws ec2 stop-instances --instance-ids $InstanceAZ1Id")

        for ($i = 1; $i -le $FailoverRequests; $i++) {
            $probe = Invoke-HealthProbe -Url $healthUrl -TimeoutSec 5
            if ($probe.StatusCode -eq 200) { $failover200Count++ }
            if (-not $failoverAzCounts.ContainsKey($probe.AvailabilityZone)) { $failoverAzCounts[$probe.AvailabilityZone] = 0 }
            $failoverAzCounts[$probe.AvailabilityZone]++
            $line = ("[{0:D2}/{1:D2}] {2} | HTTP {3} | AZ={4} | Host={5}" -f $i, $FailoverRequests, $probe.Timestamp, $probe.StatusCode, $probe.AvailabilityZone, $probe.Hostname)
            if ($probe.Error) { $line += " | Err=$($probe.Error)" }
            $lines2.Add($line)
            Write-Host "  $line"
            if ($i -lt $FailoverRequests) {
                Start-Sleep -Seconds $FailoverIntervalSeconds
            }
        }

        if (-not [string]::IsNullOrWhiteSpace($BackendTgArn)) {
            $tgFailRes = Invoke-AwsCli -Arguments @("elbv2", "describe-target-health", "--region", $Region, "--target-group-arn", $BackendTgArn, "--output", "json")
            if ($tgFailRes.ExitCode -eq 0) {
                $lines2.Add("")
                $lines2.Add("Estado BackendTargetGroup durante failover:")
                $tgFailData = $tgFailRes.Output | ConvertFrom-Json
                foreach ($desc in @($tgFailData.TargetHealthDescriptions)) {
                    $thState  = Get-SafeProperty -Object $desc.TargetHealth -Name "State" -Default "unknown"
                    $thReason = Get-SafeProperty -Object $desc.TargetHealth -Name "Reason" -Default "N/A"
                    $thDesc   = Get-SafeProperty -Object $desc.TargetHealth -Name "Description" -Default "N/A"
                    $lines2.Add("  - Target=$($desc.Target.Id):$($desc.Target.Port) | State=$thState | Reason=$thReason | Description=$thDesc")
                }
            }
        }

        $lines2.Add("")
        $lines2.Add("Resumen Failover: HTTP 200 = $failover200Count/$FailoverRequests | Conteo AZ: $(($failoverAzCounts.GetEnumerator() | Sort-Object Name | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ', ')")
        $lines2.Add("")
    }
    finally {
        if ($stoppedAZ1) {
            Write-Host "  Esperando estado 'stopped' en $InstanceAZ1Id antes de reiniciar..." -ForegroundColor Yellow
            $waitStop = Invoke-AwsCli -Arguments @("ec2", "wait", "instance-stopped", "--region", $Region, "--instance-ids", $InstanceAZ1Id)
            Write-Host "  Reiniciando $InstanceAZ1Id..." -ForegroundColor Yellow
            $startRes = Invoke-AwsCli -Arguments @("ec2", "start-instances", "--region", $Region, "--instance-ids", $InstanceAZ1Id, "--output", "json")
            if ($startRes.ExitCode -ne 0) {
                $lines2.Add("ADVERTENCIA: Fallo al reiniciar $InstanceAZ1Id : $($startRes.Output)")
            }
            else {
                [void](Invoke-AwsCli -Arguments @("ec2", "wait", "instance-running", "--region", $Region, "--instance-ids", $InstanceAZ1Id))
                Write-Host "  Esperando que ambos targets vuelvan a 'healthy' en el ALB..." -ForegroundColor Yellow
                $recovered = Wait-TargetGroupsHealthy -RegionName $Region -TargetGroupArns @($FrontendTgArn, $BackendTgArn) -InstanceIds @($InstanceAZ1Id, $InstanceAZ2Id) -MaxAttempts 30 -DelaySeconds 10
                $lines2.Add("--- FASE 2.3: RECUPERACION ---")
                $lines2.Add("Instancia $InstanceAZ1Id reiniciada. Targets healthy en ambos Target Groups: $recovered")

                $postAzCounts = @{}
                for ($j = 1; $j -le 6; $j++) {
                    $probe = Invoke-HealthProbe -Url $healthUrl -TimeoutSec 5
                    if (-not $postAzCounts.ContainsKey($probe.AvailabilityZone)) { $postAzCounts[$probe.AvailabilityZone] = 0 }
                    $postAzCounts[$probe.AvailabilityZone]++
                    $lines2.Add(("[POST {0:D2}/06] {1} | HTTP {2} | AZ={3} | Host={4}" -f $j, $probe.Timestamp, $probe.StatusCode, $probe.AvailabilityZone, $probe.Hostname))
                    Start-Sleep -Milliseconds 300
                }
                $lines2.Add("Resumen Post-Recuperacion por AZ: $(($postAzCounts.GetEnumerator() | Sort-Object Name | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ', ')")
            }
        }
    }

    $p2Path = Join-Path $EvidenceDir "prueba2_failover.txt"
    Write-Utf8NoBomFile -Path $p2Path -Content ($lines2 -join [Environment]::NewLine)
    Write-Host "  Evidencia guardada en: $p2Path" -ForegroundColor Green
}

# =============================================================================
# PRUEBA 3: CONTROL DE ACCESO Y SEGMENTACION (3A RED + 3B IAM/S3)
# =============================================================================
if ($OnlyTest -in @("All", "3")) {
    Write-Host "`n[2/4] Ejecutando Prueba 3A - Segmentacion de Red (SC-7)..." -ForegroundColor Yellow
    $liveIpRes = Invoke-AwsCli -Arguments @(
        "ec2", "describe-instances",
        "--region", $Region,
        "--instance-ids", $InstanceAZ1Id,
        "--query", "Reservations[0].Instances[0].PublicIpAddress",
        "--output", "text"
    )
    $liveAZ1Ip = if ($liveIpRes.ExitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($liveIpRes.Output) -and $liveIpRes.Output -ne "None") {
        $liveIpRes.Output.Trim()
    }
    else {
        $InstanceAZ1PublicIp
    }

    $lines3a = New-Object System.Collections.Generic.List[string]
    $lines3a.Add("================================================================================")
    $lines3a.Add("FINLOGIX AUSTRAL SPA - PRUEBA 3A: SEGMENTACION DE RED (NIST SC-7)")
    $lines3a.Add("================================================================================")
    $lines3a.Add("Fecha UTC                  : $((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))")
    $lines3a.Add("InstanceAZ1Id              : $InstanceAZ1Id")
    $lines3a.Add("IP Publica Output Stack    : $InstanceAZ1PublicIp")
    $lines3a.Add("IP Publica Viva Actual     : $liveAZ1Ip")
    $lines3a.Add("Timeout por intento        : ${DirectTimeoutSeconds}s")
    $lines3a.Add("")

    $timeoutMs = $DirectTimeoutSeconds * 1000
    $directTargets = @(
        @{ Label = "Frontend Directo (TCP/HTTP 8080)"; Port = 8080; Url = "http://${liveAZ1Ip}:8080/" },
        @{ Label = "Backend Directo (TCP/HTTP 8000)";  Port = 8000; Url = "http://${liveAZ1Ip}:8000/health" },
        @{ Label = "SSH Administrativo (TCP 22)";      Port = 22;   Url = $null }
    )

    foreach ($t in $directTargets) {
        $tcp = Test-TcpPortTimeout -TargetHost $liveAZ1Ip -Port $t.Port -TimeoutMs $timeoutMs
        $lines3a.Add("[$($t.Label)]")
        $lines3a.Add("  Destino TCP : ${liveAZ1Ip}:$($t.Port)")
        $lines3a.Add("  Resultado   : $($tcp.Status) | Connected=$($tcp.Connected) | Tiempo=$($tcp.ElapsedMs)ms")
        $lines3a.Add("  Detalle TCP : $($tcp.Detail)")

        if ($t.Url) {
            $http = Invoke-HealthProbe -Url $t.Url -TimeoutSec $DirectTimeoutSeconds
            $lines3a.Add("  Destino HTTP: $($t.Url)")
            $lines3a.Add("  HTTP Status : $($http.StatusCode) | Error=$($http.Error)")
        }
        $lines3a.Add("")
    }

    $albCtrl = Invoke-HealthProbe -Url "http://$ALBDNSName/health" -TimeoutSec 5
    $lines3a.Add("[Control Positivo via ALB (ALBSecurityGroup -> ComputeSecurityGroup)]")
    $lines3a.Add("  URL         : http://$ALBDNSName/health")
    $lines3a.Add("  HTTP Status : $($albCtrl.StatusCode) | AZ=$($albCtrl.AvailabilityZone) | Host=$($albCtrl.Hostname)")

    $p3aPath = Join-Path $EvidenceDir "prueba3a_red.txt"
    Write-Utf8NoBomFile -Path $p3aPath -Content ($lines3a -join [Environment]::NewLine)
    Write-Host "  Evidencia guardada en: $p3aPath" -ForegroundColor Green

    Write-Host "`n[3/4] Ejecutando Prueba 3B - Minimo Privilegio IAM/S3 (AC-6)..." -ForegroundColor Yellow
    $ssmOnline = $false
    for ($attempt = 1; $attempt -le 18; $attempt++) {
        $pingRes = Invoke-AwsCli -Arguments @(
            "ssm", "describe-instance-information",
            "--region", $Region,
            "--filters", "Key=InstanceIds,Values=$InstanceAZ2Id",
            "--query", "InstanceInformationList[0].PingStatus",
            "--output", "text"
        )
        if ($pingRes.ExitCode -eq 0 -and $pingRes.Output.Trim() -eq "Online") {
            $ssmOnline = $true
            break
        }
        Write-Host "  Esperando agente SSM Online en $InstanceAZ2Id ($attempt/18)..."
        Start-Sleep -Seconds 10
    }
    if (-not $ssmOnline) {
        throw "La instancia $InstanceAZ2Id no reporto PingStatus=Online en SSM."
    }

    $remoteCommands = @(
        "export AWS_DEFAULT_REGION=$Region",
        "echo '===BEGIN_CALLER_IDENTITY==='",
        "aws sts get-caller-identity --region $Region --output json 2>&1; echo EXIT_CODE=`$?",
        "echo '===END_CALLER_IDENTITY==='",
        "echo '===BEGIN_IAM_CREATE_USER==='",
        "aws iam create-user --user-name finlogix-intrusion-test --region $Region 2>&1; echo EXIT_CODE=`$?",
        "echo '===END_IAM_CREATE_USER==='",
        "echo '===BEGIN_S3_DELETE_BUCKET==='",
        "aws s3api delete-bucket --bucket $AuditBucketName --region $Region 2>&1; echo EXIT_CODE=`$?",
        "echo '===END_S3_DELETE_BUCKET==='",
        "echo '===BEGIN_S3_DELETE_OBJECT==='",
        "aws s3api delete-object --bucket $AuditBucketName --key test-fail.txt --region $Region 2>&1; echo EXIT_CODE=`$?",
        "echo '===END_S3_DELETE_OBJECT==='",
        "echo '===BEGIN_S3_PUT_INSECURE_HTTP==='",
        "aws s3api put-object --bucket $AuditBucketName --key test-fail.txt --body /etc/hostname --endpoint-url http://s3.$Region.amazonaws.com --cli-connect-timeout 5 --cli-read-timeout 5 --region $Region 2>&1; echo EXIT_CODE=`$?",
        "echo '===END_S3_PUT_INSECURE_HTTP==='"
    )

    $tempParamsPath = Join-Path ([System.IO.Path]::GetTempPath()) ("finlogix-ssm-{0}.json" -f ([guid]::NewGuid().ToString("N")))
    $tempLocalBodyPath = Join-Path ([System.IO.Path]::GetTempPath()) ("finlogix-http-test-{0}.txt" -f ([guid]::NewGuid().ToString("N")))
    $ssmCommandId = ""
    $ssmStatus = "Unknown"
    $ssmStdout = ""
    $ssmStderr = ""

    try {
        $paramsJson = @{ commands = $remoteCommands } | ConvertTo-Json -Depth 5
        Write-Utf8NoBomFile -Path $tempParamsPath -Content $paramsJson

        $sendRes = Invoke-AwsCli -Arguments @(
            "ssm", "send-command",
            "--region", $Region,
            "--document-name", "AWS-RunShellScript",
            "--instance-ids", $InstanceAZ2Id,
            "--comment", "FinLogix Prueba 3B IAM y S3 AC-6",
            "--parameters", "file://$tempParamsPath",
            "--query", "Command.CommandId",
            "--output", "text"
        )
        if ($sendRes.ExitCode -ne 0) {
            throw "Fallo aws ssm send-command en $InstanceAZ2Id : $($sendRes.Output)"
        }
        $ssmCommandId = $sendRes.Output.Trim()
        Write-Host "  SSM CommandId=$ssmCommandId enviado a $InstanceAZ2Id"

        for ($poll = 1; $poll -le 30; $poll++) {
            $invRes = Invoke-AwsCli -Arguments @(
                "ssm", "get-command-invocation",
                "--region", $Region,
                "--command-id", $ssmCommandId,
                "--instance-id", $InstanceAZ2Id,
                "--output", "json"
            )
            if ($invRes.ExitCode -eq 0) {
                $invObj = $invRes.Output | ConvertFrom-Json
                $ssmStatus = [string]$invObj.Status
                if ($ssmStatus -in @("Success", "Failed", "Cancelled", "TimedOut")) {
                    $ssmStdout = Get-SafeProperty -Object $invObj -Name "StandardOutputContent" -Default ""
                    $ssmStderr = Get-SafeProperty -Object $invObj -Name "StandardErrorContent" -Default ""
                    break
                }
            }
            Start-Sleep -Seconds 4
        }

        Write-Utf8NoBomFile -Path $tempLocalBodyPath -Content "finlogix-deny-insecure-transport-test"
        $localHttpRes = Invoke-AwsCli -Arguments @(
            "s3api", "put-object",
            "--bucket", $AuditBucketName,
            "--key", "test-fail-http.txt",
            "--body", $tempLocalBodyPath,
            "--endpoint-url", "http://s3.$Region.amazonaws.com",
            "--cli-connect-timeout", "5",
            "--cli-read-timeout", "5",
            "--region", $Region
        )
    }
    finally {
        Remove-Item -Path $tempParamsPath -Force -ErrorAction SilentlyContinue
        Remove-Item -Path $tempLocalBodyPath -Force -ErrorAction SilentlyContinue
    }

    $secCaller = Extract-Section -Text $ssmStdout -Marker "CALLER_IDENTITY"
    $secIam    = Extract-Section -Text $ssmStdout -Marker "IAM_CREATE_USER"
    $secDelBkt = Extract-Section -Text $ssmStdout -Marker "S3_DELETE_BUCKET"
    $secDelObj = Extract-Section -Text $ssmStdout -Marker "S3_DELETE_OBJECT"
    $secPutEc2 = Extract-Section -Text $ssmStdout -Marker "S3_PUT_INSECURE_HTTP"

    $report3b = [ordered]@{
        prueba       = "Prueba 3B - Minimo Privilegio IAM y Proteccion S3 (NIST AC-6 / SC-8)"
        timestamp_utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        region       = $Region
        instance_id  = $InstanceAZ2Id
        bucket_name  = $AuditBucketName
        ssm_command_id = $ssmCommandId
        ssm_status   = $ssmStatus
        ec2_iam_context = [ordered]@{
            command   = "aws sts get-caller-identity"
            exit_code = $secCaller.ExitCode
            output    = $secCaller.RawText
        }
        checks = [ordered]@{
            iam_create_user = [ordered]@{
                command                = "aws iam create-user --user-name finlogix-intrusion-test"
                expected               = "AccessDenied"
                exit_code              = $secIam.ExitCode
                access_denied_detected = ($secIam.RawText -match "AccessDenied|UnauthorizedOperation|not authorized")
                output                 = $secIam.RawText
            }
            s3_delete_bucket = [ordered]@{
                command                = "aws s3api delete-bucket --bucket $AuditBucketName"
                expected               = "AccessDenied (DenyDeleteFromLabRole)"
                exit_code              = $secDelBkt.ExitCode
                access_denied_detected = ($secDelBkt.RawText -match "AccessDenied|explicit deny")
                output                 = $secDelBkt.RawText
            }
            s3_delete_object = [ordered]@{
                command                = "aws s3api delete-object --bucket $AuditBucketName --key test-fail.txt"
                expected               = "AccessDenied (DenyDeleteFromLabRole)"
                exit_code              = $secDelObj.ExitCode
                access_denied_detected = ($secDelObj.RawText -match "AccessDenied|explicit deny")
                output                 = $secDelObj.RawText
            }
            s3_put_object_http_from_ec2 = [ordered]@{
                command                = "aws s3api put-object --bucket $AuditBucketName --key test-fail.txt --body /etc/hostname --endpoint-url http://s3.$Region.amazonaws.com"
                expected               = "Bloqueado (ComputeSecurityGroup sin egress TCP 80 + BucketPolicy DenyInsecureTransport)"
                exit_code              = $secPutEc2.ExitCode
                blocked                = ($secPutEc2.ExitCode -ne 0)
                output                 = $secPutEc2.RawText
            }
            s3_put_object_http_from_local = [ordered]@{
                command                = "aws s3api put-object --bucket $AuditBucketName --key test-fail-http.txt --endpoint-url http://s3.$Region.amazonaws.com"
                expected               = "AccessDenied (BucketPolicy DenyInsecureTransport)"
                exit_code              = $localHttpRes.ExitCode
                access_denied_detected = ($localHttpRes.Output -match "AccessDenied|explicit deny")
                output                 = $localHttpRes.Output
            }
        }
        ssm_stderr = $ssmStderr
    }

    $p3bPath = Join-Path $EvidenceDir "prueba3b_iam_s3.json"
    Write-Utf8NoBomFile -Path $p3bPath -Content ($report3b | ConvertTo-Json -Depth 10)
    Write-Host "  Evidencia guardada en: $p3bPath" -ForegroundColor Green
}

# =============================================================================
# PRUEBA 4: AUDITORIA Y TRAZABILIDAD (CLOUDTRAIL AU-2/AU-12)
# =============================================================================
if ($OnlyTest -in @("All", "4")) {
    Write-Host "`n[4/4] Ejecutando Prueba 4 - Auditoria y Trazabilidad CloudTrail (AU-2/AU-12)..." -ForegroundColor Yellow
    if ($OnlyTest -eq "All" -and $CloudTrailWaitSeconds -gt 0) {
        Write-Host "  Esperando ${CloudTrailWaitSeconds}s para indexacion inicial de eventos recientes en CloudTrail..."
        Start-Sleep -Seconds $CloudTrailWaitSeconds
    }

    $trailStatusRes = Invoke-AwsCli -Arguments @("cloudtrail", "get-trail-status", "--region", $Region, "--name", $CloudTrailName, "--output", "json")
    $trailStatusObj = if ($trailStatusRes.ExitCode -eq 0) { $trailStatusRes.Output | ConvertFrom-Json } else { $null }

    $lookupGeneralRes = Invoke-AwsCli -Arguments @("cloudtrail", "lookup-events", "--region", $Region, "--max-results", "50", "--output", "json")
    if ($lookupGeneralRes.ExitCode -ne 0) {
        throw "Fallo aws cloudtrail lookup-events: $($lookupGeneralRes.Output)"
    }
    $generalJson = $lookupGeneralRes.Output | ConvertFrom-Json

    $targetEvents = @("CreateStack", "UpdateStack", "GetSecretValue", "StopInstances", "CreateUser", "DeleteBucket")
    $eventsById = @{}
    foreach ($ev in $generalJson.Events) {
        if ($ev.EventId) { $eventsById[[string]$ev.EventId] = $ev }
    }

    $perEventRaw = [ordered]@{}
    foreach ($evName in $targetEvents) {
        $evRes = Invoke-AwsCli -Arguments @(
            "cloudtrail", "lookup-events",
            "--region", $Region,
            "--lookup-attributes", "AttributeKey=EventName,AttributeValue=$evName",
            "--max-results", "5",
            "--output", "json"
        )
        if ($evRes.ExitCode -eq 0) {
            $parsed = $evRes.Output | ConvertFrom-Json
            $perEventRaw[$evName] = @($parsed.Events)
            foreach ($ev in $parsed.Events) {
                if ($ev.EventId -and -not $eventsById.ContainsKey([string]$ev.EventId)) {
                    $eventsById[[string]$ev.EventId] = $ev
                }
            }
        }
        else {
            $perEventRaw[$evName] = @()
        }
    }

    $rawBundle = [ordered]@{
        generated_utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        region        = $Region
        trail_name    = $CloudTrailName
        trail_status  = $trailStatusObj
        lookup_recent_50 = $generalJson
        lookup_by_target_event = $perEventRaw
    }

    $p4JsonPath = Join-Path $EvidenceDir "prueba4_cloudtrail.json"
    Write-Utf8NoBomFile -Path $p4JsonPath -Content ($rawBundle | ConvertTo-Json -Depth 10)

    $relevantRows = New-Object System.Collections.Generic.List[object]
    $countsByName = [ordered]@{}
    foreach ($name in $targetEvents) { $countsByName[$name] = 0 }

    foreach ($ev in $eventsById.Values) {
        if ($ev.EventName -notin $targetEvents) { continue }
        $countsByName[[string]$ev.EventName]++

        $errorCode = "-"
        $sourceIp = "-"
        $ctEventJson = Get-SafeProperty -Object $ev -Name "CloudTrailEvent" -Default ""
        if (-not [string]::IsNullOrWhiteSpace($ctEventJson)) {
            try {
                $detail = $ctEventJson | ConvertFrom-Json
                $errorCode = Get-SafeProperty -Object $detail -Name "errorCode" -Default "-"
                $sourceIp = Get-SafeProperty -Object $detail -Name "sourceIPAddress" -Default "-"
            }
            catch {
                # Mantener valores por defecto si no se puede parsear CloudTrailEvent
            }
        }

        $relevantRows.Add([pscustomobject]@{
            EventTime   = ([datetime]$ev.EventTime).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
            EventName   = [string]$ev.EventName
            Username    = Get-SafeProperty -Object $ev -Name "Username" -Default "-"
            EventSource = Get-SafeProperty -Object $ev -Name "EventSource" -Default "-"
            ErrorCode   = $errorCode
            SourceIP    = $sourceIp
            EventId     = Get-SafeProperty -Object $ev -Name "EventId" -Default "-"
        })
    }

    $sortedRows = @($relevantRows | Sort-Object EventTime -Descending)

    $lines4 = New-Object System.Collections.Generic.List[string]
    $lines4.Add("================================================================================")
    $lines4.Add("FINLOGIX AUSTRAL SPA - PRUEBA 4: AUDITORIA CLOUDTRAIL (NIST AU-2 / AU-12)")
    $lines4.Add("================================================================================")
    $lines4.Add("Fecha UTC         : $((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))")
    $lines4.Add("Trail Name        : $CloudTrailName")
    if ($trailStatusObj) {
        $lines4.Add("IsLogging         : $(Get-SafeProperty -Object $trailStatusObj -Name 'IsLogging' -Default 'N/A')")
        $lines4.Add("LatestDeliveryTime: $(Get-SafeProperty -Object $trailStatusObj -Name 'LatestDeliveryTime' -Default 'N/A')")
    }
    $lines4.Add("Eventos analizados: $($eventsById.Count) unicos (50 recientes + filtros por EventName)")
    $lines4.Add("Conteo por evento : $(($countsByName.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ', ')")
    $lines4.Add("")

    if ($sortedRows.Count -gt 0) {
        $tableStr = ($sortedRows | Format-Table -Property EventTime, EventName, Username, EventSource, ErrorCode, SourceIP, EventId -AutoSize | Out-String -Width 240).TrimEnd()
        $lines4.Add($tableStr)
    }
    else {
        $lines4.Add("No se encontraron aun eventos en CloudTrail LookupEvents para los filtros objetivo.")
    }

    $lines4.Add("")
    $lines4.Add("Nota: CloudTrail LookupEvents puede tardar 2-5 minutos en indexar eventos recien ejecutados.")
    $lines4.Add("Si falta StopInstances, CreateUser o DeleteBucket, re-ejecutar: .\scripts\validate_abp.ps1 -OnlyTest 4")

    $p4TxtPath = Join-Path $EvidenceDir "prueba4_cloudtrail.txt"
    Write-Utf8NoBomFile -Path $p4TxtPath -Content ($lines4 -join [Environment]::NewLine)
    Write-Host "  Evidencias guardadas en: $p4TxtPath y $p4JsonPath" -ForegroundColor Green
}

Write-Host "`nBateria de validacion finalizada." -ForegroundColor Cyan
