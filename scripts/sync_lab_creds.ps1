$ErrorActionPreference = "Stop"
$credsPath = Join-Path $HOME ".aws\credentials"

if (-not (Test-Path $credsPath)) {
    Write-Error "No existe $credsPath. Crea el archivo pegando el bloque [default] desde AWS Details."
}

$content = Get-Content $credsPath -Raw
$keyId   = ([regex]::Match($content, 'aws_access_key_id\s*=\s*(\S+)')).Groups[1].Value.Trim()
$secret  = ([regex]::Match($content, 'aws_secret_access_key\s*=\s*(\S+)')).Groups[1].Value.Trim()
$token   = ([regex]::Match($content, 'aws_session_token\s*=\s*(\S+)')).Groups[1].Value.Trim()

if (-not $keyId -or -not $secret -or -not $token) {
    Write-Error "Credenciales incompletas en $credsPath. Verifica key_id, secret_access_key y session_token."
}

$keyId  | gh secret set AWS_ACCESS_KEY_ID
$secret | gh secret set AWS_SECRET_ACCESS_KEY
$token  | gh secret set AWS_SESSION_TOKEN

Write-Host "Validando sesión contra AWS STS (us-east-1)..." -ForegroundColor Cyan
aws sts get-caller-identity --region us-east-1
Write-Host "Credenciales sincronizadas en local y GitHub Secrets correctamente." -ForegroundColor Green