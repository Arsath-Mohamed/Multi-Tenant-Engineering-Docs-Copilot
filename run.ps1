param(
    [int]$Port = 8000,
    [switch]$SeedDemo
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path ".venv\Scripts\python.exe")) {
    Write-Host "Creating virtual environment and installing dependencies..."
    python -m venv .venv
    .\.venv\Scripts\python.exe -m pip install --upgrade pip
    .\.venv\Scripts\python.exe -m pip install -e ".[local,dev]"
}

if (-not (Test-Path ".env")) {
    Write-Host "Generating fresh random local .env secrets..."
    .\.venv\Scripts\python.exe -c "import os, secrets; fd = os.open('.env', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600); os.write(fd, f'AUTH_SECRET={secrets.token_urlsafe(48)}\nTENANT_PROVISIONING_KEY={secrets.token_urlsafe(32)}\nAUTO_SEED=false\n'.encode('utf-8')); os.close(fd)"
    $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    icacls .env /inheritance:r /grant:r "${currentUser}:F" | Out-Null
}

if ($SeedDemo) {
    Write-Host "Seeding local demo tenants and docs with generated passwords..."
    .\.venv\Scripts\python.exe -m copilot.seed
}

Write-Host "Starting Multi-Tenant Engineering Docs Copilot at http://127.0.0.1:$Port ..."
.\.venv\Scripts\python.exe -m copilot --host 127.0.0.1 --port $Port
