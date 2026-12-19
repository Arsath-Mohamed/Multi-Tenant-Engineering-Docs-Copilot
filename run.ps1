param(
    [int]$Port = 8000
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path ".venv\Scripts\python.exe")) {
    Write-Host "Creating virtual environment and installing dependencies..."
    python -m venv .venv
    .\.venv\Scripts\python.exe -m pip install --upgrade pip
    .\.venv\Scripts\python.exe -m pip install -e ".[local,dev]"
}

Write-Host "Starting Multi-Tenant Engineering Docs Copilot at http://127.0.0.1:$Port ..."
.\.venv\Scripts\python.exe -m copilot --host 127.0.0.1 --port $Port
