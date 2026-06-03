# Start Vulnify backend + frontend on Windows (PowerShell).
# Usage:  ./start.ps1     (run from the project root)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

if (-not (Test-Path "$root\data\CVE-2025.json")) {
  Write-Host "No CVE data found. Generating a synthetic offline dataset..." -ForegroundColor Yellow
  python "$root\scripts\make_demo_data.py"
}

# Backend in its own window
Start-Process powershell -ArgumentList @(
  "-NoExit", "-Command",
  "cd '$root\backend'; if (Test-Path .venv\Scripts\activate) { .\.venv\Scripts\activate }; python app.py"
)

# Frontend in this window
Set-Location "$root\frontend"
if (-not (Test-Path node_modules)) { npm install }
Write-Host "Backend:  http://127.0.0.1:5001" -ForegroundColor Cyan
Write-Host "Frontend: http://localhost:5173" -ForegroundColor Cyan
npm run dev
