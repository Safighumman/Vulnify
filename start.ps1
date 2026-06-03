# Start Vulnify backend and frontend on Windows.
# Run from the project root:  powershell -ExecutionPolicy Bypass -File .\start.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

if (-not (Test-Path "$root\data\CVE-2025.json")) {
  Write-Host "No CVE data found. Generating a synthetic offline dataset." -ForegroundColor Yellow
  python "$root\scripts\make_demo_data.py"
}

# Pick the venv Python if it exists, else the system Python.
$py = "$root\backend\.venv\Scripts\python.exe"
if (-not (Test-Path $py)) { $py = "python" }

# Backend in its own window (calls Python directly, no activation needed).
Start-Process powershell -ArgumentList @(
  "-NoExit", "-Command", "cd '$root\backend'; & '$py' app.py"
)

# Frontend in this window.
Set-Location "$root\frontend"
if (-not (Test-Path node_modules)) { npm install }
Write-Host "Backend:  http://127.0.0.1:5001" -ForegroundColor Cyan
Write-Host "Frontend: http://localhost:5173" -ForegroundColor Cyan
npm run dev
