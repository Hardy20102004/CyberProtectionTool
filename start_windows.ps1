# ═══════════════════════════════════════════════════════════════════════════════
# AEGIS AI — Enterprise Cyber Defense Platform
# Windows PowerShell Native Launcher
# Run as: PowerShell -ExecutionPolicy Bypass -File start_windows.ps1
# ═══════════════════════════════════════════════════════════════════════════════

Write-Host ""
Write-Host "╔══════════════════════════════════════════════════════════════════╗" -ForegroundColor Cyan
Write-Host "║        AEGIS AI — ZERO TRUST CYBER DEFENSE PLATFORM             ║" -ForegroundColor Cyan
Write-Host "║        Windows Launcher v2.0 | FastAPI + React + AI Ensemble    ║" -ForegroundColor Cyan
Write-Host "╚══════════════════════════════════════════════════════════════════╝" -ForegroundColor Cyan
Write-Host ""

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ScriptDir

# ─── 1. Check Python ──────────────────────────────────────────────────────────
Write-Host "[1/5] Checking Python 3 installation..." -ForegroundColor Yellow
if (-Not (Get-Command python -ErrorAction SilentlyContinue)) {
    Write-Host "[ERROR] Python not found. Download from https://www.python.org/downloads/" -ForegroundColor Red
    Write-Host "        Make sure to check 'Add Python to PATH' during installation." -ForegroundColor Red
    Read-Host "Press Enter to exit"
    exit 1
}
$pythonVersion = python --version
Write-Host "      Found: $pythonVersion" -ForegroundColor Green

# ─── 2. Python virtual environment ───────────────────────────────────────────
Write-Host "[2/5] Setting up Python virtual environment..." -ForegroundColor Yellow
if (-Not (Test-Path "backend\venv")) {
    python -m venv backend\venv
    Write-Host "      Created venv at backend\venv" -ForegroundColor Green
}

Write-Host "      Activating venv and installing dependencies..." -ForegroundColor Yellow
& "backend\venv\Scripts\Activate.ps1" -ErrorAction Stop
pip install -q --upgrade pip
pip install -q -r backend\requirements.txt
# Install PyTorch CPU version
pip install -q torch --index-url https://download.pytorch.org/whl/cpu 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "      [WARN] PyTorch CPU install failed. Trying standard version..." -ForegroundColor Yellow
    pip install -q torch 2>$null
}

# ─── 3. Check Node.js ────────────────────────────────────────────────────────
Write-Host "[3/5] Checking Node.js installation..." -ForegroundColor Yellow
if (-Not (Get-Command npm -ErrorAction SilentlyContinue)) {
    Write-Host "[ERROR] Node.js not found. Download from https://nodejs.org/" -ForegroundColor Red
    Read-Host "Press Enter to exit"
    exit 1
}
$nodeVersion = node --version
Write-Host "      Found Node.js: $nodeVersion" -ForegroundColor Green

if (-Not (Test-Path "frontend\node_modules")) {
    Write-Host "      Installing frontend dependencies (first run may take a few minutes)..." -ForegroundColor Yellow
    Push-Location frontend
    npm install --silent
    Pop-Location
}

# ─── 4. Load environment ─────────────────────────────────────────────────────
Write-Host "[4/5] Loading environment configuration..." -ForegroundColor Yellow
if (-Not (Test-Path ".env")) {
    if (Test-Path ".env.example") {
        Write-Host "      [WARN] No .env file found. Copying from .env.example" -ForegroundColor Yellow
        Write-Host "      [WARN] Edit .env with real secrets before production use!" -ForegroundColor Yellow
        Copy-Item ".env.example" ".env"
    }
}

# Enable local SQLite/InMemory mode (no Postgres/Redis required for development)
$env:AEGIS_MACOS_LOCAL = "1"

# ─── 5. Start servers ────────────────────────────────────────────────────────
Write-Host "[5/5] Starting AEGIS Backend and Frontend..." -ForegroundColor Yellow

# Start Backend
$BackendProcess = Start-Process -FilePath "backend\venv\Scripts\python.exe" `
    -ArgumentList "-m uvicorn main:app --host 127.0.0.1 --port 8000 --log-level warning" `
    -WorkingDirectory "backend" `
    -PassThru `
    -WindowStyle Minimized

Start-Sleep -Seconds 4

# Start Frontend
$FrontendProcess = Start-Process -FilePath "npm" `
    -ArgumentList "run dev -- --port 3000 --host 127.0.0.1" `
    -WorkingDirectory "frontend" `
    -PassThru `
    -WindowStyle Minimized

Start-Sleep -Seconds 4

# ─── 6. Open browser ─────────────────────────────────────────────────────────
Write-Host "" 
Start-Process "http://127.0.0.1:3000"

Write-Host "╔══════════════════════════════════════════════════════════════════╗" -ForegroundColor Green
Write-Host "║  ✅ AEGIS AI Platform is RUNNING                                 ║" -ForegroundColor Green
Write-Host "║                                                                  ║" -ForegroundColor Green
Write-Host "║  SOC Command Center : http://127.0.0.1:3000                     ║" -ForegroundColor Green
Write-Host "║  API Backend        : http://127.0.0.1:8000                     ║" -ForegroundColor Green
Write-Host "║  API Swagger Docs   : http://127.0.0.1:8000/docs                ║" -ForegroundColor Green
Write-Host "║                                                                  ║" -ForegroundColor Green
Write-Host "║  Default Credentials (change after first login!):               ║" -ForegroundColor Green
Write-Host "║    Email    : lead@aegis-ai.gov                                  ║" -ForegroundColor Green
Write-Host "║    Password : AegisSuperAdmin#2026                               ║" -ForegroundColor Green
Write-Host "║                                                                  ║" -ForegroundColor Green
Write-Host "║  Press Ctrl+C or close this window to stop all services.        ║" -ForegroundColor Green
Write-Host "╚══════════════════════════════════════════════════════════════════╝" -ForegroundColor Green
Write-Host ""

# Wait and clean up on exit
try {
    Wait-Process -Id $BackendProcess.Id, $FrontendProcess.Id
} finally {
    Write-Host "[AEGIS] Stopping services..." -ForegroundColor Yellow
    if (-Not $BackendProcess.HasExited) { Stop-Process -Id $BackendProcess.Id -Force }
    if (-Not $FrontendProcess.HasExited) { Stop-Process -Id $FrontendProcess.Id -Force }
    Write-Host "[AEGIS] All services stopped." -ForegroundColor Yellow
}
