# AEGIS AI — Enterprise Cyber Defense Platform v2.0
# Native Windows PowerShell Startup Launcher

$ErrorActionPreference = "Stop"

Write-Host "=========================================================================" -ForegroundColor Cyan
Write-Host "        AEGIS AI — ZERO TRUST CYBER DEFENSE PLATFORM (WINDOWS)          " -ForegroundColor Cyan
Write-Host "=========================================================================" -ForegroundColor Cyan

$DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location -Path $DIR

# 1. Check Python virtual environment & dependencies
Write-Host "[1/4] Checking Python 3 environment & backend dependencies..." -ForegroundColor Yellow
if (-Not (Test-Path "backend\venv")) {
    Write-Host "Creating isolated Python virtual environment in backend\venv..." -ForegroundColor Yellow
    python -m venv backend\venv
}

& backend\venv\Scripts\Activate.ps1
Write-Host "Installing/verifying FastAPI, PyTorch, XGBoost & SQLite dependencies..." -ForegroundColor Yellow
pip install -q -r backend\requirements.txt

# 2. Check Node & npm for React frontend
Write-Host "[2/4] Checking Node.js & npm environment for React SOC UI..." -ForegroundColor Yellow
if (-Not (Get-Command npm -ErrorAction SilentlyContinue)) {
    Write-Host "Node.js/npm not found in PATH. Please install Node.js." -ForegroundColor Red
    Exit 1
}

if (-Not (Test-Path "frontend\node_modules")) {
    Write-Host "Installing frontend React & Tailwind packages..." -ForegroundColor Yellow
    Set-Location -Path frontend
    npm install
    Set-Location -Path $DIR
}

# 3. Launch Backend & Frontend servers in parallel
Write-Host "[3/4] Launching AEGIS AI FastAPI Backend (Port 8000) & Vite UI (Port 3000)..." -ForegroundColor Yellow

$env:AEGIS_MACOS_LOCAL = "1"

# Start Backend Job
$backendProcess = Start-Process -FilePath "backend\venv\Scripts\python.exe" -ArgumentList "-m uvicorn main:app --host 127.0.0.1 --port 8000" -WorkingDirectory "$DIR\backend" -PassThru -NoNewWindow

Start-Sleep -Seconds 2

# Start Frontend Job
$frontendProcess = Start-Process -FilePath "npm" -ArgumentList "run dev -- --port 3000 --host 127.0.0.1" -WorkingDirectory "$DIR\frontend" -PassThru -NoNewWindow

Start-Sleep -Seconds 3

# 4. Open browser
Write-Host "[4/4] Opening AEGIS AI SOC Command Center in default browser..." -ForegroundColor Yellow
Start-Process "http://127.0.0.1:3000"

Write-Host "=========================================================================" -ForegroundColor Cyan
Write-Host " AEGIS AI is running smoothly on Windows!" -ForegroundColor Green
Write-Host " - SOC Command Center: http://127.0.0.1:3000" -ForegroundColor Green
Write-Host " Press Ctrl+C in this terminal anytime to shut down the platform." -ForegroundColor Green
Write-Host "=========================================================================" -ForegroundColor Cyan

try {
    Wait-Process -Id $backendProcess.Id, $frontendProcess.Id
} finally {
    Write-Host "[AEGIS WINDOWS] Shutting down backend and frontend processes..." -ForegroundColor Yellow
    Stop-Process -Id $backendProcess.Id -Force -ErrorAction SilentlyContinue
    Stop-Process -Id $frontendProcess.Id -Force -ErrorAction SilentlyContinue
}
