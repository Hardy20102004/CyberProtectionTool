#!/usr/bin/env bash
# AEGIS AI — Enterprise Cyber Defense Platform v2.0
# Native Mac OS Startup Launcher for Safari & Local Execution

set -e

# Ensure Homebrew and local binaries are in PATH
export PATH="/opt/homebrew/bin:/usr/local/bin:$HOME/.pyenv/shims:$HOME/.nvm/versions/node/$(ls -r $HOME/.nvm/versions/node 2>/dev/null | head -n 1)/bin:$PATH"

echo "========================================================================="
echo "        AEGIS AI — ZERO TRUST CYBER DEFENSE PLATFORM (MAC OS)            "
echo "========================================================================="

# Get exact directory
DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
cd "$DIR"

# 1. Check Python virtual environment & dependencies
echo "[1/4] Checking Python 3 environment & backend dependencies..."
if [ ! -d "backend/venv" ]; then
    echo "Creating isolated Python virtual environment in backend/venv..."
    python3 -m venv backend/venv
fi

source backend/venv/bin/activate
echo "Installing/verifying FastAPI, PyTorch, XGBoost & SQLite dependencies..."
pip install -q -r backend/requirements.txt

# 2. Check Node & npm for React frontend
echo "[2/4] Checking Node.js & npm environment for React SOC UI..."
if ! command -v npm &> /dev/null; then
    echo "Node.js/npm not found in PATH. Attempting Homebrew installation..."
    if command -v brew &> /dev/null; then
        brew install node
    else
        echo "Please install Node.js (https://nodejs.org) to run the frontend UI."
        exit 1
    fi
fi

if [ ! -d "frontend/node_modules" ]; then
    echo "Installing frontend React & Tailwind packages..."
    (cd frontend && npm install)
fi

# 3. Launch Backend & Frontend servers in parallel
echo "[3/4] Launching AEGIS AI FastAPI Backend (Port 8000) & Vite UI (Port 3000)..."

# Trap Ctrl+C to shut down both background processes cleanly
cleanup() {
    echo ""
    echo "[AEGIS MAC OS] Shutting down backend and frontend processes..."
    kill $(jobs -p) 2>/dev/null || true
    exit 0
}
trap cleanup SIGINT SIGTERM EXIT

# Launch Backend with local macOS SQLite and InMemory broker fallback
export AEGIS_MACOS_LOCAL=1
(
    cd backend
    source venv/bin/activate
    python3 -m uvicorn main:app --host 127.0.0.1 --port 8000
) &
BACKEND_PID=$!

# Wait 2 seconds for API server to initialize
sleep 2

# Launch Frontend React server
(
    cd frontend
    npm run dev -- --port 3000 --host 127.0.0.1
) &
FRONTEND_PID=$!

# Wait 3 seconds for Vite dev server to bind to port 3000
sleep 3

# 4. Open Safari natively on Mac OS
echo "[4/4] Opening AEGIS AI SOC Command Center in Mac OS Safari..."
open -a Safari "http://127.0.0.1:3000" || open "http://127.0.0.1:3000"

echo "========================================================================="
echo " AEGIS AI is running smoothly on Mac OS!"
echo " - SOC Command Center: http://127.0.0.1:3000"
echo " - API Documentation : http://127.0.0.1:8000/api/v1/openapi.json"
echo " First-run setup: visit http://127.0.0.1:3000/setup to create your admin account and enroll MFA."
echo ""
echo " Press Ctrl+C in this terminal anytime to shut down the platform."
echo "========================================================================="

# Keep script running to maintain child processes
wait
