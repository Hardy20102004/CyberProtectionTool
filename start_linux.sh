#!/usr/bin/env bash
# AEGIS AI — Enterprise Cyber Defense Platform v2.0
# Native Linux Startup Launcher

set -e

echo "========================================================================="
echo "        AEGIS AI — ZERO TRUST CYBER DEFENSE PLATFORM (LINUX)            "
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
    echo "Node.js/npm not found in PATH. Please install Node.js."
    exit 1
fi

if [ ! -d "frontend/node_modules" ]; then
    echo "Installing frontend React & Tailwind packages..."
    (cd frontend && npm install)
fi

# 3. Launch Backend & Frontend servers in parallel
echo "[3/4] Launching AEGIS AI FastAPI Backend (Port 8000) & Vite UI (Port 3000)..."

cleanup() {
    echo ""
    echo "[AEGIS LINUX] Shutting down backend and frontend processes..."
    kill $(jobs -p) 2>/dev/null || true
    exit 0
}
trap cleanup SIGINT SIGTERM EXIT

export AEGIS_MACOS_LOCAL=1
(
    cd backend
    source venv/bin/activate
    python3 -m uvicorn main:app --host 127.0.0.1 --port 8000
) &
BACKEND_PID=$!

sleep 2

(
    cd frontend
    npm run dev -- --port 3000 --host 127.0.0.1
) &
FRONTEND_PID=$!

sleep 3

# 4. Open browser
echo "[4/4] Opening AEGIS AI SOC Command Center in default browser..."
if command -v xdg-open &> /dev/null; then
    xdg-open "http://127.0.0.1:3000"
fi

echo "========================================================================="
echo " AEGIS AI is running smoothly on Linux!"
echo " - SOC Command Center: http://127.0.0.1:3000"
echo " Press Ctrl+C in this terminal anytime to shut down the platform."
echo "========================================================================="

wait
