#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════════════════════
# AEGIS AI — Enterprise Cyber Defense Platform
# Linux Native Launcher (Ubuntu / Debian / Fedora / Arch)
# ═══════════════════════════════════════════════════════════════════════════════
set -e

echo ""
echo "╔══════════════════════════════════════════════════════════════════╗"
echo "║        AEGIS AI — ZERO TRUST CYBER DEFENSE PLATFORM             ║"
echo "║        Linux Launcher v2.0 | FastAPI + React + AI Ensemble      ║"
echo "╚══════════════════════════════════════════════════════════════════╝"
echo ""

DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
cd "$DIR"

# ─── 1. Check Python 3 ────────────────────────────────────────────────────────
if ! command -v python3 &> /dev/null; then
    echo "[ERROR] Python 3 not found."
    echo "  Ubuntu/Debian: sudo apt install python3 python3-pip python3-venv"
    echo "  Fedora:        sudo dnf install python3"
    echo "  Arch:          sudo pacman -S python"
    exit 1
fi

# ─── 2. Python virtual environment ───────────────────────────────────────────
echo "[1/5] Setting up Python virtual environment..."
if [ ! -d "backend/venv" ]; then
    python3 -m venv backend/venv
    echo "      Created venv at backend/venv"
fi

source backend/venv/bin/activate
echo "      Activated venv. Installing dependencies..."
pip install -q --upgrade pip
pip install -q -r backend/requirements.txt
pip install -q torch --index-url https://download.pytorch.org/whl/cpu 2>/dev/null || \
    pip install -q torch 2>/dev/null || \
    echo "      [WARN] PyTorch install failed. AI features may be limited."

# ─── 3. Check Node.js ────────────────────────────────────────────────────────
echo "[2/5] Checking Node.js environment..."
if ! command -v npm &> /dev/null; then
    echo "[ERROR] Node.js/npm not found."
    echo "  Ubuntu/Debian: sudo apt install nodejs npm"
    echo "  Fedora:        sudo dnf install nodejs"
    echo "  Arch:          sudo pacman -S nodejs npm"
    exit 1
fi

if [ ! -d "frontend/node_modules" ]; then
    echo "      Installing frontend dependencies..."
    (cd frontend && npm install --silent)
fi

# ─── 4. Load environment ─────────────────────────────────────────────────────
echo "[3/5] Loading environment configuration..."
if [ ! -f ".env" ]; then
    if [ -f ".env.example" ]; then
        echo "      [WARN] No .env file found. Copying from .env.example"
        echo "      [WARN] Edit .env with real secrets before production use!"
        cp .env.example .env
    fi
fi

# Enable local SQLite/InMemory mode (no Postgres/Redis needed for development)
export AEGIS_MACOS_LOCAL=1

# ─── 5. Cleanup on exit ───────────────────────────────────────────────────────
cleanup() {
    echo ""
    echo "[AEGIS] Shutdown signal received. Stopping backend and frontend..."
    kill $(jobs -p) 2>/dev/null || true
    exit 0
}
trap cleanup SIGINT SIGTERM EXIT

# ─── 6. Start backend ────────────────────────────────────────────────────────
echo "[4/5] Starting AEGIS Backend (FastAPI on port 8000)..."
(cd backend && source venv/bin/activate && \
    python3 -m uvicorn main:app --host 127.0.0.1 --port 8000 --log-level warning) &
sleep 3

# ─── 7. Start frontend ───────────────────────────────────────────────────────
echo "[5/5] Starting React SOC Frontend (Vite on port 3000)..."
(cd frontend && npm run dev -- --port 3000 --host 127.0.0.1) &
sleep 3

# ─── 8. Open browser ─────────────────────────────────────────────────────────
echo ""
echo "  Attempting to open browser..."
xdg-open "http://127.0.0.1:3000" 2>/dev/null || \
    sensible-browser "http://127.0.0.1:3000" 2>/dev/null || \
    google-chrome "http://127.0.0.1:3000" 2>/dev/null || \
    firefox "http://127.0.0.1:3000" 2>/dev/null || \
    echo "  Open your browser manually at: http://127.0.0.1:3000"

echo ""
echo "╔══════════════════════════════════════════════════════════════════╗"
echo "║  ✅ AEGIS AI Platform is RUNNING                                 ║"
echo "║                                                                  ║"
echo "║  SOC Command Center : http://127.0.0.1:3000                     ║"
echo "║  API Backend        : http://127.0.0.1:8000                     ║"
echo "║  API Swagger Docs   : http://127.0.0.1:8000/docs                ║"
echo "║                                                                  ║"
echo "║  Default Credentials (change after first login!):               ║"
echo "║    Email    : lead@aegis-ai.gov                                  ║"
echo "║    Password : AegisSuperAdmin#2026                               ║"
echo "║                                                                  ║"
echo "║  Press Ctrl+C to stop all services.                             ║"
echo "╚══════════════════════════════════════════════════════════════════╝"
echo ""

# Wait for all background processes
wait
