#!/usr/bin/env python3
"""
════════════════════════════════════════════════════════════════════════════════
AEGIS AI — Enterprise Zero Trust Cyber Defense Platform
Master Cross-Platform Interactive Launcher & Setup Utility (run_aegis.py)
════════════════════════════════════════════════════════════════════════════════

Description:
    This is the primary interactive entrypoint for AEGIS AI. It displays the
    project problem statement and developer credits, guides the user through
    automatic dependency installation across Python and Node.js, and launches
    both the FastAPI backend and React frontend simultaneously across macOS,
    Linux, and Windows systems.

Usage:
    python3 run_aegis.py           # Launch interactive installer and runner
    python3 run_aegis.py --auto    # Non-interactive mode (auto-install and launch)
"""

import os
import sys
import subprocess
import time
import shutil
import platform
import webbrowser
import secrets
from pathlib import Path

# ─── ANSI Styling (Cross-Platform compatibility) ─────────────────────────────
if platform.system() == "Windows":
    os.system("color")  # Enable ANSI color sequences on newer Windows terminals

class Colors:
    CYAN = "\033[96m" if sys.stdout.isatty() else ""
    GREEN = "\033[92m" if sys.stdout.isatty() else ""
    YELLOW = "\033[93m" if sys.stdout.isatty() else ""
    RED = "\033[91m" if sys.stdout.isatty() else ""
    MAGENTA = "\033[95m" if sys.stdout.isatty() else ""
    BOLD = "\033[1m" if sys.stdout.isatty() else ""
    RESET = "\033[0m" if sys.stdout.isatty() else ""

def clear_screen():
    os.system("cls" if platform.system() == "Windows" else "clear")

def print_header():
    header = f"""
{Colors.CYAN}{Colors.BOLD}╔══════════════════════════════════════════════════════════════════════════════╗
║                    AEGIS AI — CYBER PROTECTION PLATFORM                      ║
║            Zero Trust mTLS • SIEM • SOAR • AI Ensemble Anomaly Engine        ║
╚══════════════════════════════════════════════════════════════════════════════╝{Colors.RESET}
"""
    print(header)

def print_dossier():
    print(f"{Colors.BOLD}{Colors.YELLOW}█ PROBLEM STATEMENT:{Colors.RESET}")
    print("  Modern Security Operations Centers (SOCs) face crippling alert fatigue and")
    print("  sluggish response times. Traditional SIEMs rely heavily on static signatures,")
    print("  leaving organizations vulnerable to zero-day exploits, advanced persistent")
    print("  threats (APTs), and insider attacks. Furthermore, fragmented security tools")
    print("  require manual triage and disjointed playbooks that delay containment.")
    print("")
    print(f"{Colors.BOLD}{Colors.GREEN}█ AEGIS AI SOLUTION:{Colors.RESET}")
    print("  AEGIS AI unifies real-time endpoint telemetry ingestion, a multi-stage AI/ML")
    print("  anomaly scoring pipeline (Isolation Forest + XGBoost + PyTorch Autoencoders),")
    print("  Zero Trust agent authentication (mTLS/cryptographic headers), and automated")
    print("  SOAR remediation playbooks into a single, high-speed enterprise platform.")
    print("")
    print(f"{Colors.BOLD}{Colors.MAGENTA}█ LEAD DEVELOPER & CREDITS:{Colors.RESET}")
    print("  • Lead Architect & Cyber Engineering: Hardy20102004 (Cybersecurity Student)")
    print("  • Platform Architecture: AEGIS AI Enterprise SOC Team")
    print("  • Version: 2.0.0-Enterprise (macOS / Linux / Windows Native)")
    print("─" * 80)

def prompt_yes_no(question: str, default: str = "y") -> bool:
    if "--auto" in sys.argv:
        return True
    options = "[Y/n]" if default.lower() == "y" else "[y/N]"
    while True:
        try:
            choice = input(f"{Colors.BOLD}{question} {options}: {Colors.RESET}").strip().lower()
            if not choice:
                return default.lower() == "y"
            if choice in ("y", "yes"):
                return True
            if choice in ("n", "no"):
                return False
            print(f"{Colors.RED}Please enter 'y' or 'n'.{Colors.RESET}")
        except (KeyboardInterrupt, EOFError):
            print(f"\n{Colors.YELLOW}[!] Operation cancelled by user. Exiting.{Colors.RESET}")
            sys.exit(0)

def ensure_secure_env_files(root_dir: Path):
    """Ensure .env exists in both root and backend/ with secure auto-generated keys."""
    env_file = root_dir / ".env"
    backend_env_file = root_dir / "backend" / ".env"
    env_example = root_dir / ".env.example"

    # If .env doesn't exist anywhere, copy from example
    if not env_file.exists() and env_example.exists():
        shutil.copy(env_example, env_file)

    # If .env contains placeholder keys, auto-generate secure hex keys
    if env_file.exists():
        content = env_file.read_text(encoding="utf-8")
        if "REPLACE_WITH_" in content or "change-me" in content:
            print(f"\n{Colors.YELLOW}[INFO] Auto-generating cryptographically secure secret keys in '.env'...{Colors.RESET}")
            content = content.replace("REPLACE_WITH_GENERATED_64_CHAR_HEX_SECRET", secrets.token_hex(32))
            content = content.replace("REPLACE_WITH_DIFFERENT_GENERATED_64_CHAR_HEX", secrets.token_hex(32))
            content = content.replace("REPLACE_WITH_GENERATED_48_CHAR_HEX_TOKEN", secrets.token_hex(24))
            content = content.replace("REPLACE_WITH_YOUR_STRONG_DB_PASSWORD", "aegis_secure_password_2026")
            content = content.replace("REPLACE_DB_PASSWORD", "aegis_secure_password_2026")
            content = content.replace("REPLACE_WITH_YOUR_REDIS_PASSWORD", "aegis_redis_password_2026")
            content = content.replace("REPLACE_WITH_YOUR_MINIO_ACCESS_KEY", "aegis_minio_admin")
            content = content.replace("REPLACE_WITH_YOUR_MINIO_SECRET_KEY", "aegis_minio_secret_2026")
            env_file.write_text(content, encoding="utf-8")
            print(f"{Colors.GREEN}[✓] Cryptographic keys generated and saved to '.env'.{Colors.RESET}")

    # Ensure backend directory also has exact copy of .env so uvicorn loads it properly
    if env_file.exists():
        shutil.copy(env_file, backend_env_file)

def kill_existing_processes_on_ports(ports=(8000, 3000)):
    """Clean up old zombie processes sitting on port 8000 or 3000 before launching."""
    for port in ports:
        try:
            if platform.system() == "Windows":
                cmd = f"for /f \"tokens=5\" %a in ('netstat -aon ^| find \":{port}\" ^| find \"LISTENING\"') do taskkill /f /pid %a >nul 2>&1"
                os.system(cmd)
            else:
                subprocess.run(
                    ["lsof", "-t", f"-i:{port}"],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    check=False
                )
                out = subprocess.check_output(["lsof", "-t", f"-i:{port}"], stderr=subprocess.DEVNULL).decode().strip()
                if out:
                    for pid in out.splitlines():
                        try:
                            os.kill(int(pid), 9)
                        except OSError:
                            pass
        except Exception:
            pass

def setup_dependencies(root_dir: Path):
    print(f"\n{Colors.BOLD}{Colors.CYAN}═══ STEP 1: INSTALLING & VERIFYING ALL DEPENDENCIES ═══{Colors.RESET}")
    
    # 1. Python venv and requirements
    backend_dir = root_dir / "backend"
    venv_dir = backend_dir / "venv"
    
    print(f"\n{Colors.BOLD}[1/2] Setting up Python Backend Environment...{Colors.RESET}")
    python_exe = sys.executable
    if not venv_dir.exists():
        print("  • Creating virtual environment (venv)...")
        subprocess.run([python_exe, "-m", "venv", str(venv_dir)], check=True)
    
    if platform.system() == "Windows":
        venv_python = venv_dir / "Scripts" / "python.exe"
        venv_pip = venv_dir / "Scripts" / "pip.exe"
    else:
        venv_python = venv_dir / "bin" / "python"
        venv_pip = venv_dir / "bin" / "pip"
    
    print("  • Upgrading pip...")
    subprocess.run([str(venv_pip), "install", "--upgrade", "pip", "-q"], check=True)
    
    print("  • Installing backend requirements (`backend/requirements.txt`)...")
    req_file = backend_dir / "requirements.txt"
    subprocess.run([str(venv_pip), "install", "-r", str(req_file)], check=True)
    
    # Install PyTorch CPU if needed
    print("  • Verifying PyTorch CPU support...")
    try:
        subprocess.run([str(venv_python), "-c", "import torch"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except subprocess.CalledProcessError:
        print("    Installing PyTorch CPU wheels...")
        subprocess.run([
            str(venv_pip), "install", "torch", 
            "--index-url", "https://download.pytorch.org/whl/cpu"
        ], check=False)

    # 2. Node.js & npm dependencies
    print(f"\n{Colors.BOLD}[2/2] Setting up React SOC Frontend Environment...{Colors.RESET}")
    npm_cmd = shutil.which("npm")
    if not npm_cmd:
        print(f"{Colors.RED}[ERROR] 'npm' command not found. Please install Node.js (https://nodejs.org/).{Colors.RESET}")
        sys.exit(1)
    
    frontend_dir = root_dir / "frontend"
    print("  • Installing Node packages via `npm install` (this may take a moment)...")
    subprocess.run([npm_cmd, "install", "--silent"], cwd=str(frontend_dir), check=True)
    
    print(f"\n{Colors.GREEN}{Colors.BOLD}[✓] All Backend and Frontend dependencies installed successfully!{Colors.RESET}")
    return venv_python

def launch_platform(root_dir: Path, venv_python: Path):
    print(f"\n{Colors.BOLD}{Colors.CYAN}═══ STEP 2: LAUNCHING AEGIS AI PLATFORM ═══{Colors.RESET}")
    
    backend_dir = root_dir / "backend"
    frontend_dir = root_dir / "frontend"
    
    # Free up ports 8000 and 3000 if they are occupied by zombie processes
    print(f"{Colors.YELLOW}[•] Checking and freeing ports 8000 and 3000...{Colors.RESET}")
    kill_existing_processes_on_ports((8000, 3000))
    time.sleep(1)

    # Set local development flag so SQLite/InMemory mode works without Docker
    env = os.environ.copy()
    env["AEGIS_MACOS_LOCAL"] = "1"
    
    # Load .env values into process environment as explicit backup
    env_file = root_dir / ".env"
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                env.setdefault(k.strip(), v.strip().strip('"').strip("'"))
    
    print(f"{Colors.BOLD}[•] Starting FastAPI Backend Server (Port 8000)...{Colors.RESET}")
    backend_proc = subprocess.Popen(
        [str(venv_python), "-m", "uvicorn", "main:app", "--host", "127.0.0.1", "--port", "8000"],
        cwd=str(backend_dir),
        env=env
    )
    
    time.sleep(3)  # Give backend time to initialize database and seed users
    
    print(f"{Colors.BOLD}[•] Starting React Vite SOC Frontend (Port 3000)...{Colors.RESET}")
    npm_cmd = shutil.which("npm") or "npm"
    frontend_proc = subprocess.Popen(
        [npm_cmd, "run", "dev", "--", "--port", "3000", "--host", "127.0.0.1"],
        cwd=str(frontend_dir),
        env=env
    )
    
    time.sleep(3)
    
    print(f"\n{Colors.GREEN}{Colors.BOLD}╔══════════════════════════════════════════════════════════════════════════════╗")
    print(f"║  ✅ AEGIS AI PLATFORM IS NOW LIVE AND MONITORING                             ║")
    print(f"║                                                                              ║")
    print(f"║  🌐 SOC Command Center : {Colors.CYAN}http://127.0.0.1:3000{Colors.GREEN}                              ║")
    print(f"║  ⚙️  API Gateway Backend: {Colors.CYAN}http://127.0.0.1:8000{Colors.GREEN}                              ║")
    print(f"║  📖 API Documentation  : {Colors.CYAN}http://127.0.0.1:8000/docs{Colors.GREEN}                         ║")
    print(f"║                                                                              ║")
    print(f"║  🔐 Default Credentials:                                                     ║")
    print(f"║       Email   : {Colors.YELLOW}lead@aegis-ai.gov{Colors.GREEN}                                        ║")
    print(f"║       Password: {Colors.YELLOW}AegisSuperAdmin#2026{Colors.GREEN}                                     ║")
    print(f"║                                                                              ║")
    print(f"║  (Press Ctrl+C to safely shut down all services)                             ║")
    print(f"╚══════════════════════════════════════════════════════════════════════════════╝{Colors.RESET}\n")
    
    # Open browser automatically
    try:
        webbrowser.open("http://127.0.0.1:3000")
    except Exception:
        pass
    
    # Monitor processes and wait for exit signal
    try:
        while True:
            if backend_proc.poll() is not None:
                print(f"\n{Colors.RED}[!] Backend process terminated unexpectedly.{Colors.RESET}")
                break
            if frontend_proc.poll() is not None:
                print(f"\n{Colors.RED}[!] Frontend process terminated unexpectedly.{Colors.RESET}")
                break
            time.sleep(1)
    except (KeyboardInterrupt, EOFError):
        print(f"\n\n{Colors.YELLOW}[AEGIS] Shutdown signal initiated. Stopping services safely...{Colors.RESET}")
    finally:
        if backend_proc.poll() is None:
            backend_proc.terminate()
            backend_proc.wait(timeout=5)
        if frontend_proc.poll() is None:
            frontend_proc.terminate()
            frontend_proc.wait(timeout=5)
        print(f"{Colors.GREEN}[✓] AEGIS AI Platform stopped safely. Goodbye!{Colors.RESET}\n")

def main():
    clear_screen()
    print_header()
    print_dossier()
    
    root_dir = Path(__file__).parent.resolve()
    ensure_secure_env_files(root_dir)
    
    # Check if we should install libraries
    install_libs = prompt_yes_no("Would you like to download and install all required libraries now across Python & Node.js?", default="y")
    
    venv_python = root_dir / "backend" / "venv" / ("Scripts" if platform.system() == "Windows" else "bin") / ("python.exe" if platform.system() == "Windows" else "python")
    
    if install_libs:
        venv_python = setup_dependencies(root_dir)
    else:
        # Check if venv exists when skipping install
        if not venv_python.exists():
            venv_python = Path(sys.executable)
            print(f"{Colors.YELLOW}[WARN] Virtual environment not detected at '{venv_python}'. Using global Python: {sys.executable}{Colors.RESET}")
    
    # Check if user wants to run the whole program
    run_now = prompt_yes_no("Would you like to start and run the whole AEGIS AI program now (Backend + Frontend)?", default="y")
    if run_now:
        launch_platform(root_dir, venv_python)
    else:
        print(f"\n{Colors.GREEN}[✓] Setup finished without running. To start later, run: python3 run_aegis.py{Colors.RESET}\n")

if __name__ == "__main__":
    main()
