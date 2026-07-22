# Contributing to AEGIS AI

Thank you for your interest in contributing to the AEGIS AI Enterprise Cyber Defense Platform!
This project welcomes contributions from cybersecurity students, researchers, and developers.

---

## Before You Begin

1. Read the [README.md](README.md) to understand the project architecture
2. Read [AUDIT_REPORT.md](AUDIT_REPORT.md) to understand current known issues
3. Check existing [Issues](https://github.com/Hardy20102004/CyberProtectionTool/issues) to avoid duplicates

---

## Development Setup

### Prerequisites
- Python 3.11+
- Node.js 20+
- Git
- Docker (optional — required for Postgres/Redis)

### Quick Start (macOS / Linux)
```bash
git clone https://github.com/Hardy20102004/CyberProtectionTool.git
cd CyberProtectionTool
cp .env.example .env
# Edit .env with your generated secret keys (see .env.example for instructions)

# macOS:
chmod +x start_mac.sh && ./start_mac.sh

# Linux:
chmod +x start_linux.sh && ./start_linux.sh

# Windows (PowerShell):
# PowerShell -ExecutionPolicy Bypass -File start_windows.ps1
```

---

## Contribution Workflow

### 1. Fork and Clone
```bash
git fork https://github.com/Hardy20102004/CyberProtectionTool.git
git clone https://github.com/YOUR_USERNAME/CyberProtectionTool.git
```

### 2. Create a Branch

Use descriptive branch names with these prefixes:

| Prefix | Use For |
|---|---|
| `fix/` | Bug fixes |
| `feat/` | New features |
| `docs/` | Documentation only |
| `test/` | Adding or fixing tests |
| `security/` | Security hardening |
| `ai/` | AI/ML model improvements |
| `refactor/` | Code cleanup without behavior change |

```bash
git checkout -b fix/logout-ttl-calculation
git checkout -b feat/ollama-llm-copilot
git checkout -b security/add-rate-limiting
```

### 3. Make Your Changes

Follow these code standards:
- **Python:** Follow PEP 8. Use type hints everywhere. Add docstrings to all functions.
- **TypeScript/React:** Use functional components. Add PropTypes/interfaces. No `any` types.
- **Comments:** Explain *why*, not *what*. Code should explain itself.
- **Tests:** Add a test for every bug fix. Add tests for new features.

### 4. Run Tests Before Committing
```bash
# Backend tests
cd backend
source venv/bin/activate
pytest tests/ -v --tb=short

# Frontend type check
cd frontend
npx tsc --noEmit
npm run build  # Must succeed
```

### 5. Commit with Descriptive Messages

Follow [Conventional Commits](https://www.conventionalcommits.org/):
```bash
git commit -m "fix: correct logout TTL calculation using UTC timestamps"
git commit -m "feat: integrate Ollama LLM for AI Threat Copilot"
git commit -m "test: add FastAPI TestClient integration tests for auth flow"
git commit -m "security: add slowapi rate limiting to login endpoint"
git commit -m "docs: add eBPF agent setup guide to README"
```

### 6. Push and Open a Pull Request
```bash
git push origin fix/logout-ttl-calculation
```

Then open a Pull Request on GitHub with:
- Clear title describing the change
- Description of WHAT, WHY, and HOW
- Reference to any related Issue (`Closes #42`)
- Screenshots if UI is changed

---

## Areas Where Contributions Are Most Needed

| Area | Status | Impact |
|---|---|---|
| AI training on real datasets (NSL-KDD) | ❌ Not started | Very High |
| Ollama LLM Copilot integration | ❌ Not started | Very High |
| GitHub Actions CI pipeline | ❌ Not started | High |
| API integration tests | ❌ Not started | High |
| MITRE ATT&CK live API | ❌ Not started | High |
| Windows agent (powershell collector) | ❌ Not started | Medium |
| Kill chain graph visualization | ❌ Not started | High |
| eBPF Linux kernel agent | ❌ Not started | Very High |

---

## Reporting Bugs

For security vulnerabilities, see [SECURITY.md](SECURITY.md).

For non-security bugs:
1. Open a [GitHub Issue](https://github.com/Hardy20102004/CyberProtectionTool/issues/new)
2. Use the label `bug`
3. Include: steps to reproduce, expected behavior, actual behavior, OS + Python/Node version

---

## Code of Conduct

This project follows a basic code of conduct:
- Be respectful and constructive
- Credit others' work
- Focus on the technical problem, not the person
- Welcome contributors of all experience levels — this is a learning project!

---

*AEGIS AI — Enterprise Cyber Defense Platform | Research & Education Project*
