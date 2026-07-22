# AEGIS AI — Enterprise Zero Trust Cyber Defense Platform

[![AEGIS AI CI](https://github.com/Hardy20102004/CyberProtectionTool/actions/workflows/ci.yml/badge.svg)](https://github.com/Hardy20102004/CyberProtectionTool/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Security Policy](https://img.shields.io/badge/Security-Policy-red.svg)](SECURITY.md)

![AEGIS AI Platform](https://img.shields.io/badge/Platform-AEGIS%20AI%20v2.0-00d8ff?style=for-the-badge&logo=shield&logoColor=black)
![Zero Trust](https://img.shields.io/badge/Architecture-Zero%20Trust%20mTLS-10b981?style=for-the-badge)
![AI Ensemble](https://img.shields.io/badge/AI%20Engines-PyTorch%20+%20XGBoost%20+%20Isolation%20Forest-8b5cf6?style=for-the-badge)
![Frontend](https://img.shields.io/badge/Frontend-React%2018%20+%20TypeScript%20+%20Tailwind-3b82f6?style=for-the-badge)
![Backend](https://img.shields.io/badge/Backend-FastAPI%20+%20TimescaleDB%20+%20Redis-06b6d4?style=for-the-badge)

---

## 1. Executive Summary & Architecture Overview

**AEGIS AI** is an enterprise-grade, production-ready AI-powered Cyber Defense Platform designed for SOC command centers, CERT teams, defense organizations, and law enforcement agencies. It provides continuous multi-OS endpoint monitoring, real-time SIEM correlation, multi-tiered AI zero-day threat detection, automated SOAR containment playbooks, and digital forensics extraction under a strict **Zero Trust Architecture (ZTA)**.

### Key Architectural Pillars
1. **Zero Trust Architecture & Defense-in-Depth:**
   - Cryptographic mutual TLS (`mTLS`) identity validation with agent UUID tracking.
   - Cryptographic JWT session rotation, Argon2 ID hashing, and TOTP Multi-Factor Authentication (`MFA`).
   - Strict API edge security headers (`Strict-Transport-Security`, `X-Content-Type-Options`, `Content-Security-Policy`).
2. **Multi-OS Endpoint Sensors & Offline Buffer:**
   - **Linux:** `sys_enter_execve` / `sys_enter_socket` eBPF syscall telemetry collector.
   - **Windows:** ETW (`Event Tracing for Windows`) process creation & network connection collector.
   - **macOS:** EndpointSecurity framework (`ESF`) file execution & process monitor.
   - Local SQLite buffer (`~/.aegis/agent_buffer.db`) ensuring zero telemetry loss during network disconnections.
3. **Hybrid AI & Machine Learning Ensemble:**
   - **Isolation Forest:** High-throughput statistical anomaly scoring across 16-dimensional telemetry feature vectors.
   - **XGBoost Classifier:** Supervised signature and behavioral classification for known APT behaviors.
   - **PyTorch Autoencoder (`ZeroDayAutoencoder`):** Deep neural reconstruction loss evaluation (`MSE`) to detect zero-day deviations that bypass signature engines.
   - **Natural Language AI Threat Copilot (`AiCopilot`):** Transformer-powered reasoning engine providing automated root-cause analysis, MITRE ATT&CK TTP mapping, and containment recommendations.
4. **Automated SOAR Execution & Containment:**
   - Distributed Redis async command queues (`soar:commands:{endpoint_uuid}`) enabling instant remote host isolation (`ISOLATE_HOST`), process termination (`TERMINATE_PID`), and perimeter C2 blocking (`BLOCK_C2_IP`).
5. **Digital Forensics & YARA Workbench:**
   - SHA-256 and MD5 cryptographic chain of custody hashing for uploaded memory dumps (`.dmp`) and network captures (`.pcap`).
   - Embedded multi-rule YARA evaluation engine targeting `Trojan.LSASS.MemoryDump`, `Ransomware.EncryptedPrecursor`, and `CobaltStrike.Beacon`.
   - Automated PCAP packet parsing extracting protocol IOCs (`TCP`, `UDP`, `DNS`) and ASCII strings.

---

## 2. Platform Technology Stack

| Layer | Technologies & Frameworks | Purpose |
| :--- | :--- | :--- |
| **Frontend Shell** | React 18, TypeScript, Vite, Tailwind CSS, Framer Motion, Recharts, Lucide | Dark-mode, glassmorphic SOC Command Center with live charts & WebSocket toasts |
| **API & Backend** | Python 3.11+, FastAPI, Pydantic v2, Starlette Security Middleware | High-throughput async REST endpoints & live WebSocket alert streams |
| **AI / ML Layer** | PyTorch, XGBoost, Scikit-Learn (`IsolationForest`), NumPy | Ensemble anomaly detection, autoencoder reconstruction loss, NLP threat copilot |
| **Data & Storage** | TimescaleDB (`PostgreSQL`), Redis Async Cluster, MinIO Object Storage | Hypertable telemetry ingestion, pub/sub alert broker, chain-of-custody evidence bucket |
| **Endpoint Agents** | Python AsyncIO, psutil, eBPF / ETW / ESF bindings, SQLite3 | Cross-platform host sensors with ZTA agent headers and offline persistence |

---

## 3. Quickstart Deployment Guide

### Option A: Complete Docker Compose Production Stack (Recommended)
AEGIS AI includes a unified multi-container Docker deployment featuring **Nginx Edge Gateway**, **FastAPI Backend**, **React SOC Frontend**, **TimescaleDB**, **Redis Cluster**, and **MinIO**.

```bash
# 1. Clone or navigate to repository root
cd CyberProtectionTool

# 2. Build and launch all enterprise services
docker compose up --build -d

# 3. Verify service health across all containers
docker compose ps
```

Once running, access the services:
- **SOC Command Center UI:** `http://localhost:3000` (or `http://localhost:80` via Nginx)
- **FastAPI OpenAPI Swagger Documentation:** `http://localhost:8000/api/v1/openapi.json`
- **MinIO Forensics Bucket Console:** `http://localhost:9001` (`minioadmin` / `minioadmin`)

---

### Option B: Local Standalone Development Setup

#### 1. Backend & AI Engines Setup
```bash
cd backend
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Launch FastAPI server with live reload on port 8000
python3 main.py
```

#### 2. Frontend SOC Command Center Setup
```bash
cd frontend
npm install

# Launch Vite dev server with proxy to backend on port 3000
npm run dev
```

#### 3. Multi-OS Agent Fleet Simulation
```bash
# Launch unified cross-platform agent sensor (simulates Linux, Windows, or macOS keepalives)
python3 agents/agent_runner.py --os Linux --hostname ubuntu-prod-db-01
```

---

## 4. High-Security Seed Accounts (Zero Trust MFA Ready)

Upon initial startup, the platform automatically seeds high-security enterprise accounts with distinct RBAC permissions:

| Email / Identity | Cryptographic Passphrase | Assigned SOC Role | MFA Required | Privileges |
| :--- | :--- | :--- | :--- | :--- |
| `lead@aegis-ai.gov` | `AegisSuperAdmin#2026` | **SOC_Lead** | Optional / TOTP | Full platform administrative access, SOAR host isolation, incident escalation |
| `analyst@aegis-ai.gov` | `AegisAnalyst#2026` | **Analyst** | Optional / TOTP | SIEM alert triage, AI Copilot chat, telemetry analysis, forensics view |
| `forensics@aegis-ai.gov` | `AegisForensic#2026` | **Forensics** | Optional / TOTP | Digital evidence uploader, YARA evaluation, chain of custody verification |

---

## 5. Module & Directory Map

```text
CyberProtectionTool/
├── docker-compose.yml             # Unified production service orchestration
├── backend/
│   ├── main.py                    # FastAPI entrypoint & SecurityHeadersMiddleware
│   ├── app/
│   │   ├── api/v1/                # REST Routers: auth, endpoints, siem, soar, incidents, forensics
│   │   ├── api/websockets/        # Real-time WebSocket live feed stream broker
│   │   ├── ai_engines/            # IsolationForest, XGBoost, PyTorch Autoencoder, NLP Copilot
│   │   ├── core/                  # Security (Argon2, JWT, MFA), TimescaleDB, Redis connection pools
│   │   ├── models/                # SQLAlchemy ORM definitions for enterprise tables
│   │   ├── schemas/               # Pydantic v2 strict validation schemas
│   │   ├── services/              # Domain services: AuthService, SiemService, ForensicService
│   │   └── utils/                 # MITRE ATT&CK Mapper, YARA Scanner, PCAP Analyzer
│   └── tests/                     # Automated unit and integration suites
├── frontend/
│   ├── src/
│   │   ├── components/layout/     # Topbar, Sidebar, AppLayout (Framer Motion transitions)
│   │   ├── context/               # AuthContext with JWT rotation and role guards
│   │   ├── pages/                 # Login, Dashboard, Endpoints, SiemAlerts, Incidents, Soar, Forensics, Copilot
│   │   ├── services/              # Axios interceptor API client & WebSocket listener
│   │   └── types/                 # Strict TypeScript domain interfaces
│   ├── Dockerfile & nginx.conf    # Production frontend container packaging
│   └── package.json & vite.config.ts
└── agents/
    ├── agent_runner.py            # CLI entrypoint for multi-OS sensor deployment
    ├── common/                    # Local SQLite buffer (`~/.aegis`) & ZTA HTTP dispatcher
    └── linux/ | windows/ | macos/ # OS-specific eBPF, ETW, and ESF collector modules
```

---

## 6. End-to-End Verification & Automated Test Execution

To verify all components (`AnomalyScorer`, `ZeroDayAutoencoder`, `AiCopilot`, `YaraScanner`, `PcapAnalyzer`, `AuthToken` verification):

```bash
cd backend
pytest tests/ -v
```

All test cases validate clean baseline execution, anomaly score escalation on simulated adversarial vectors, and cryptographic integrity across evidence hashing.
