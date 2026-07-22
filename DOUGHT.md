# AEGIS AI — Project Comprehensive Dossier & Technical Architecture (DOUGHT.md)

> **Enterprise Cyber Defense, Zero Trust SIEM/SOAR & Hybrid AI Threat Intelligence Platform v2.0**

---

## 1. Executive Summary & Project Details

**Project Name:** AEGIS AI (`CyberProtectionTool`)  
**Repository:** [https://github.com/Hardy20102004/CyberProtectionTool](https://github.com/Hardy20102004/CyberProtectionTool)  
**Architecture:** Zero Trust (`mTLS`, `JWT Rotation`, `Argon2 ID`)  
**Core Domain:** Security Information and Event Management (SIEM), Security Orchestration, Automation, and Response (SOAR), and Extended Detection and Response (XDR).

**AEGIS AI** is an enterprise-grade cyber defense and Zero Trust Security Operations Center (SOC) platform. Designed for modern security teams, defense organizations, and Incident Response (IR) responders, it combines real-time cross-platform telemetry monitoring (Linux, Windows, macOS) with multi-tiered artificial intelligence to detect zero-day anomalies, isolate compromised endpoints instantly, and perform deep forensic analysis.

---

## 2. Problem Statement

Modern enterprise networks face sophisticated, multi-stage cyberattacks (Advanced Persistent Threats or APTs) that evade traditional signature-based antivirus and legacy firewalls. Security teams struggle with several critical challenges:

1. **High False Positive Rates & Alert Fatigue:** Legacy SIEM solutions flood analysts with thousands of low-fidelity alerts daily, making it nearly impossible to identify genuine breaches quickly.
2. **Inability to Detect Zero-Day & Fileless Attacks:** Traditional security tools rely primarily on known static signatures (hashes and rules), leaving organizations blind to novel exploits, memory-only injections (`LSASS` dumping), and behavioral anomalies.
3. **Siloed & Fragmented Telemetry:** Operating systems (Linux eBPF, Windows ETW, macOS EndpointSecurity) generate wildly different log formats, leading to blind spots and slow manual correlation across environments.
4. **Slow Manual Remediation & Containment:** When a breach is detected, the gap between alert generation and actual host containment (`Mean Time To Respond - MTTR`) often spans hours or days, allowing lateral movement and ransomware encryption to spread.
5. **Lack of Integrated Forensics:** Digital forensics (PCAP packet analysis, YARA scanning, and memory dump verification) requires switching between disconnected third-party tools, slowing down chain-of-custody investigations.

---

## 3. Proposed Solution

**AEGIS AI** solves these challenges by deploying a **unified, Zero Trust, AI-driven XDR/SIEM/SOAR platform** capable of autonomous threat detection and instant containment:

1. **Hybrid AI & Machine Learning Ensemble:** Instead of relying solely on signatures, AEGIS combines three complementary AI/ML engines:
   - **Isolation Forest:** High-speed statistical scoring over 16-dimensional telemetry feature vectors to detect rapid behavioral deviations.
   - **XGBoost Classifier:** Supervised classification for identifying known APT tactics, techniques, and procedures (MITRE ATT&CK TTPs).
   - **PyTorch Deep Autoencoder (`ZeroDayAutoencoder`):** Neural network reconstruction loss (`Mean Squared Error`) evaluation to uncover subtle, never-before-seen zero-day anomalies.
2. **Natural Language AI Copilot (`AiCopilot`):** An embedded transformer-based Copilot that explains complex threats in human terms, maps incidents to MITRE ATT&CK matrices, and provides actionable containment advice.
3. **Multi-OS Unified Sensors with Offline Buffer:** Lightweight host sensors for Linux (`eBPF`), Windows (`ETW`), and macOS (`ESF`) that collect system calls, process executions, and network connections. If network connectivity drops, events are persisted in a local SQLite buffer (`~/.aegis/agent_buffer.db`) ensuring zero data loss.
4. **Automated SOAR Playbooks:** Distributed async command queues over Redis enable instant remote actions directly from the SOC dashboard: `ISOLATE_HOST` (network isolation), `TERMINATE_PID` (process kill), and `BLOCK_C2_IP` (firewall rule injection).
5. **Integrated Digital Forensics Workbench:** Cryptographically secure (`SHA-256`, `MD5`) chain-of-custody tracking for uploaded memory dumps (`.dmp`) and network captures (`.pcap`), paired with an embedded YARA scanner and automated protocol parser.

---

## 4. Technical Approach & Technology Stack

```
+-----------------------------------------------------------------------------------+
|                              FRONTEND SOC SHELL                                   |
|   React 18 | TypeScript | Vite | Tailwind CSS | Framer Motion | Recharts | Lucide  |
+-----------------------------------------------------------------------------------+
                                   |           ^
                    REST / JWT API |           | Live WebSocket Alert Stream
                                   v           | (Redis Pub/Sub)
+-----------------------------------------------------------------------------------+
|                              BACKEND & API LAYER                                  |
|     FastAPI (Python 3.11+) | Pydantic v2 | Starlette Security | AsyncIO           |
+-----------------------------------------------------------------------------------+
        |                          |                            |
        v                          v                            v
+------------------+    +-----------------------+    +------------------------------+
| AI/ML ENSEMBLE   |    | STORAGE & BROKER      |    | SOAR AUTOMATION LAYER        |
| PyTorch          |    | TimescaleDB (Postgres)|    | Redis Async Command Queues   |
| XGBoost          |    | Redis Cluster         |    | Remote Endpoint Execution    |
| Isolation Forest |    | MinIO Object Storage  |    | mTLS Cryptographic Channels  |
+------------------+    +-----------------------+    +------------------------------+
                                   ^
                                   | Secure mTLS / Telemetry Ingestion
+-----------------------------------------------------------------------------------+
|                            MULTI-OS ENDPOINT FLEET                                |
|   Linux (eBPF)       |      Windows (ETW)       |      macOS (ESF / Local)        |
+-----------------------------------------------------------------------------------+
```

### Component Breakdown
- **Frontend Command Center:** Single-page application built with **React 18**, **TypeScript**, **Tailwind CSS**, and **Framer Motion**. Offers real-time charts (`Recharts`), dark glassmorphic styling, and instant WebSocket alert toasts.
- **Backend API Server:** **FastAPI** running asynchronously with **Uvicorn/Gunicorn**. Enforces zero-trust edge security headers (`Strict-Transport-Security`, `Content-Security-Policy`) and handles high-throughput telemetry ingestion.
- **AI & Analytics Engine:** Custom machine learning pipeline leveraging **PyTorch** (`nn.Module` autoencoders), **XGBoost**, and **Scikit-Learn**. Includes custom data preprocessors for API security, bot biometrics, brute force, WAF payloads, and DFIR artifacts.
- **Database & Messaging:** **TimescaleDB** (PostgreSQL extension for hyper-scalable time-series event storage), **Redis** for pub/sub live WebSocket feeds and distributed SOAR queues, and **MinIO** for forensic evidence storage.

---

## 5. System Flowcharts & Diagrams

### 5.1 Telemetry Ingestion & Hybrid AI Detection Flowchart
```mermaid
graph TD
    A[Endpoint Sensor: Linux eBPF / Win ETW / Mac ESF] -->|mTLS Encrypted Payload| B(FastAPI Telemetry Ingestion Endpoint)
    B --> C{Check Network & DB Health}
    C -->|Healthy| D[Store in TimescaleDB Hypertable]
    C -->|Offline/Failure| E[Buffer in Local SQLite ~/.aegis/agent_buffer.db]
    E -->|On Reconnect| D
    
    D --> F[AI Engine Registry & Preprocessor Pipeline]
    F --> G[Isolation Forest Scorer: Statistical Anomaly]
    F --> H[XGBoost Classifier: Known APT TTPs]
    F --> I[PyTorch Autoencoder: Zero-Day Reconstruction Loss]
    
    G --> J[Ensemble Threat Aggregator]
    H --> J
    I --> J
    
    J -->|Threat Score > Threshold| K[Generate SIEM Security Alert]
    K --> L[Publish to Redis Pub/Sub Live Broker]
    L --> M[Push WebSocket Alert to React SOC Dashboard]
    K --> N[Trigger Automated SOAR Evaluation]
```

### 5.2 Automated SOAR Containment & Remediation Flowchart
```mermaid
sequenceDiagram
    autonumber
    actor Analyst as SOC Security Analyst
    participant UI as React SOC Dashboard
    participant API as FastAPI Backend Engine
    participant Redis as Redis SOAR Command Queue
    participant Agent as Multi-OS Endpoint Sensor

    Analyst->>UI: Click "Isolate Host" or "Kill Process PID"
    UI->>API: POST /api/v1/soar/execute (Command, Target UUID, Reason)
    API->>API: Verify Analyst JWT & Role Permissions (Admin/Analyst)
    API->>Redis: Push Action to soar:commands:{endpoint_uuid}
    Note over Redis,Agent: Async low-latency queue delivery
    Agent->>Redis: Poll/Subscribe over secure mTLS channel
    Redis-->>Agent: Receive Command (e.g., TERMINATE_PID=4492)
    Agent->>Agent: Execute OS Kernel/System Command
    Agent-->>API: Report Execution Status (SUCCESS / FAILED)
    API-->>UI: WebSocket Broadcast: Containment Confirmed
    UI-->>Analyst: Show Green Toast & Update Host Status to ISOLATED
```

### 5.3 Zero-Trust Cryptographic Authentication Flowchart
```mermaid
graph LR
    User[User / Analyst] -->|Username + Password| Auth[FastAPI Auth Controller]
    Auth -->|Argon2 Verification| DB[(TimescaleDB User Store)]
    DB -->|Valid Credentials| MFA{MFA TOTP Check}
    MFA -->|Required| Prompt[Prompt for 6-Digit TOTP]
    Prompt -->|Verify Secret| TokenGen[Generate JWT Access + Refresh Tokens]
    MFA -->|Not Enrolled / Verified| TokenGen
    TokenGen -->|Return Secure Tokens| User
    User -->|API Requests with Bearer JWT + Strict-Headers| Services[Protected SIEM / SOAR Endpoints]
```

---

## 6. Project Directory Structure

```
CyberProtectionTool/
├── README.md                                # Master Platform Documentation
├── DOUGHT.md                                # Comprehensive Project Dossier & Flowcharts
├── start_mac.sh                             # Automated 1-Click macOS Launcher Script
├── Run_AEGIS_on_Mac.command                 # Native macOS Double-Click Executable
├── docker-compose.yml                       # Unified Full-Stack Docker Deployment Stack
├── docker-compose.override.yml              # Local Development Override Configuration
├── .gitignore                               # Comprehensive Exclusions (venv, node_modules, logs)
│
├── backend/                                 # FastAPI Async Backend Service
│   ├── main.py                              # Application Entry Point & Middleware Configuration
│   ├── requirements.txt                     # Python Dependencies (PyTorch, XGBoost, FastAPI)
│   ├── Dockerfile                           # Backend Container Build Instructions
│   ├── alembic/                             # Database Migration Scripts & Configuration
│   ├── app/
│   │   ├── api/v1/                          # REST API Routers (auth, endpoints, siem, soar, forensics, incidents)
│   │   ├── api/websockets/                  # Live WebSocket Feed Streamer (Redis Pub/Sub)
│   │   ├── core/                            # Config, Database Engine, Security, and Zero Trust Enforcement
│   │   ├── models/                          # SQLAlchemy ORM Models (User, Telemetry, Alert, Endpoint, Forensic)
│   │   ├── schemas/                         # Pydantic v2 Validation Schemas
│   │   ├── services/                        # Business Logic (AuthService, SiemService, SoarService, ForensicService)
│   │   ├── ai_engines/                      # Core AI Models (Anomaly Scorer, Autoencoder, NLP Copilot)
│   │   ├── ai_services/                     # AI Engine Registry & Feature Engineering Preprocessors
│   │   └── utils/                           # MITRE Mapper, PCAP Analyzer, YARA Scanner
│   └── tests/                               # Automated Test Suites (AI, Auth, Forensics, SIEM/SOAR)
│
├── frontend/                                # React 18 + TypeScript + Vite SOC Dashboard
│   ├── package.json                         # Node Dependencies & Script Definitions
│   ├── vite.config.ts                       # Vite Bundler & Proxy Configuration
│   ├── tailwind.config.js                   # Design System & Dark Mode Configuration
│   ├── index.html                           # Single Page App Root HTML
│   └── src/
│       ├── App.tsx                          # Root Router & Layout Wrap
│       ├── main.tsx                         # DOM Mounting Point
│       ├── components/layout/               # Topbar, Sidebar, and App Layout Components
│       ├── context/                         # AuthContext (JWT & Role Management)
│       ├── pages/                           # SOC Views: Dashboard, Endpoints, SiemAlerts, SoarPlaybooks,
│       │                                    #            Forensics, Incidents, AiCopilot, Login
│       ├── services/                        # Axios API Client & WebSocket Live Manager
│       └── types/                           # TypeScript Interfaces & Data Models
│
├── agents/                                  # Multi-OS Host Telemetry Collectors
│   ├── agent_runner.py                      # Unified Cross-Platform Agent Fleet Runner
│   ├── linux/collectors/syscall_monitor.py  # Linux eBPF Syscall Monitor
│   ├── windows/collectors/etw_monitor.py    # Windows ETW Process & Network Collector
│   └── macos/collectors/esf_monitor.py      # macOS EndpointSecurity File & Process Monitor
│
├── infra/                                   # Infrastructure & Deployment Assets
│   ├── nginx/                               # Edge Proxy Configuration & Self-Signed SSL Certs
│   └── postgres/init.sql                    # TimescaleDB Initialization Schemas
│
└── docs/                                    # Detailed Specifications & Phase Blueprints (Phases 1 - 16)
```

---

## 7. Platform Outputs & Key Features

### 7.1 Real-Time SOC Command Dashboard
- **Live Threat Metrics:** Displays instant KPI cards for Active Endpoints, Severe Alerts, Automated SOAR Actions Executed, and Mean Time To Contain.
- **Dynamic Visualizations:** Interactive time-series charts showing network ingress/egress spikes, anomaly score distributions, and OS distribution breakdown.

### 7.2 Multi-Tiered AI Threat Copilot
- **Automated Root Cause Analysis:** Generates plain-English summaries explaining how a suspicious process (e.g., `powershell.exe -enc ...`) originated.
- **MITRE ATT&CK Mapping:** Automatically assigns threat tags such as `T1059 (Command and Scripting Interpreter)`, `T1003 (OS Credential Dumping)`, and `T1071 (Application Layer Protocol)`.

### 7.3 Forensics & Chain of Custody Workbench
- **Cryptographic Evidence Tracking:** Automatically computes `SHA-256` and `MD5` hashes upon file upload (`.pcap`, `.dmp`), ensuring forensic integrity for legal evidence.
- **Embedded YARA Scanner:** Scans memory dumps against built-in enterprise rules detecting `Trojan.LSASS.MemoryDump`, `Ransomware.EncryptedPrecursor`, and `CobaltStrike.Beacon`.
- **PCAP Deep Packet Parser:** Extracts protocol metadata (`TCP`, `UDP`, `DNS queries`) and suspicious ASCII strings from captured network traffic.

### 7.4 Zero-Configuration Local Execution on macOS
- By running `./start_mac.sh` (or double-clicking `Run_AEGIS_on_Mac.command`), the platform automatically configures Python/Node virtual environments, initializes a local SQLite database engine (`aegis_macos.db`), launches both API and UI servers, and opens Apple Safari natively to `http://127.0.0.1:3000`.

---

## 8. Quick Setup & Verification

```bash
# 1. Clone Repository
git clone https://github.com/Hardy20102004/CyberProtectionTool.git
cd CyberProtectionTool

# 2. Launch on macOS (Local Mode)
chmod +x start_mac.sh
./start_mac.sh

# 3. Or Launch Full Enterprise Stack via Docker
docker compose up --build -d
```

- **Frontend UI:** [http://127.0.0.1:3000](http://127.0.0.1:3000)
- **API OpenAPI Docs:** [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)
- **Setup Admin Account:** [http://127.0.0.1:3000/setup](http://127.0.0.1:3000/setup)

---
*Generated by AEGIS AI Advanced Agentic Coding Assistant — All rights reserved.*
