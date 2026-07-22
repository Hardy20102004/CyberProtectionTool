# AI MASTER 15-DATASET PREPROCESSING & DIGITAL FORENSICS SPECIFICATION
## AEGIS AI — Enterprise AI-Powered Cyber Defense Platform
**Document Reference:** AEGIS-MASTER-PREPROC-15-2026-V1.0  
**Status:** Approved for Engineering Step 5 Review  
**Author:** Enterprise Cyber Security Architecture & Data Science Practice (CTO Office)  
**Target Modules:** All 10 Core Enterprise Modules (Threat Intel, Malware, UEBA, Network, DLP, Fraud, DFIR, SOAR, WAF, Zero Trust API)  
**Compliance Standards:** MITRE ATT&CK Matrix, OWASP Top 10 / API Top 10, NIST SP 800-61 Rev. 2 / 800-86  

---

## Table of Contents
1. [Executive Summary: Complete 15-Dataset Enterprise Preprocessing Architecture](#1-executive-summary-complete-15-dataset-enterprise-preprocessing-architecture)
2. [Dataset 11: Authentication Brute-Force & Password Spraying (`IP`, `Attempts`, `Password Length`, `Success`, `Delay`, `Time`)](#2-dataset-11-authentication-brute-force--password-spraying-ip-attempts-password-length-success-delay-time)
3. [Dataset 12: Advanced Browser Fingerprinting & Anti-Detect Telemetry (`Browser`, `OS`, `GPU`, `Timezone`, `Fonts`, `Canvas Hash`, `Screen Resolution`, `Language`)](#3-dataset-12-advanced-browser-fingerprinting--anti-detect-telemetry-browser-os-gpu-timezone-fonts-canvas-hash-screen-resolution-language)
4. [Dataset 13: Firewall Edge Block & IPS/IDS Telemetry (`Blocked IP`, `Port`, `Rule`, `Protocol`, `Action`, `Timestamp`)](#4-dataset-13-firewall-edge-block--ipsids-telemetry-blocked-ip-port-rule-protocol-action-timestamp)
5. [Dataset 14: Host OS Logs, SIEM Ingestion & Linux Audit (`auth.log`, `syslog`, `journalctl`, `auditd`, `cron`)](#5-dataset-14-host-os-logs-siem-ingestion--linux-audit-authlog-syslog-journalctl-auditd-cron)
6. [Dataset 15: Digital Forensics & Incident Response (DFIR) Evidence (`File Metadata`, `SHA256`, `Timeline`, `EXIF`, `Browser History`, `USB History`, `Registry`, `Memory Artifacts`)](#6-dataset-15-digital-forensics--incident-response-dfir-evidence-file-metadata-sha256-timeline-exif-browser-history-usb-history-registry-memory-artifacts)
7. [Synthesis across All 15 Datasets into Canonical 16-Dimensional Vector Matrix (`vector_16d`)](#7-synthesis-across-all-15-datasets-into-canonical-16-dimensional-vector-matrix-vector_16d)
8. [Master Orchestrator Execution & Parquet Output Directory Topology](#8-master-orchestrator-execution--parquet-output-directory-topology)

---

## 1. Executive Summary: Complete 15-Dataset Enterprise Preprocessing Architecture

To ensure our **Tier 1 Isolation Forest** and **ZeroDayAutoencoder** operate with zero architectural blind spots, we have finalized our master dataset preprocessing pipeline across **all 15 Enterprise Cybersecurity Telemetry Vectors**.

Every preprocessor purifies domain-specific anomalies, extracts continuous and binary feature representations, normalizes continuous fields via `Min-Max` and logarithmic scaling ($\log_{10}(x + 1.0)$), synthesizes our canonical **16-Dimensional Feature Vector Matrix (`vector_16d`)**, and executes strict **Stratified Sampling (`70% Train / 15% Validation / 15% Test`)** **without prematurely training any models**.

---

## 2. Dataset 11: Authentication Brute-Force & Password Spraying (`IP`, `Attempts`, `Password Length`, `Success`, `Delay`, `Time`)

Implemented in [`brute_force_preprocessor.py`](file:///Users/umeshgupta/Downloads/KAVACH-main-3/CyberProtectionTool/backend/app/ai_services/feature_engineering/brute_force_preprocessor.py):
* **Attempt Velocity & Delay Anomaly**: Calculates `attempts_velocity_log` $= \log_{10}(\text{Attempts} + 1.0)$ and flags automated execution latency `automated_delay_anomaly` $= \min(100.0 / (\text{Delay} + 1.0), 1.0)$.
* **Password Spraying Pattern (`T1110.003`)**: Isolates low-delay sweeps where `Password Length` remains exactly constant across multiple target requests (`is_password_spraying_pattern = 1.0`).
* **Successful Account Compromise (`T1078`)**: Spikes `is_successful_account_compromise = 1.0` whenever `Success == 1.0` following high cumulative failed attempts (`Attempts >= 5.0`).

---

## 3. Dataset 12: Advanced Browser Fingerprinting & Anti-Detect Telemetry (`Browser`, `OS`, `GPU`, `Timezone`, `Fonts`, `Canvas Hash`, `Screen Resolution`, `Language`)

Implemented in [`browser_fingerprint_preprocessor.py`](file:///Users/umeshgupta/Downloads/KAVACH-main-3/CyberProtectionTool/backend/app/ai_services/feature_engineering/browser_fingerprint_preprocessor.py):
* **OS-GPU Hardware Consistency Verification**: Checks hardware compatibility (`OS: macOS` coupled with `GPU: NVIDIA GeForce RTX 4090` indicates programmatic anti-detect spoofing, triggering `os_gpu_mismatch_flag = 1.0`).
* **Canvas Hash & Font Enumeration Anomalies**: Calculates Shannon entropy across `Canvas Hash` strings and flags abnormal font lists (`font_count <= 1.0` blocked enumeration or `font_count >= 150.0` super-profile spoofing).
* **Anti-Detect Browser Taxonomy**: Flags client strings matching `{multilogin, adspower, incogniton, gologin, phantom, headless, selenium, puppeteer}`.

---

## 4. Dataset 13: Firewall Edge Block & IPS/IDS Telemetry (`Blocked IP`, `Port`, `Rule`, `Protocol`, `Action`, `Timestamp`)

Implemented in [`firewall_block_preprocessor.py`](file:///Users/umeshgupta/Downloads/KAVACH-main-3/CyberProtectionTool/backend/app/ai_services/feature_engineering/firewall_block_preprocessor.py):
* **Administrative Port & Protocol Scanning**: Identifies sensitive port targets (`Port in {22, 23, 53, 80, 443, 445, 1433, 3306, 3389, 5432, 5900, 8080}`) and normalizes protocol distribution (`is_tcp_proto`, `is_udp_proto`).
* **Action & Rule Severity Weighting**: Assigns numerical severity scores to edge dispositions (`Action: DROP/REJECT = 1.0`) and categorizes IPS rule strings (`EXPLOIT`, `MALWARE`, `SCAN`, `DOS`).

---

## 5. Dataset 14: Host OS Logs, SIEM Ingestion & Linux Audit (`auth.log`, `syslog`, `journalctl`, `auditd`, `cron`)

Implemented in [`host_os_logs_preprocessor.py`](file:///Users/umeshgupta/Downloads/KAVACH-main-3/CyberProtectionTool/backend/app/ai_services/feature_engineering/host_os_logs_preprocessor.py):
* **PAM Authentication Failures & Sudo Privilege Escalation (`auth.log`)**: Extracts repeated SSH/PAM failures (`auth_failure_density = 1.0`) and flags root command execution via `sudo` or `su` (`sudo_escalation_flag = 1.0`).
* **Kernel Error & Syscall Monitoring (`syslog`, `journalctl`, `auditd`)**: Detects OOM-killer/segfault kernel panics (`kernel_error_severity = 1.0`) and monitors syscall execution like `execve` `/bin/bash` (`auditd_syscall_anomaly = 1.0`).
* **Scheduled Task Persistence (`cron`)**: Flags crontab modifications downloading payloads via `curl` or `wget` (`cron_persistence_flag = 1.0`).

---

## 6. Dataset 15: Digital Forensics & Incident Response (DFIR) Evidence (`File Metadata`, `SHA256`, `Timeline`, `EXIF`, `Browser History`, `USB History`, `Registry`, `Memory Artifacts`)

Implemented in [`dfir_artifacts_preprocessor.py`](file:///Users/umeshgupta/Downloads/KAVACH-main-3/CyberProtectionTool/backend/app/ai_services/feature_engineering/dfir_artifacts_preprocessor.py):
* **Memory Injection & Process Hollowing (`Memory Artifacts`)**: Parses Volatility memory dumps for `malfind`, `hollowed`, unbacked VAD executable pages, or DLL injection (`memory_injection_flag = 1.0`).
* **Windows Registry Persistence & USB Exfiltration (`Registry`, `USB History`)**: Detects persistence run keys (`RunOnce`, `AppInit_DLLs`) and cross-checks physical thumb drive activity (`USBSTOR`) (`registry_persistence_flag = 1.0`, `usb_exfiltration_flag = 1.0`).
* **EXIF Macro Steganography & SHA256 Verification (`EXIF`, `SHA256`)**: Extracts embedded VBA macros (`AutoOpen shell`) inside image/document EXIF tags (`exif_macro_stego_flag = 1.0`) and evaluates SHA256 malware reputations.

---

## 7. Synthesis across All 15 Datasets into Canonical 16-Dimensional Vector Matrix (`vector_16d`)

Every preprocessor maps its domain attributes into our standardized 16-D tensor:

| Index | Feature Name | Representative Proxy Mapping across Datasets 11–15 |
| :---: | :--- | :--- |
| **`[0]`** | `cpu_utilization` | Attempt velocity density (`BruteForce`), Canvas hash entropy (`Fingerprint`), System log entry density (`HostOS`) |
| **`[1]`** | `memory_utilization` | Programmatic delay anomaly (`BruteForce`), Font enumeration log (`Fingerprint`), Kernel OOM severity (`HostOS`) |
| **`[2]`** | `process_spawn_rate` | High frequency brute-force flag (`BruteForce`), Anti-detect spoofing (`Fingerprint`), Syscall execution anomaly (`HostOS`) |
| **`[3]`** | `socket_creation_rate` | Password spraying flag (`BruteForce`), Canvas poisoning (`Fingerprint`), USB physical exfiltration flag (`DFIR`) |
| **`[4]`** | `failed_login_velocity` | Attempt velocity log (`BruteForce`), OS-GPU hardware mismatch (`Fingerprint`), PAM authentication failure (`HostOS`) |
| **`[5]`** | `file_entropy_score` | Normalized password length (`BruteForce`), Canvas entropy (`Fingerprint`), EXIF steganography & SHA256 anomaly (`DFIR`) |
| **`[6]`** | `network_bytes_in` | Attempt log density (`BruteForce`), Port ratio (`Firewall`), File size density (`DFIR`) |
| **`[7]`** | `network_bytes_out` | Zero delay bot execution (`BruteForce`), Action severity (`Firewall`), USB exfiltration flag (`DFIR`) |
| **`[8]`** | `dns_query_frequency` | Off-hours login (`BruteForce`), Anti-detect flag (`Fingerprint`), Auditd anomaly (`HostOS`), Suspicious download (`DFIR`) |
| **`[9]`** | `privilege_escalation_flag`| Successful account compromise (`BruteForce`), Hardware mismatch (`Fingerprint`), Sudo escalation (`HostOS`), Registry persistence (`DFIR`) |
| **`[10]`** | `unsigned_binary_exec` | Delay anomaly (`BruteForce`), Anti-detect browser (`Fingerprint`), Auditd anomaly (`HostOS`), Volatility memory injection (`DFIR`) |
| **`[11]`** | `registry_mutation_rate` | Compromise severity (`BruteForce`), Canvas poisoning (`Fingerprint`), Cron persistence (`HostOS`), Registry persistence (`DFIR`) |
| **`[12]`** | `failed_api_auth_rate` | Brute-force/spraying rate (`BruteForce`), Hardware mismatch (`Fingerprint`), PAM failure (`HostOS`), Memory injection rate (`DFIR`) |
| **`[13 - 14]`** | `yara / mitre_ttp_weight` | `0.90 - 0.98` severity weighting whenever target records exhibit malicious class labels (`DFIR_MEMORY_INJECTION`, etc.) |
| **`[15]`** | `offline_buffer_backlog` | `0.0` across all pipelines |

---

## 8. Master Orchestrator Execution & Parquet Output Directory Topology

All 15 pipelines are orchestrated centrally via [`pipeline_orchestrator.py`](file:///Users/umeshgupta/Downloads/KAVACH-main-3/CyberProtectionTool/backend/app/ai_services/feature_engineering/pipeline_orchestrator.py):

```bash
# Execute master orchestration across all 15 datasets
python -m backend.app.ai_services.feature_engineering.pipeline_orchestrator \
  --input-dir /datasets \
  --output-dir /datasets/processed
```

Output directory structure:
```text
/datasets/processed/
├── CICIDS2017/                  # Dataset 1: Network Intrusion & DDoS
├── EMBER/                       # Dataset 2: PE Malware Headers & Imports
├── PhishTank/                   # Dataset 3: Phishing URLs & Lexical Features
├── Enron/                       # Dataset 4: Email NLP & Social Engineering
├── UNSW-NB15/                   # Dataset 5: 9-Class Network Attack Telemetry
├── AEGIS_UEBA/                  # Dataset 6: User Behavior Analytics (13 Columns)
├── AEGIS_DLP/                   # Dataset 7: Endpoint DLP & USB Exfiltration (7 Columns)
├── AEGIS_Bot_Biometrics/        # Dataset 8: Client DOM Biometrics & WAF Bot (7 Columns)
├── AEGIS_WAF_Payloads/          # Dataset 9: HTTP Payloads & SQLi/XSS/RCE Inspection
├── AEGIS_API_Security/          # Dataset 10: API Gateway, Zero Trust JWT & BOLA (7 Columns)
├── AEGIS_Brute_Force/           # Dataset 11: Brute-Force & Password Spraying (6 Columns)
├── AEGIS_Browser_Fingerprints/  # Dataset 12: Anti-Detect Device Telemetry (8 Columns)
├── AEGIS_Firewall_Blocks/       # Dataset 13: Edge Firewall & IPS Blocks (6 Columns)
├── AEGIS_Host_OS_Logs/          # Dataset 14: Host OS Logs, SIEM & Auditd (5 Columns)
└── AEGIS_DFIR_Artifacts/        # Dataset 15: DFIR Evidence & Memory Artifacts (8 Columns)
```

---
**END OF AI MASTER 15-DATASET PREPROCESSING SPECIFICATION**  
*Document Reference: AEGIS-MASTER-PREPROC-15-2026-V1.0 — Approved for Engineering Step 5 Review*
