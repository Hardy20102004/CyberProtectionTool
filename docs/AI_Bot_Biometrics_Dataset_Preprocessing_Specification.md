# AI BEHAVIORAL BIOMETRICS & BOT DETECTION PREPROCESSING SPECIFICATION
## AEGIS AI — Enterprise AI-Powered Cyber Defense Platform
**Document Reference:** AEGIS-BOT-PREPROC-2026-V1.0  
**Status:** Approved for Engineering Step 5 Review  
**Author:** Enterprise Cyber Security Architecture & Data Science Practice (CTO Office)  
**Target Module:** Module 6 (Fraud & Bot Detection Engine) & Module 9 (Web Application Firewall Engine)  
**Compliance Standards:** OWASP Automated Threat Handbook (OAT-008 Credential Stuffing, OAT-011 Scraping), MITRE ATT&CK T1190 (Exploit Public-Facing Application), T1539 (Steal Web Session Cookie)  

---

## Table of Contents
1. [Executive Summary & Behavioral Biometrics Mandate](#1-executive-summary--behavioral-biometrics-mandate)
2. [7-Column Behavioral Biometrics & WAF Schema Mapping](#2-7-column-behavioral-biometrics--waf-schema-mapping)
3. [Domain-Specific Feature Engineering Transformations](#3-domain-specific-feature-engineering-transformations)
   * [3.1 Human vs. Robot Biometric Differentiation (`Mouse`, `Keyboard`, `Click Timing`)](#31-human-vs-robot-biometric-differentiation-mouse-keyboard-click-timing)
   * [3.2 DOM Traversal & Request Burst Velocity (`Page Navigation`, `Request Frequency`)](#32-dom-traversal--request-burst-velocity-page-navigation-request-frequency)
   * [3.3 HTTP Client Hints & Session Integrity (`Headers`, `Cookies`)](#33-http-client-hints--session-integrity-headers-cookies)
   * [3.4 Bot Automation Risk Index Formulation](#34-bot-automation-risk-index-formulation)
4. [Synthesis into AEGIS 16-Dimensional Feature Vector (`vector_16d`)](#4-synthesis-into-aegis-16-dimensional-feature-vector-vector_16d)
5. [Stratified Splitting (`70/15/15`) & Parquet Output Structure](#5-stratified-splitting-701515--parquet-output-structure)
6. [Pipeline Integration Guide](#6-pipeline-integration-guide)

---

## 1. Executive Summary & Behavioral Biometrics Mandate

Modern credential stuffing tools, volumetric scrapers, and account takeover bots effortlessly bypass traditional IP blocklists and rate limits using rotating residential proxies. To distinguish legitimate human users from programmatic automation scripts (`Selenium`, `Puppeteer`, `Scrapy`, headless browsers) in real time, AEGIS AI ingests client-side DOM events and WAF telemetry across a standardized **7-Column Behavioral Biometrics & Bot Detection Schema**.

The dedicated preprocessing engine, implemented inside [`backend/app/ai_services/feature_engineering/bot_biometrics_preprocessor.py`](file:///Users/umeshgupta/Downloads/KAVACH-main-3/CyberProtectionTool/backend/app/ai_services/feature_engineering/bot_biometrics_preprocessor.py), purifies raw DOM interaction logs, isolates superhuman execution speeds and linear mouse trajectories, formulates a composite **Bot Automation Risk Index**, maps the data directly into our **AEGIS 16-Dimensional Feature Vector Matrix (`vector_16d`)**, and partitions the dataset strictly into `70% Train`, `15% Validation`, and `15% Holdout Test` splits **without prematurely training any models**.

---

## 2. 7-Column Behavioral Biometrics & WAF Schema Mapping

The preprocessor expects and standardizes the exact 7 telemetry fields reported by client-side Javascript trackers and WAF edge inspection filters:

| Raw Column Name | Data Type | Description | Sanitization & Imputation Strategy |
| :--- | :--- | :--- | :--- |
| **`Mouse`** | `Float` (Distance/Jitter) | Total trajectory curvature or micro-tremor variance across DOM elements. | Non-negative clipping (`max(x, 0)`). Extracted `is_zero_mouse_movement = 1.0` ($x \le 0.01$) indicating programmatic robot. |
| **`Keyboard`** | `Float` (Milliseconds) | Inter-key flight latency, dwell duration, or typing speed variance. | Non-negative clipping. Extracted `is_instant_payload_injection = 1.0` ($x \le 5.0\text{ms}$) catching automated DOM paste/fill. |
| **`Click Timing`** | `Float` (Milliseconds) | Dwell duration between `mousedown` and `mouseup` or interval variance. | Non-negative clipping. Extracted `click_timing_anomaly = 1.0` ($x \le 15.0\text{ms}$ or $x == 0\text{ms}$). |
| **`Page Navigation`** | `Float` / `Integer` | Number of distinct pages traversed per session or DOM transition velocity. | Non-negative clipping. Log-transformed $\log_{1p}(x) / 5.0$ (`navigation_velocity`). |
| **`Request Frequency`** | `Float` (Req / Sec) | HTTP requests per second/minute originating from the client fingerprint. | Log10 transformed $\log_{10}(\text{Request Frequency} + 1.0)$. Extracted `is_high_request_burst = 1.0` ($\ge 20\text{ req/sec}$). |
| **`Headers`** | `String` / `JSON` | HTTP request headers (`User-Agent`, `Accept-Language`, client hints). | Stripped, lowercase. Flags missing strings or automated frameworks (`python-requests`, `curl`, `selenium`). |
| **`Cookies`** | `String` / `Boolean` | State of session cookies, behavioral tokens, or CSRF headers. | Evaluated for session integrity (`cookie_validity_score = 1.0` when stateful cookies exist, $0.0$ when missing/forged). |

---

## 3. Domain-Specific Feature Engineering Transformations

### 3.1 Human vs. Robot Biometric Differentiation (`Mouse`, `Keyboard`, `Click Timing`)
Human neuromuscular control naturally produces curved mouse paths, variable typing rhythm ($30\text{ms} \to 300\text{ms}$), and finite click dwell times ($50\text{ms} \to 150\text{ms}$). The preprocessor extracts continuous and binary biometric markers:
* **`is_zero_mouse_movement`**: $\mathbb{I}_{(\text{Mouse} \le 0.01)}$
* **`mouse_jitter_score`**: $\min\left( \frac{\log(1 + \text{Mouse})}{6.0}, \; 1.0 \right)$
* **`is_instant_payload_injection`**: $\mathbb{I}_{(\text{Keyboard} \le 5.0\text{ms})}$
* **`keystroke_regularity_index`**: $\min\left( \frac{\text{Keyboard}}{200.0}, \; 1.0 \right)$
* **`click_timing_anomaly`**: $\mathbb{I}_{(\text{Click Timing} \le 15.0\text{ms})}$

### 3.2 DOM Traversal & Request Burst Velocity (`Page Navigation`, `Request Frequency`)
* **`navigation_velocity`** $= \min\left( \frac{\log_{1p}(\text{Page Navigation})}{5.0}, \; 1.0 \right)$
* **`request_rate_log`** $= \log_{10}(\max(\text{Request Frequency}, 0.0) + 1.0)$
* **`is_high_request_burst`** $= \mathbb{I}_{(\text{Request Frequency} \ge 20.0)}$

### 3.3 HTTP Client Hints & Session Integrity (`Headers`, `Cookies`)
* **`suspicious_headers_flag`**: Flags known automation signatures (`{curl, python-requests, scrapy, selenium, puppeteer, phantomjs, wget}`) ($1.0$ vs $0.0$).
* **`header_entropy`**: Calculates Shannon entropy across request headers to detect fuzzing payloads.
* **`is_missing_or_invalid_cookie`**: Flags sessions lacking valid state cookies or presenting static forged strings (`MITRE T1539`).

### 3.4 Bot Automation Risk Index Formulation
To provide immediate classification triage for our **Module 6 (Bot Engine)** and **Module 9 (WAF)**, we calculate the **Bot Automation Risk Index**:
$$\text{Risk}_{\text{bot}} = \min\left(1.0, \; 0.30 \cdot \mathbb{I}_{\text{zero\_mouse}} + 0.25 \cdot \mathbb{I}_{\text{instant\_injection}} + 0.20 \cdot \min\left(\frac{\text{request\_rate\_log}}{3.0}, 1.0\right) + 0.15 \cdot \text{suspicious\_headers} + 0.10 \cdot \mathbb{I}_{\text{missing\_cookie}} \right)$$

Whenever $\text{Risk}_{\text{bot}} \ge 0.55$, unlabeled sessions are automatically classified under the target label `AUTOMATED_BOT_SCRAPER` ($Y = 1.0$).

---

## 4. Synthesis into AEGIS 16-Dimensional Feature Vector (`vector_16d`)

To maintain exact dimensional alignment across our **Tier 1 Isolation Forest** and **ZeroDayAutoencoder**, the 7 Bot Biometric attributes are mapped directly into our canonical `vector_16d` matrix:

```python
df_16d["cpu_utilization"] = np.clip(request_rate_log / 4.0, 0.0, 1.0)
df_16d["memory_utilization"] = navigation_velocity
df_16d["process_spawn_rate"] = is_high_request_burst
df_16d["socket_creation_rate"] = is_missing_or_invalid_cookie
df_16d["failed_login_velocity"] = is_instant_payload_injection
df_16d["file_entropy_score"] = header_entropy
df_16d["network_bytes_in"] = np.clip(request_rate_log / 4.0, 0.0, 1.0)
df_16d["network_bytes_out"] = np.clip(request_rate_log / 5.0, 0.0, 1.0)
df_16d["dns_query_frequency"] = suspicious_headers_flag
df_16d["privilege_escalation_flag"] = (bot_automation_index >= 0.60).astype(float)
df_16d["unsigned_binary_exec"] = is_zero_mouse_movement
df_16d["registry_mutation_rate"] = click_timing_anomaly
df_16d["failed_api_auth_rate"] = is_instant_payload_injection * is_zero_mouse_movement
df_16d["yara_match_severity"] = is_threat * 0.85
df_16d["mitre_ttp_weight"] = is_threat * 0.90
df_16d["offline_buffer_backlog"] = 0.0
```

---

## 5. Stratified Splitting (`70/15/15`) & Parquet Output Structure

The cleaned and normalized Bot matrix is partitioned via **Stratified Sampling (`stratify=df['label']`)** to ensure exact class proportions across all splits:

```text
/datasets/processed/AEGIS_Bot_Biometrics/
├── AEGIS_Bot_Biometrics_train.parquet            # 70% Training Corpus (Model weights optimization)
├── AEGIS_Bot_Biometrics_val.parquet              # 15% Validation Corpus (Early stopping & hyperparameter tuning)
├── AEGIS_Bot_Biometrics_test.parquet             # 15% Holdout Test Corpus (Final SLA & recall verification)
└── AEGIS_Bot_Biometrics_preprocessing_metadata.json # JSON audit report logging class distribution & scaling bounds
```

---

## 6. Pipeline Integration Guide

To execute the 7-column Bot Biometrics preprocessor standalone or as part of the complete 8-dataset enterprise suite:

```bash
# Execute via the Master Orchestrator across all 8 datasets
python -m backend.app.ai_services.feature_engineering.pipeline_orchestrator \
  --input-dir /datasets \
  --output-dir /datasets/processed
```

---
**END OF AI BEHAVIORAL BIOMETRICS & BOT DETECTION PREPROCESSING SPECIFICATION**  
*Document Reference: AEGIS-BOT-PREPROC-2026-V1.0 — Approved for Engineering Step 5 Review*
