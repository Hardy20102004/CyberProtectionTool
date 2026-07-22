# AI ENDPOINT DLP & INSIDER THREAT PREPROCESSING SPECIFICATION
## AEGIS AI — Enterprise AI-Powered Cyber Defense Platform
**Document Reference:** AEGIS-DLP-PREPROC-2026-V1.0  
**Status:** Approved for Engineering Step 5 Review  
**Author:** Enterprise Cyber Security Architecture & Data Science Practice (CTO Office)  
**Target Module:** Module 5 (Zero-Day & Insider Threat Module), Module 7 (DLP Engine) & Module 8 (UEBA Analytics Engine)  
**Compliance Standards:** NIST SP 800-53 (SC-7 Boundary Protection, MP-6 Media Protection), MITRE ATT&CK T1052 (Exfiltration Over Physical Medium / USB), T1048 (Exfiltration Over Alternative Protocol), T1030 (Data Transfer Size Limits Exceeded)  

---

## Table of Contents
1. [Executive Summary & Endpoint DLP Telemetry Mandate](#1-executive-summary--endpoint-dlp-telemetry-mandate)
2. [7-Column DLP & Insider Schema Mapping](#2-7-column-dlp--insider-schema-mapping)
3. [Domain-Specific Feature Engineering Transformations](#3-domain-specific-feature-engineering-transformations)
   * [3.1 Physical Exfiltration Vectors (`USB Usage`, `Printing`)](#31-physical-exfiltration-vectors-usb-usage-printing)
   * [3.2 Digital Exfiltration & Staging Vectors (`Downloads`, `File Copy`, `Email`)](#32-digital-exfiltration--staging-vectors-downloads-file-copy-email)
   * [3.3 Temporal Extraction (`Login Time`) & Classified Repository Access (`Sensitive File Access`)](#33-temporal-extraction-login-time--classified-repository-access-sensitive-file-access)
   * [3.4 Composite Exfiltration Risk Index Formulation](#34-composite-exfiltration-risk-index-formulation)
4. [Synthesis into AEGIS 16-Dimensional Feature Vector (`vector_16d`)](#4-synthesis-into-aegis-16-dimensional-feature-vector-vector_16d)
5. [Stratified Splitting (`70/15/15`) & Parquet Output Structure](#5-stratified-splitting-701515--parquet-output-structure)
6. [Pipeline Integration Guide](#6-pipeline-integration-guide)

---

## 1. Executive Summary & Endpoint DLP Telemetry Mandate

Insider threats and data exfiltration operations rarely trigger perimeter firewall alerts until proprietary intellectual property, classified government files, or financial databases have left the enterprise boundary (`MITRE ATT&CK T1052`, `T1048`). To detect unauthorized data hoarding and physical/digital exfiltration in real time, AEGIS AI ingests endpoint telemetry across a standardized **7-Column Endpoint Data Loss Prevention (DLP) & Insider Threat Schema**.

The dedicated preprocessing engine, implemented inside [`backend/app/ai_services/feature_engineering/dlp_insider_preprocessor.py`](file:///Users/umeshgupta/Downloads/KAVACH-main-3/CyberProtectionTool/backend/app/ai_services/feature_engineering/dlp_insider_preprocessor.py), purifies raw endpoint activity records, resolves missing/corrupt indicators, scales skewed transfer volume metrics via logarithmic bounds, formulates a **Composite Exfiltration Risk Index**, maps the data directly into our **AEGIS 16-Dimensional Feature Vector Matrix (`vector_16d`)**, and partitions the dataset strictly into `70% Train`, `15% Validation`, and `15% Holdout Test` splits **without prematurely training any models**.

---

## 2. 7-Column DLP & Insider Schema Mapping

The preprocessor ingests and standardizes the exact 7 endpoint activity fields reported by host agents and DLP monitors:

| Raw Column Name | Data Type | Description | Sanitization & Imputation Strategy |
| :--- | :--- | :--- | :--- |
| **`USB Usage`** | `Float / Integer` (MB or Count) | Mass storage read/write volume or USB device connection velocity. | Non-negative clipping (`max(x, 0)`). Scaled via $\log_{1p}(x) / 8.0$ to catch physical exfiltration (`MITRE T1052`). |
| **`Printing`** | `Float / Integer` (Pages/Jobs) | Hardcopy printing volume across network and local physical printers. | Non-negative clipping. Scaled via $\log_{1p}(x) / 6.0$ to catch document hoarding before resignation. |
| **`Downloads`** | `Float` (Megabytes) | Volume of files downloaded from internal repositories or cloud storage. | Log10 transformed $\log_{10}(\text{Downloads} + 1.0)$ to handle high-variance bulk staging. |
| **`Email`** | `Float` (Megabytes or Count) | Volume or frequency of external email attachments dispatched. | Log10 transformed $\log_{10}(\text{Email} + 1.0)$ (`MITRE T1048`). |
| **`File Copy`** | `Float` (Megabytes or Count) | Volume of local/network file copies between folders or staging shares. | Log10 transformed $\log_{10}(\text{File Copy} + 1.0)$ (`MITRE T1030` Bulk Staging). |
| **`Login Time`** | `ISO-8601 String` / `Timestamp` | UTC timestamp when endpoint activity or session occurred. | Extracted `login_time_hour` ($0 \to 23$). Flags after-hours operations (`is_after_hours = 1.0`). |
| **`Sensitive File Access`** | `Boolean` / `Numeric` | Indicator of accessing classified, top-secret, financial, or confidential IP. | Converted to continuous indicator $1.0$ (`True`/`High`) vs. $0.0$ (`False`). |

---

## 3. Domain-Specific Feature Engineering Transformations

### 3.1 Physical Exfiltration Vectors (`USB Usage`, `Printing`)
Physical exfiltration bypasses network packet inspection entirely. The preprocessor extracts continuous normalized risk metrics:
* **`usb_exfiltration_velocity`**: $\min\left( \frac{\log(1 + \text{USB Usage})}{8.0}, \; 1.0 \right)$
* **`print_hoarding_score`**: $\min\left( \frac{\log(1 + \text{Printing})}{6.0}, \; 1.0 \right)$

### 3.2 Digital Exfiltration & Staging Vectors (`Downloads`, `File Copy`, `Email`)
Because internal file copies and external email volumes span from $1\text{ KB}$ to $50\text{ GB}$, all volume metrics undergo logarithmic scaling:
* **`download_velocity_log`** $= \log_{10}(\max(\text{Downloads}, 0.0) + 1.0)$
* **`file_copy_velocity_log`** $= \log_{10}(\max(\text{File Copy}, 0.0) + 1.0)$
* **`email_exfiltration_log`** $= \log_{10}(\max(\text{Email}, 0.0) + 1.0)$

### 3.3 Temporal Extraction (`Login Time`) & Classified Repository Access (`Sensitive File Access`)
* **`login_time_hour`**: Extracted hour of activity ($0.0 \to 23.0$).
* **`is_after_hours`**: Binary indicator ($1.0$ when hour $\ge 22.0$ or $\le 6.0$, otherwise $0.0$).
* **`sensitive_access_flag`**: Continuous binary indicator ($1.0$ when accessing restricted directories, otherwise $0.0$).

### 3.4 Composite Exfiltration Risk Index Formulation
To provide a unified risk score for early warning anomaly detection, we compute the **Composite Exfiltration Risk Index**:
$$\text{Risk}_{\text{exfil}} = \min\left(1.0, \; 0.35 \cdot \text{usb\_exfil\_velocity} + 0.30 \cdot \text{sensitive\_access\_flag} + 0.20 \cdot \text{is\_after\_hours} + 0.15 \cdot \min\left(\frac{\text{file\_copy\_velocity\_log}}{6.0}, 1.0\right) \right)$$

Whenever $\text{Risk}_{\text{exfil}} \ge 0.60$, unlabeled records are automatically assigned the threat label `INSIDER_EXFILTRATION` ($Y = 1.0$).

---

## 4. Synthesis into AEGIS 16-Dimensional Feature Vector (`vector_16d`)

To maintain exact dimensional compatibility across our **Tier 1 Isolation Forest** and **ZeroDayAutoencoder**, the 7 DLP telemetry attributes are mapped directly into our canonical `vector_16d` matrix:

```python
df_16d["cpu_utilization"] = np.clip(file_copy_velocity_log / 6.0, 0.0, 1.0)
df_16d["memory_utilization"] = print_hoarding_score
df_16d["process_spawn_rate"] = np.clip(download_velocity_log / 6.0, 0.0, 1.0)
df_16d["socket_creation_rate"] = np.clip(email_exfiltration_log / 5.0, 0.0, 1.0)
df_16d["failed_login_velocity"] = is_after_hours * 0.5
df_16d["file_entropy_score"] = np.clip(sensitive_access_flag * 0.6 + is_after_hours * 0.4, 0.0, 1.0)
df_16d["network_bytes_in"] = np.clip(download_velocity_log / 6.0, 0.0, 1.0)
df_16d["network_bytes_out"] = np.clip((usb_exfiltration_velocity + np.clip(email_exfiltration_log / 5.0, 0.0, 1.0)) / 2.0, 0.0, 1.0)
df_16d["dns_query_frequency"] = np.clip(email_exfiltration_log / 6.0, 0.0, 1.0)
df_16d["privilege_escalation_flag"] = sensitive_access_flag
df_16d["unsigned_binary_exec"] = (usb_exfiltration_velocity > 0.1).astype(float)
df_16d["registry_mutation_rate"] = np.clip(file_copy_velocity_log / 7.0, 0.0, 1.0)
df_16d["failed_api_auth_rate"] = is_after_hours * sensitive_access_flag
df_16d["yara_match_severity"] = is_threat * 0.85
df_16d["mitre_ttp_weight"] = is_threat * 0.95
df_16d["offline_buffer_backlog"] = 0.0
```

---

## 5. Stratified Splitting (`70/15/15`) & Parquet Output Structure

The cleaned and normalized DLP matrix is partitioned via **Stratified Sampling (`stratify=df['label']`)** to guarantee identical proportions of insider exfiltration events across all splits:

```text
/datasets/processed/AEGIS_DLP/
├── AEGIS_DLP_Insider_train.parquet            # 70% Training Corpus (Model weights optimization)
├── AEGIS_DLP_Insider_val.parquet              # 15% Validation Corpus (Early stopping & hyperparameter tuning)
├── AEGIS_DLP_Insider_test.parquet             # 15% Holdout Test Corpus (Final SLA & recall verification)
└── AEGIS_DLP_Insider_preprocessing_metadata.json # JSON audit report logging class distribution & scaling bounds
```

---

## 6. Pipeline Integration Guide

To execute the 7-column Endpoint DLP preprocessor standalone or across all 7 enterprise datasets:

```bash
# Execute via the Master Orchestrator across all 7 datasets
python -m backend.app.ai_services.feature_engineering.pipeline_orchestrator \
  --input-dir /datasets \
  --output-dir /datasets/processed
```

---
**END OF AI ENDPOINT DLP & INSIDER THREAT PREPROCESSING SPECIFICATION**  
*Document Reference: AEGIS-DLP-PREPROC-2026-V1.0 — Approved for Engineering Step 5 Review*
