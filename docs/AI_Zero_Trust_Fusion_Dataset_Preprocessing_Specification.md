# AI ZERO TRUST POLICY DECISION POINT (PDP) & THREAT FUSION PREPROCESSING SPECIFICATION
## AEGIS AI — Enterprise AI-Powered Cyber Defense Platform
**Document Reference:** AEGIS-ZT-FUSION-PREPROC-2026-V1.0  
**Status:** Approved for Engineering Step 5 Review  
**Author:** Enterprise Cyber Security Architecture & Data Science Practice (CTO Office)  
**Target Modules:** Module 8 (SOAR & Zero Trust PDP), Module 4 (Cloud & SaaS Posture Engine), and All 10 Core Enterprise Modules  
**Compliance Standards:** NIST SP 800-207 (Zero Trust Architecture), MITRE ATT&CK TA0040 (Impact / Zero Trust Enforcement Matrix), CISA Zero Trust Maturity Model v2.0  

---

## Table of Contents
1. [Executive Summary: Zero Trust Multi-Layered Threat Fusion Mandate](#1-executive-summary-zero-trust-multi-layered-threat-fusion-mandate)
2. [9-Column Zero Trust Fusion Schema Mapping](#2-9-column-zero-trust-fusion-schema-mapping)
3. [Domain-Specific Feature Engineering Transformations](#3-domain-specific-feature-engineering-transformations)
   * [3.1 Continuous Sub-Score Aggregation (`Login Risk`, `Malware Score`, `Behavior Score`, `Threat Intelligence`)](#31-continuous-sub-score-aggregation-login-risk-malware-score-behavior-score-threat-intelligence)
   * [3.2 Geolocation & Impossible Travel Verification (`Location`)](#32-geolocation--impossible-travel-verification-location)
   * [3.3 Endpoint Trust & Cloud Workload Exposure (`Device`, `Cloud`)](#33-endpoint-trust--cloud-workload-exposure-device-cloud)
   * [3.4 Network Boundary & File Exfiltration Evaluation (`Network`, `Files`)](#34-network-boundary--file-exfiltration-evaluation-network-files)
   * [3.5 Composite Zero Trust PDP Threat Index Formulation](#35-composite-zero-trust-pdp-threat-index-formulation)
4. [Synthesis into AEGIS 16-Dimensional Feature Vector (`vector_16d`)](#4-synthesis-into-aegis-16-dimensional-feature-vector-vector_16d)
5. [Stratified Splitting (`70/15/15`) & Parquet Output Structure](#5-stratified-splitting-701515--parquet-output-structure)
6. [Master Orchestrator Integration across All 16 Datasets](#6-master-orchestrator-integration-across-all-16-datasets)

---

## 1. Executive Summary: Zero Trust Multi-Layered Threat Fusion Mandate

In a modern **Zero Trust Architecture (ZTA)** (NIST SP 800-207), implicit trust is completely eliminated. When an entity attempts to access a protected application, microservice, or data repository, access decisions must not be based on single-vector checks (such as static passwords or IP whitelists). Instead, the **Policy Decision Point (PDP)** fuses real-time telemetry from across the entire enterprise security fabric into a unified decision vector.

AEGIS AI implements this central decision engine inside [`backend/app/ai_services/feature_engineering/zero_trust_fusion_preprocessor.py`](file:///Users/umeshgupta/Downloads/KAVACH-main-3/CyberProtectionTool/backend/app/ai_services/feature_engineering/zero_trust_fusion_preprocessor.py). This preprocessor ingests and transforms the exact **9-Column Zero Trust Multi-Layered Threat Fusion Schema**, normalizes and aggregates multi-vector risk scores, evaluates posture context across location, device, cloud, network, and files, maps directly into our **AEGIS 16-Dimensional Feature Vector (`vector_16d`)**, and partitions the dataset strictly into `70% Train`, `15% Validation`, and `15% Holdout Test` splits **without prematurely training any models**.

---

## 2. 9-Column Zero Trust Fusion Schema Mapping

The preprocessor expects and standardizes the exact 9 telemetry fields reported by the Policy Enforcement Point (PEP) and multi-layered detection engines:

| Raw Column Name | Data Type | Description | Sanitization & Imputation Strategy |
| :--- | :--- | :--- | :--- |
| **`Login Risk`** | `Float` ($0.0 \to 1.0$) | Continuous risk score produced by Module 3 (UEBA Engine) accounting for authentication anomalies, brute-force velocity, and off-hours logins. | Non-negative clipping ($[0.0, 1.0]$). Imputed to median clean baseline $0.0$. |
| **`Malware Score`** | `Float` ($0.0 \to 1.0$) | Continuous threat score produced by Module 2 (Deep Learning Malware Engine) & Module 7 (DFIR Volatility/YARA engine). | Non-negative clipping ($[0.0, 1.0]$). Imputed to median clean baseline $0.0$. |
| **`Behavior Score`** | `Float` ($0.0 \to 1.0$) | Continuous anomaly score produced by Module 6 (Fraud Engine) & WAF/Bot biometrics tracking DOM/API interaction abnormalities. | Non-negative clipping ($[0.0, 1.0]$). Imputed to median clean baseline $0.0$. |
| **`Threat Intelligence`** | `Float` ($0.0 \to 1.0$) | Continuous IOC match and reputation weighting produced by Module 1 (Threat Intelligence Engine) across VirusTotal, PhishTank, and STIX feeds. | Non-negative clipping ($[0.0, 1.0]$). Imputed to median clean baseline $0.0$. |
| **`Location`** | `String` | Geolocation context string (`US-West (HQ)`, `Impossible_Travel_IP`, `Sanctioned_Tor_Exit_Node`). | Evaluated against impossible travel markers and high-risk geographical boundaries (`is_impossible_travel_flag`). |
| **`Device`** | `String` | Endpoint compliance posture (`Managed-Compliant-MacBook`, `Unmanaged-BYOD-Windows`, `Compromised-AntiDetect-VM`). | Evaluated to compute `device_posture_risk` ($0.0$ for managed vs $1.0$ for spoofed/compromised). |
| **`Cloud`** | `String` | Cloud workload and IAM role context (`Isolated-VPC-Internal`, `AWS-EC2-Prod`, `Root-IAM-Console`, `Public-Bucket`). | Evaluated to compute `cloud_workload_exposure` ($0.0 \to 1.0$). |
| **`Network`** | `String` | Transport encryption and network boundary trust (`Corp-ZTNA-Encrypted`, `Public-Wifi-Unencrypted`, `External-Tor-Proxy`). | Evaluated to compute `network_trust_penalty` ($0.0 \to 1.0$). |
| **`Files`** | `String` | Data access and exfiltration telemetry (`Normal-Read-Docs`, `Sensitive-IP-Access`, `Mass-Copy-Ransom-Encrypt`). | Evaluated against DLP and ransomware markers (`file_exfiltration_severity`). |

---

## 3. Domain-Specific Feature Engineering Transformations

### 3.1 Continuous Sub-Score Aggregation (`Login Risk`, `Malware Score`, `Behavior Score`, `Threat Intelligence`)
The preprocessor normalizes the 4 continuous model sub-scores across $[0.0, 1.0]$ to form the quantitative ZTA foundation.

### 3.2 Geolocation & Impossible Travel Verification (`Location`)
* **`is_impossible_travel_flag`**: Assigned $1.0$ if the location context indicates impossible physical travel velocity across consecutive logins (`UK -> JP in 10m`), Tor exit node routing, or anonymous proxy obfuscation (`MITRE ATT&CK T1090 - Proxy`).

### 3.3 Endpoint Trust & Cloud Workload Exposure (`Device`, `Cloud`)
* **`device_posture_risk`**: Assigned $0.0$ for enterprise-managed and EDR-compliant endpoints (`Managed-Compliant`), $0.4$ for unmanaged BYOD endpoints, and $1.0$ for jailbroken, rootkit-infected, or anti-detect spoofed virtual machines.
* **`cloud_workload_exposure`**: Assigned $1.0$ when requests target highly sensitive cloud administrative roles (`Root-IAM-Console`) or exposed public storage containers (`Public-Bucket`).

### 3.4 Network Boundary & File Exfiltration Evaluation (`Network`, `Files`)
* **`network_trust_penalty`**: Spikes to $1.0$ over untrusted public Wi-Fi without ZTNA encapsulation or external Tor routing.
* **`file_exfiltration_severity`**: Assigned $1.0$ when session activity matches bulk data exfiltration (`Mass-Copy`) or high-entropy ransomware encryption patterns (`MITRE ATT&CK T1486 - Data Encrypted for Impact`).

### 3.5 Composite Zero Trust PDP Threat Index Formulation
To provide unified access enforcement decisions across **Quarantine (`AUTOMATED_SOAR_ISOLATION`)**, **Step-Up Authentication (`DYNAMIC_MFA_STEPUP_REQUIRED`)**, or **Allow (`BENIGN_ZERO_TRUST_ACCESS`)**, we formulate the **Zero Trust Composite Threat Index**:
$$\text{Risk}_{\text{fusion}} = \min\left(1.0, \; 0.25 \cdot \text{Malware Score} + 0.20 \cdot \text{Threat Intel} + 0.20 \cdot \text{Behavior Score} + 0.15 \cdot \text{Login Risk} + 0.20 \cdot \text{Context Anomaly Aggregate}\right)$$
where:
$$\text{Context Anomaly Aggregate} = 0.25 \cdot \text{is\_impossible\_travel} + 0.25 \cdot \text{device\_risk} + 0.20 \cdot \text{cloud\_exposure} + 0.15 \cdot \text{network\_penalty} + 0.15 \cdot \text{file\_exfil}$$

---

## 4. Synthesis into AEGIS 16-Dimensional Feature Vector (`vector_16d`)

To guarantee exact structural compatibility across our **Tier 1 Isolation Forest** and **ZeroDayAutoencoder**, all 9 Zero Trust fusion attributes are mapped directly into our canonical `vector_16d` matrix:

```python
df_16d["cpu_utilization"] = np.clip((behavior_score + login_risk) / 2.0, 0.0, 1.0)
df_16d["memory_utilization"] = malware_score
df_16d["process_spawn_rate"] = file_exfiltration_severity
df_16d["socket_creation_rate"] = network_trust_penalty
df_16d["failed_login_velocity"] = login_risk
df_16d["file_entropy_score"] = np.clip((malware_score + file_exfiltration_severity) / 2.0, 0.0, 1.0)
df_16d["network_bytes_in"] = cloud_workload_exposure
df_16d["network_bytes_out"] = file_exfiltration_severity
df_16d["dns_query_frequency"] = threat_intelligence
df_16d["privilege_escalation_flag"] = np.clip(login_risk + cloud_workload_exposure, 0.0, 1.0)
df_16d["unsigned_binary_exec"] = malware_score
df_16d["registry_mutation_rate"] = device_posture_risk
df_16d["failed_api_auth_rate"] = np.clip((login_risk + is_impossible_travel_flag) / 2.0, 0.0, 1.0)
df_16d["yara_match_severity"] = np.clip((malware_score + threat_intelligence) / 2.0, 0.0, 1.0)
df_16d["mitre_ttp_weight"] = np.clip(composite_threat_index * 1.1, 0.0, 1.0)
df_16d["offline_buffer_backlog"] = 0.0
```

---

## 5. Stratified Splitting (`70/15/15`) & Parquet Output Structure

The purified Zero Trust fusion matrix is partitioned via **Stratified Sampling (`stratify=df['label']`)** across our standard enterprise split ratios:

```text
/datasets/processed/AEGIS_Zero_Trust_Fusion/
├── AEGIS_Zero_Trust_Fusion_train.parquet            # 70% Training Corpus (Fusion policy optimization)
├── AEGIS_Zero_Trust_Fusion_val.parquet              # 15% Validation Corpus (Early stopping & hyperparameter tuning)
├── AEGIS_Zero_Trust_Fusion_test.parquet             # 15% Holdout Test Corpus (Final SLA & zero-trust decision verification)
└── AEGIS_Zero_Trust_Fusion_preprocessing_metadata.json # JSON audit report logging class distribution & scaling bounds
```

---

## 6. Master Orchestrator Integration across All 16 Datasets

The Zero Trust Multi-Vector Fusion pipeline is now integrated directly inside [`pipeline_orchestrator.py`](file:///Users/umeshgupta/Downloads/KAVACH-main-3/CyberProtectionTool/backend/app/ai_services/feature_engineering/pipeline_orchestrator.py) as our crowning **Dataset 16**, alongside all 15 underlying telemetry engines:

```bash
# Execute master orchestration across all 16 enterprise datasets
python -m backend.app.ai_services.feature_engineering.pipeline_orchestrator \
  --input-dir /datasets \
  --output-dir /datasets/processed
```

---
**END OF AI ZERO TRUST POLICY DECISION POINT & THREAT FUSION PREPROCESSING SPECIFICATION**  
*Document Reference: AEGIS-ZT-FUSION-PREPROC-2026-V1.0 — Approved for Engineering Step 5 Review*
