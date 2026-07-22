# AI API GATEWAY SECURITY, ZERO TRUST TOKEN (JWT) & BOLA PREPROCESSING SPECIFICATION
## AEGIS AI — Enterprise AI-Powered Cyber Defense Platform
**Document Reference:** AEGIS-API-PREPROC-2026-V1.0  
**Status:** Approved for Engineering Step 5 Review  
**Author:** Enterprise Cyber Security Architecture & Data Science Practice (CTO Office)  
**Target Module:** Module 10 (Zero Trust API Gateway Engine) & Module 6 (Fraud Detection Engine)  
**Compliance Standards:** OWASP API Security Top 10 (API1:2023 Broken Object Level Authorization, API2:2023 Broken Authentication, API4:2023 Unrestricted Resource Consumption), MITRE ATT&CK T1190 (Exploit Public-Facing Application), T1552/T1539 (Token Tampering/Session Cookie Theft)  

---

## Table of Contents
1. [Executive Summary & API Security Mandate](#1-executive-summary--api-security-mandate)
2. [7-Column API Security Schema Mapping](#2-7-column-api-security-schema-mapping)
3. [Domain-Specific Feature Engineering Transformations](#3-domain-specific-feature-engineering-transformations)
   * [3.1 Zero Trust Token Inspection & `alg: none` Signature Stripping (`JWT`)](#31-zero-trust-token-inspection--alg-none-signature-stripping-jwt)
   * [3.2 Broken Object Level Authorization (BOLA) Enumeration Bursts (`Rate`, `Endpoint`)](#32-broken-object-level-authorization-bola-enumeration-bursts-rate-endpoint)
   * [3.3 Client Taxonomy & Missing Header Verification (`User Agent`, `Headers`)](#33-client-taxonomy--missing-header-verification-user-agent-headers)
   * [3.4 Composite API Attack Risk Index Formulation](#34-composite-api-attack-risk-index-formulation)
4. [Synthesis into AEGIS 16-Dimensional Feature Vector (`vector_16d`)](#4-synthesis-into-aegis-16-dimensional-feature-vector-vector_16d)
5. [Stratified Splitting (`70/15/15`) & Parquet Output Structure](#5-stratified-splitting-701515--parquet-output-structure)
6. [Pipeline Integration Guide](#6-pipeline-integration-guide)

---

## 1. Executive Summary & API Security Mandate

Application Programming Interfaces (APIs) form the core backbone of modern enterprise microservices, yet traditional Web Application Firewalls (WAFs) struggle to distinguish legitimate high-volume API integrations from programmatic BOLA/IDOR enumeration sweeps or subtle JWT cryptographic downgrade attacks (`MITRE ATT&CK T1552`). To defend API gateways with zero false positives, AEGIS AI ingests and inspects token and endpoint telemetry across a standardized **7-Column API Gateway & JWT Security Schema**.

The dedicated preprocessing engine, implemented inside [`backend/app/ai_services/feature_engineering/api_security_preprocessor.py`](file:///Users/umeshgupta/Downloads/KAVACH-main-3/CyberProtectionTool/backend/app/ai_services/feature_engineering/api_security_preprocessor.py), validates JSON Web Token structural integrity, detects `alg: none` cryptographic stripping, scales high-velocity request bursts across sensitive resource paths, computes a composite **API Attack Risk Index**, maps the data directly into our **AEGIS 16-Dimensional Feature Vector Matrix (`vector_16d`)**, and partitions the dataset strictly into `70% Train`, `15% Validation`, and `15% Holdout Test` splits **without prematurely training any models**.

---

## 2. 7-Column API Security Schema Mapping

The preprocessor expects and standardizes the exact 7 telemetry fields reported by API edge proxies and OAuth/OIDC validation gateways:

| Raw Column Name | Data Type | Description | Sanitization & Imputation Strategy |
| :--- | :--- | :--- | :--- |
| **`Requests`** | `Float / Integer` | Total cumulative request count or data payload volume within the API session. | Non-negative clipping (`max(x, 0)`). Log10 transformed $\log_{10}(\text{Requests} + 1.0)$. |
| **`Headers`** | `String / JSON` | HTTP headers including custom API keys, Origin, Referer, and Authorization. | Stripped, lowercase. Flags missing or unverified authorization tokens (`missing_auth_header_flag = 1.0`). |
| **`JWT`** | `String` (Base64) | JSON Web Token (`Header.Payload.Signature`) or OAuth bearer token string. | Decomposed and base64-parsed. Flags malformed structures (`jwt_tamper_flag`) and signature stripping (`alg_none_flag`). |
| **`User Agent`** | `String` | API client tool string (`PostmanRuntime`, `python-requests`, `curl`, `Insomnia`, `Go-http-client`). | Stripped, lowercase. Flags known automated testing or brute-force frameworks (`is_suspicious_api_agent = 1.0`). |
| **`Rate`** | `Float` (Req / Sec) | Instantaneous request velocity across the specific API endpoint. | Log10 transformed $\log_{10}(\text{Rate} + 1.0)$. Flags rate bursts (`is_high_rate_burst = 1.0` when $\ge 25\text{ req/sec}$). |
| **`IP`** | `String` (IPv4/v6) | Source IP initiating the API invocation. | Evaluated for rapid endpoint traversal and subnet rotation across BOLA sweeps. |
| **`Endpoint`** | `String` (URI Path) | Target API endpoint path (`/api/v1/auth/token`, `/api/v1/users/1024`, `/graphql`). | Evaluated against sensitive resource keywords to assign `endpoint_sensitivity_score` ($0.0 \to 1.0$). |

---

## 3. Domain-Specific Feature Engineering Transformations

### 3.1 Zero Trust Token Inspection & `alg: none` Signature Stripping (`JWT`)
A legitimate JSON Web Token consists of three dot-separated base64url segments (`Header.Payload.Signature`). The preprocessor performs deep cryptographic structural checks:
* **`jwt_tamper_flag`**: Assigned $1.0$ if the token lacks exactly two dot separators (`parts != 3`) or presents truncated signature bytes.
* **`alg_none_flag`**: Base64url decodes the `Header` segment to verify the cryptographic algorithm. If the header specifies `{"alg": "none"}` or strips HMAC/RSA claims (`MITRE T1552`), `alg_none_flag` immediately spikes to $1.0$.

### 3.2 Broken Object Level Authorization (BOLA) Enumeration Bursts (`Rate`, `Endpoint`)
Adversaries exploit BOLA (OWASP API1:2023) by rapidly iterating over numeric object identifiers (`/api/v1/users/1`, `/users/2`, `/users/3`). The preprocessor extracts continuous and binary rate indicators:
* **`rate_velocity_log`** $= \log_{10}(\max(\text{Rate}, 0.0) + 1.0)$
* **`endpoint_sensitivity_score`**: Assigned $1.0$ for privileged paths (`/admin`, `/auth`, `/token`, `/payments`, `/users`, `/billing`, `/secret`, `/graphql`, `/keys`), $0.3$ for standard paths, and $0.0$ for public endpoints.
* **`is_bola_enumeration_burst`**: Formulates a joint interaction marker:
  $$\text{is\_bola\_burst} = \mathbb{I}_{(\text{Rate} \ge 20.0 \;\wedge\; \text{endpoint\_sensitivity\_score} \ge 0.8)}$$

### 3.3 Client Taxonomy & Missing Header Verification (`User Agent`, `Headers`)
* **`is_suspicious_api_agent`**: Flags automated API testing and scraping frameworks (`{postmanruntime, python-requests, curl, insomnia, go-http-client, sqlmap, fuzz, axios, wget}`) ($1.0$ vs $0.0$).
* **`missing_auth_header_flag`**: Flags requests targeting protected API resources that lack a valid `Authorization` or API key header ($1.0$ vs $0.0$).

### 3.4 Composite API Attack Risk Index Formulation
To provide unified anomaly scoring for our **Module 10 (Zero Trust API Gateway)** and **Module 6 (Fraud Engine)**, we compute the **API Attack Risk Index**:
$$\text{Risk}_{\text{api}} = \min\left(1.0, \; 0.35 \cdot \text{jwt\_tamper} + 0.25 \cdot \text{is\_bola\_burst} + 0.20 \cdot \min\left(\frac{\text{rate\_velocity\_log}}{3.0}, 1.0\right) + 0.10 \cdot \text{is\_suspicious\_agent} + 0.10 \cdot \text{endpoint\_sensitivity} \right)$$

Whenever $\text{Risk}_{\text{api}} \ge 0.55$, `alg_none_flag == 1.0`, or `is_bola_burst == 1.0`, unlabeled requests are automatically classified under target threat labels (`JWT_TOKEN_TAMPERING` or `API_BOLA_ENUMERATION`) ($Y = 1.0$).

---

## 4. Synthesis into AEGIS 16-Dimensional Feature Vector (`vector_16d`)

To maintain exact dimensional compatibility across our **Tier 1 Isolation Forest** and **ZeroDayAutoencoder**, all 7 API Security attributes are mapped directly into our canonical `vector_16d` matrix:

```python
df_16d["cpu_utilization"] = np.clip(rate_velocity_log / 3.5, 0.0, 1.0)
df_16d["memory_utilization"] = np.clip(requests_log / 4.5, 0.0, 1.0)
df_16d["process_spawn_rate"] = is_bola_enumeration_burst
df_16d["socket_creation_rate"] = missing_auth_header_flag
df_16d["failed_login_velocity"] = jwt_tamper_flag
df_16d["file_entropy_score"] = endpoint_sensitivity_score
df_16d["network_bytes_in"] = np.clip(requests_log / 4.0, 0.0, 1.0)
df_16d["network_bytes_out"] = np.clip(rate_velocity_log / 4.0, 0.0, 1.0)
df_16d["dns_query_frequency"] = is_suspicious_api_agent
df_16d["privilege_escalation_flag"] = np.clip(alg_none_flag + is_bola_enumeration_burst, 0.0, 1.0)
df_16d["unsigned_binary_exec"] = is_suspicious_api_agent
df_16d["registry_mutation_rate"] = jwt_tamper_flag
df_16d["failed_api_auth_rate"] = np.clip((jwt_tamper_flag + alg_none_flag) / 1.5, 0.0, 1.0)
df_16d["yara_match_severity"] = is_threat * 0.90
df_16d["mitre_ttp_weight"] = is_threat * 0.95
df_16d["offline_buffer_backlog"] = 0.0
```

---

## 5. Stratified Splitting (`70/15/15`) & Parquet Output Structure

The cleaned and normalized API Security matrix is partitioned via **Stratified Sampling (`stratify=df['label']`)** to guarantee exact threat proportions across all splits:

```text
/datasets/processed/AEGIS_API_Security/
├── AEGIS_API_Security_train.parquet            # 70% Training Corpus (Model weights optimization)
├── AEGIS_API_Security_val.parquet              # 15% Validation Corpus (Early stopping & hyperparameter tuning)
├── AEGIS_API_Security_test.parquet             # 15% Holdout Test Corpus (Final SLA & recall verification)
└── AEGIS_API_Security_preprocessing_metadata.json # JSON audit report logging class distribution & scaling bounds
```

---

## 6. Pipeline Integration Guide

To execute the 7-column API Security preprocessor standalone or as part of the complete 10-dataset enterprise suite:

```bash
# Execute via the Master Orchestrator across all 10 datasets
python -m backend.app.ai_services.feature_engineering.pipeline_orchestrator \
  --input-dir /datasets \
  --output-dir /datasets/processed
```

---
**END OF AI API GATEWAY SECURITY & ZERO TRUST TOKEN PREPROCESSING SPECIFICATION**  
*Document Reference: AEGIS-API-PREPROC-2026-V1.0 — Approved for Engineering Step 5 Review*
