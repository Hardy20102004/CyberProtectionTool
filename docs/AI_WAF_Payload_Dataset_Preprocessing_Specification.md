# AI WAF PAYLOAD INSPECTION & SQLi/XSS/RCE PREPROCESSING SPECIFICATION
## AEGIS AI — Enterprise AI-Powered Cyber Defense Platform
**Document Reference:** AEGIS-WAF-PREPROC-2026-V1.0  
**Status:** Approved for Engineering Step 5 Review  
**Author:** Enterprise Cyber Security Architecture & Data Science Practice (CTO Office)  
**Target Module:** Module 9 (Web Application Firewall Engine) & Module 1 (Threat Intelligence Engine)  
**Compliance Standards:** OWASP Top 10 (A03:2021-Injection), MITRE ATT&CK T1190 (Exploit Public-Facing Application), NIST SP 800-53 (SI-10 Information Input Validation)  

---

## Table of Contents
1. [Executive Summary & WAF Payload Mandate](#1-executive-summary--waf-payload-mandate)
2. [WAF Payload Schema Mapping & Target Attack Classes](#2-waf-payload-schema-mapping--target-attack-classes)
3. [Domain-Specific Feature Engineering Transformations](#3-domain-specific-feature-engineering-transformations)
   * [3.1 SQL Injection Keyword Density & Tautology Extraction](#31-sql-injection-keyword-density--tautology-extraction)
   * [3.2 Destructive DDL & Comment Truncation Indicators](#32-destructive-ddl--comment-truncation-indicators)
   * [3.3 Quote Imbalance & Special Character Syntax Ratios](#33-quote-imbalance--special-character-syntax-ratios)
   * [3.4 Shannon Entropy & Multi-Vector Attack Risk Index Formulation](#34-shannon-entropy--multi-vector-attack-risk-index-formulation)
4. [Synthesis into AEGIS 16-Dimensional Feature Vector (`vector_16d`)](#4-synthesis-into-aegis-16-dimensional-feature-vector-vector_16d)
5. [Stratified Splitting (`70/15/15`) & Parquet Output Structure](#5-stratified-splitting-701515--parquet-output-structure)
6. [Pipeline Integration Guide](#6-pipeline-integration-guide)

---

## 1. Executive Summary & WAF Payload Mandate

Traditional regex-based WAF signatures fail against obfuscated, polymorphic, and multi-stage injection payloads (`UNION SELECT`, boolean tautologies, string concatenation). To achieve sub-millisecond Zero-Day injection detection across public-facing APIs and web portals, AEGIS AI ingests and decomposes raw HTTP strings across a standardized **WAF Payload Inspection Schema**.

The dedicated preprocessing engine, implemented inside [`backend/app/ai_services/feature_engineering/waf_payload_preprocessor.py`](file:///Users/umeshgupta/Downloads/KAVACH-main-3/CyberProtectionTool/backend/app/ai_services/feature_engineering/waf_payload_preprocessor.py), decomposes raw payloads (`SELECT * FROM users WHERE id=' OR 1=1 --`, `UNION SELECT password FROM users`, and `DROP TABLE users;`), computes lexical syntax densities, isolates boolean tautologies and quote imbalances, formulates a composite **Injection Attack Risk Index**, maps the attributes directly into our **AEGIS 16-Dimensional Feature Vector Matrix (`vector_16d`)**, and partitions the dataset strictly into `70% Train`, `15% Validation`, and `15% Holdout Test` splits **without prematurely training any models**.

---

## 2. WAF Payload Schema Mapping & Target Attack Classes

The preprocessor processes HTTP GET/POST payloads, query parameters, URI paths, and request bodies across known web attack categories:

| Target Attack Class | Representative Payload Samples Handled | Lexical & Syntax Markers Extracted |
| :--- | :--- | :--- |
| **Authentication Bypass (Boolean Tautology)** | `SELECT * FROM users WHERE id=' OR 1=1 --` | `tautology_flag = 1.0` (`OR 1=1`), `quote_imbalance = 1.0`, `comment_injection_flag = 1.0` (`--`). |
| **Schema Exfiltration (Union-Based SQLi)** | `UNION SELECT password FROM users` | `sqli_keyword_density` spikes due to `UNION` + `SELECT` + `FROM`. |
| **Database Destruction (Stacking / DDL)** | `DROP TABLE users;` | `sqli_keyword_density` (`DROP` + `TABLE`), `special_char_ratio` (`;` statement termination). |
| **Cross-Site Scripting (Reflected/Stored XSS)** | `<script>document.location='http://attacker.com'</script>` | `xss_flag = 1.0`, `special_char_ratio` spikes due to `<></>`. |
| **Remote Command Execution (RCE)** | `ping -c 4 127.0.0.1 && cat /etc/shadow` | `cmd_injection_flag = 1.0` (`&&`, `cat`), high `special_char_ratio`. |
| **Path Traversal / LFI** | `../../etc/passwd%00` | `path_traversal_flag = 1.0` (`../../`), string entropy anomalies. |

---

## 3. Domain-Specific Feature Engineering Transformations

### 3.1 SQL Injection Keyword Density & Tautology Extraction
To quantify SQL syntax complexity regardless of parameter formatting, the preprocessor evaluates target strings against SQL reserved command keywords:
* **`sqli_keyword_count`**: Frequency of tokens in `{select, union, insert, update, delete, drop, alter, create, where, from, having, group by, order by, exec, sleep}`.
* **`sqli_keyword_density`** $= \min\left( \frac{\text{sqli\_keyword\_count}}{4.0}, \; 1.0 \right)$
* **`tautology_flag`**: Binary continuous indicator ($1.0$) when evaluating regex structures for boolean always-true identities (`OR 1=1`, `'a'='a'`, `OR true=true`).

### 3.2 Destructive DDL & Comment Truncation Indicators
Adversaries append SQL comment markers (`--`, `#`, `/*`) to truncate trailing backend query logic (e.g. `AND password='...'`):
* **`comment_injection_flag`**: $\mathbb{I}_{(\text{contains '--' or '#' or '/*' or destructive DDL like '; DROP'})}$

### 3.3 Quote Imbalance & Special Character Syntax Ratios
A balanced benign string contains paired quotation marks. When an attacker injects a quote (`id=' OR...`), the balance breaks:
* **`quote_imbalance`**: $1.0$ if single or double quote counts are odd (`count % 2 != 0`), indicating syntax breakout.
* **`special_char_ratio`**: Frequency of operators `{=<'">();|&#--+*%}` normalized by string length:
  $$\text{special\_char\_ratio} = \min\left( \frac{\text{special\_char\_count}}{\text{length}} \cdot 2.5, \; 1.0 \right)$$

### 3.4 Shannon Entropy & Multi-Vector Attack Risk Index Formulation
* **`payload_entropy`**: Computes Shannon entropy $H(X) = -\sum P(x_i) \log_2 P(x_i)$ normalized by $6.0$ to catch obfuscated hex/base64 strings.
* **`injection_attack_risk_index`**: Formulates a composite vulnerability score:
  $$\text{Risk}_{\text{inject}} = \min\left(1.0, \; 0.30 \cdot \text{tautology} + 0.25 \cdot \text{comment} + 0.20 \cdot \text{sqli\_density} + 0.15 \cdot \text{quote\_imb} + 0.30 \cdot \max(\text{xss}, \text{cmd}) + 0.10 \cdot \text{spec\_chars} \right)$$

Whenever $\text{Risk}_{\text{inject}} \ge 0.50$, unlabeled payloads are automatically classified under `SQL_INJECTION_ATTACK` ($Y = 1.0$).

---

## 4. Synthesis into AEGIS 16-Dimensional Feature Vector (`vector_16d`)

To guarantee identical tensor shapes across our **Tier 1 Isolation Forest** and **ZeroDayAutoencoder**, all WAF payload metrics are mapped into our canonical `vector_16d` matrix:

```python
df_16d["cpu_utilization"] = np.clip(payload_length_log / 4.0, 0.0, 1.0)
df_16d["memory_utilization"] = sqli_keyword_density
df_16d["process_spawn_rate"] = cmd_injection_flag
df_16d["socket_creation_rate"] = path_traversal_flag
df_16d["failed_login_velocity"] = tautology_flag
df_16d["file_entropy_score"] = payload_entropy
df_16d["network_bytes_in"] = np.clip(payload_length_log / 4.0, 0.0, 1.0)
df_16d["network_bytes_out"] = special_char_ratio
df_16d["dns_query_frequency"] = xss_flag
df_16d["privilege_escalation_flag"] = np.clip(tautology_flag + comment_injection_flag, 0.0, 1.0)
df_16d["unsigned_binary_exec"] = cmd_injection_flag
df_16d["registry_mutation_rate"] = quote_imbalance
df_16d["failed_api_auth_rate"] = np.clip((tautology_flag + sqli_keyword_density) / 2.0, 0.0, 1.0)
df_16d["yara_match_severity"] = is_threat * 0.90
df_16d["mitre_ttp_weight"] = is_threat * 0.95
df_16d["offline_buffer_backlog"] = 0.0
```

---

## 5. Stratified Splitting (`70/15/15`) & Parquet Output Structure

The cleaned and normalized WAF matrix is partitioned via **Stratified Sampling (`stratify=df['label']`)** to guarantee identical attack class proportions across all splits:

```text
/datasets/processed/AEGIS_WAF_Payloads/
├── AEGIS_WAF_Payloads_train.parquet            # 70% Training Corpus (Model weights optimization)
├── AEGIS_WAF_Payloads_val.parquet              # 15% Validation Corpus (Early stopping & hyperparameter tuning)
├── AEGIS_WAF_Payloads_test.parquet             # 15% Holdout Test Corpus (Final SLA & recall verification)
└── AEGIS_WAF_Payloads_preprocessing_metadata.json # JSON audit report logging class distribution & scaling bounds
```

---

## 6. Pipeline Integration Guide

To execute the WAF payload preprocessor standalone or across all 9 enterprise datasets:

```bash
# Execute via the Master Orchestrator across all 9 datasets
python -m backend.app.ai_services.feature_engineering.pipeline_orchestrator \
  --input-dir /datasets \
  --output-dir /datasets/processed
```

---
**END OF AI WAF PAYLOAD INSPECTION & SQLi/XSS/RCE PREPROCESSING SPECIFICATION**  
*Document Reference: AEGIS-WAF-PREPROC-2026-V1.0 — Approved for Engineering Step 5 Review*
