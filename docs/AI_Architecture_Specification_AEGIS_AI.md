# AI ARCHITECTURE & SYSTEM DESIGN SPECIFICATION
## AEGIS AI — Enterprise AI-Powered Cyber Defense Platform
**Document Reference:** AEGIS-ARCH-AI-2026-V1.0  
**Status:** Approved for Engineering Step 4 Review  
**Author:** Enterprise Cyber Security Architecture & Engineering Practice (CTO Office)  
**Target Client:** Police Headquarters Cyber Security Department & Critical Infrastructure  
**Compliance Standards:** IEEE Std 1471, ISO/IEC 42010, NIST AI 100-1 (AI Risk Management Framework), MITRE ATT&CK v14  

---

## Table of Contents
1. [Executive Summary & AI Design Philosophy](#1-executive-summary--ai-design-philosophy)
2. [Comprehensive AI Modules Map (14 Core Modules)](#2-comprehensive-ai-modules-map-14-core-modules)
3. [Model Taxonomy: Machine Learning, Deep Learning & Transformers](#3-model-taxonomy-machine-learning-deep-learning--transformers)
4. [Feature Engineering & Preprocessing Matrix](#4-feature-engineering--preprocessing-matrix)
5. [Composite Risk Engine & Mathematical Formulation](#5-composite-risk-engine--mathematical-formulation)
6. [Threat Intelligence Correlation Engine (`MitreMapper`)](#6-threat-intelligence-correlation-engine-mitremapper)
7. [Model Inputs & Model Outputs (Strict Contracts)](#7-model-inputs--model-outputs-strict-contracts)
8. [Master AI Pipeline Architecture (Training, Inference & Retraining)](#8-master-ai-pipeline-architecture-training-inference--retraining)
9. [AI Microservices Container Topology](#9-ai-microservices-container-topology)
10. [Enterprise Scalable Folder Structure](#10-enterprise-scalable-folder-structure)

---

## 1. Executive Summary & AI Design Philosophy

The **AEGIS AI Architecture** is engineered to overcome the fundamental flaw of first-generation cybersecurity systems: over-reliance on static signatures and single-model heuristics. When defending critical law enforcement and government enterprise networks against zero-day exploits, polymorphic malware, and advanced persistent threats (APTs), single-model architectures either suffer from catastrophic false-negative rates (missing novel zero-days) or debilitating false-positive rates (alerting on benign administrative operations).

To solve this, AEGIS AI implements a **Multi-Tiered Hybrid Ensemble AI Architecture** that combines:
1. **Unsupervised Statistical Anomaly Detection (`Isolation Forest`):** High-throughput baseline outlier identification.
2. **Supervised Behavioral Classification (`XGBoost`):** High-precision taxonomy categorization against known APT profiles.
3. **Deep Neural Reconstruction Loss (`PyTorch ZeroDayAutoencoder`):** Latent space representation learning to capture novel, unlearned zero-day kernel and memory deviations.
4. **Deep Temporal Sequence Modeling (`1D-CNN + Bi-LSTM`):** Multi-stage progression tracking across network packet streams.
5. **Natural Language & LLM Reasoning (`AiCopilot Transformers`):** Automated root-cause narrative synthesis, MITRE ATT&CK mapping, and interactive analyst decision support.

All AI inference workers operate as stateless, horizontally scalable microservices decoupled from the core REST ingestion gateways, communicating via asynchronous high-speed brokers (`Redis Pub/Sub` and `TimescaleDB hypertables`). This ensures strict adherence to our performance SLA: **Sub-$4.5\text{ms}$ inference per vector, $\ge 96.5\%$ zero-day detection recall, and $\le 1.2\%$ false positive rate**.

---

## 2. Comprehensive AI Modules Map (14 Core Modules)

The AI ecosystem is divided into **14 specialized analytical modules** designed to operate concurrently across incoming telemetry:

```mermaid
graph TB
    subgraph Ingestion [Unified Telemetry & Log Streams]
        Input([16-D Normalized Feature Vector & Raw Event Logs])
    end

    subgraph Core_Ensemble [Layer 1: Core Detection Ensemble]
        M1[1. Behavior Analytics Module<br>Isolation Forest Statistical Scorer]
        M2[2. Anomaly Detection Module<br>PyTorch ZeroDayAutoencoder MSE]
        M3[3. Threat Classification Module<br>XGBoost Supervised Taxonomy]
    end

    subgraph Domain_Scorers [Layer 2: Specialized Domain AI Modules]
        M4[4. Malware Classification Module<br>Memory Byte & YARA Engine]
        M5[5. Phishing Detection Module<br>NLP Header & Lookalike Domain Scorer]
        M6[6. Fraud Detection Module<br>Login Velocity & Session Anomaly]
        M7[7. Insider Threat Detection Module<br>Data Exfiltration & After-Hours Scorer]
        M8[8. User Behavior Analytics UEBA<br>Peer-Group Deviation Engine]
        M9[9. Log Analysis Module<br>Unsupervised Sequence Clustering]
    end

    subgraph Intelligence_Correlation [Layer 3: Correlation & Risk Engine]
        M10[10. Threat Intelligence Correlation<br>MitreMapper TTP & STIX/TAXII]
        M11[11. Attack Prediction Module<br>Markov Chain Kill-Chain Forecaster]
        M12[12. Risk Prediction Engine<br>Composite Risk Score Calculation]
    end

    subgraph Decision_Support [Layer 4: AI Decision & Response Support]
        M13[13. Incident Prioritization Module<br>Automated Severity & Asset Tiering]
        M14[14. AI Chat Assistant & Reporter<br>AiCopilot NLP Root-Cause & Playbooks]
    end

    Input ---> Core_Ensemble & Domain_Scorers
    Core_Ensemble & Domain_Scorers ---> Intelligence_Correlation
    Intelligence_Correlation ---> Decision_Support
    Decision_Support ===>|Actionable Output| SOC_UI([SOC Command Center & SOAR Queue])
```

### 2.1 Detailed Module Specifications
1. **Behavior Analytics Module:** Evaluates continuous statistical baselines of CPU, memory, socket creation, and process spawning across servers and endpoints using `Isolation Forest`.
2. **Anomaly Detection Module:** Evaluates deep neural reconstruction loss ($\mathcal{L}_{\text{MSE}}$) using `PyTorch ZeroDayAutoencoder` to detect unlearned zero-day deviations.
3. **Threat Classification Module:** Classifies confirmed anomalies into specific attack categories (`APT_C2_BEACON`, `LSASS_DUMP`, `RANSOMWARE_ENCRYPT`) using supervised `XGBoost`.
4. **Malware Classification Module:** Evaluates binary memory dumps and file streams against multi-rule YARA definitions and entropy models to classify malware family variants.
5. **Phishing Detection Module:** Analyzes email headers, body semantics (`SentenceTransformers`), and domain lookalike Levenshtein distances to intercept credential harvesting attacks.
6. **Fraud Detection Module:** Analyzes login velocity, impossible geographic travel, and session cookie hijacking patterns using rolling statistical windows.
7. **Insider Threat Detection Module:** Monitors abnormal bulk file downloads, after-hours database queries, and unauthorized privilege escalation attempts (`UEBA` models).
8. **User Behavior Analytics (UEBA) Module:** Establishes peer-group baselines for individual users (`Citizen`, `Analyst`, `Admin`), flagging anomalous deviations from historical norms.
9. **Log Analysis Module:** Unsupervised sequence clustering (`DBSCAN` / `LogParser`) across structured system logs to detect error bursts, log tampering, and audit wiping attempts.
10. **Threat Intelligence Correlation Module (`MitreMapper`):** Correlates incoming anomalies against external STIX/TAXII feeds and maps them directly to MITRE ATT&CK v14 Tactics, Techniques, and Procedures (`T1059.001`, `T1003.001`).
11. **Attack Prediction Module:** Uses hidden Markov models and kill-chain trajectory graphs to predict an attacker's next likely lateral move or exfiltration target.
12. **Risk Prediction & Composite Risk Engine:** Aggregates outputs from all 11 upstream models, applying weighted voting and asset criticality multipliers to compute the final score $R_{\text{total}} \in [0.0, 100.0]$.
13. **Incident Prioritization Module:** Categorizes scored incidents into `P1-Critical`, `P2-High`, `P3-Medium`, or `P4-Low`, automating assignment queues for SOC triage teams.
14. **AI Chat Assistant & Report Generation Module (`AiCopilot`):** Transformer-powered reasoning engine (`Mistral-7B-Instruct` fine-tuned / `Transformers`) that synthesizes technical alert clusters into natural language root-cause summaries, answers analyst queries, and writes legal forensic reports.

---

## 3. Model Taxonomy: Machine Learning, Deep Learning & Transformers

To ensure high accuracy across structured tabular metrics, sequential packet streams, and unstructured text logs, AEGIS AI deploys a specialized taxonomy of algorithms across three distinct classes:

| Model Hierarchy | Algorithm & Architecture | Input Data Structure | Primary Objective & Role | Target Latency & Accuracy |
| :--- | :--- | :--- | :--- | :--- |
| **Machine Learning Core** | `IsolationForest` (`Scikit-Learn`)<br>200 Isolation Trees (`iTrees`) | 16-D continuous numerical telemetry vector ($1\text{s}$ sliding window). | Unsupervised statistical anomaly detection. Isolates rapid deviations from baseline operational telemetry. | $\le 1.2\text{ms}$ latency;<br>High throughput bulk filtering. |
| **Machine Learning Core** | `XGBoost Classifier` (`XGBoost 2.0+`)<br>Gradient-Boosted Decision Trees (`depth=6`) | 16-D feature vector + categorical OS/process attributes. | Supervised multi-class taxonomy categorization against known attack behaviors (`C2`, `Ransomware`, `Injection`). | $\le 1.5\text{ms}$ latency;<br>$\ge 98.0\%$ precision on known threats. |
| **Deep Learning Core** | `PyTorch ZeroDayAutoencoder`<br>Deep Feedforward Bottleneck `[16->12->8->4->8->12->16]` | 16-D normalized feature vector $\in [0.0, 1.0]$. | Unsupervised representation learning. Evaluates Mean Squared Error ($\mathcal{L}_{\text{MSE}}$) reconstruction loss to capture unknown zero-days. | $\le 1.8\text{ms}$ latency;<br>$\ge 96.5\%$ zero-day recall. |
| **Deep Learning Core** | `1D-CNN + Bi-LSTM Network sequence Classifier`<br>Convolutional layers coupled with Bidirectional LSTMs | Sliding $60\text{-second}$ temporal sequence matrix of network socket creation rates and packet sizes ($60 \times 16$). | Deep temporal sequence modeling. Detects slow-and-low port scans, multi-stage beaconing, and DNS tunneling over time. | $\le 3.5\text{ms}$ latency;<br>$\ge 95.0\%$ temporal attack recall. |
| **Transformer / NLP Layer**| `AiCopilot Transformer Engine`<br>Fine-tuned `Mistral-7B` / `Llama-3-8B` & `SentenceTransformers` | Ingested SIEM alert clusters, anomaly scores, YARA matches, and MITRE ATT&CK descriptions. | Natural language reasoning. Synthesizes root-cause explanations, recommends exact SOAR containment playbooks, and answers SOC queries. | Sub-$2.0\text{ second}$ generation for comprehensive root-cause analysis. |

---

## 4. Feature Engineering & Preprocessing Matrix

Before any mathematical calculation occurs inside inference engines, raw telemetry from our 9 enterprise sources passes through the **Feature Engineering & Preprocessing Layer**. This layer converts raw, uncoordinated metrics into a clean, normalized **16-Dimensional Numerical Feature Vector (`vector_16d`)** per epoch second:

### 4.1 Normalization & Scaling Techniques
1. **Continuous Numerical Scaling (`Z-Score & Min-Max`):** CPU usage (`cpu_utilization`), RAM allocation (`memory_utilization`), and YARA severity (`yara_match_severity`) are clipped to $[0.0, 100.0]$ and scaled strictly to $[0.0, 1.0]$ via Min-Max scaling:
   $$x_{\text{scaled}} = \frac{x - x_{\text{min}}}{x_{\text{max}} - x_{\text{min}}}$$
2. **Logarithmic Bandwidth Transformation (`Log10`):** Ingress/egress network bytes (`network_bytes_in`, `network_bytes_out`) exhibit extreme exponential variance during bulk file transfers or DDoS attacks. To prevent numerical distortion in neural network weights, bandwidth is log-transformed:
   $$x_{\text{log}} = \log_{10}(x_{\text{bytes}} + 1.0)$$
3. **Temporal Derivative & Velocity Calculation:** Process spawn rate (`process_spawn_rate`) and socket creation rate (`socket_creation_rate`) are computed as first-order derivatives over sliding $1\text{s}$, $10\text{s}$, and $60\text{s}$ windows:
   $$\text{Velocity}(t) = \frac{\Delta \text{Events}}{\Delta t}$$
4. **File Entropy Computation (`Shannon Entropy`):** To detect ransomware precursor encryption before massive file destruction occurs, the system calculates the Shannon entropy $H(X)$ across written file byte blocks:
   $$H(X) = -\sum_{i=1}^{n} P(x_i) \log_2 P(x_i)$$
   Values approaching $H(X) \ge 7.8$ (on an 8-bit scale) trigger an immediate high-entropy ransomware indicator.

### 4.2 The Complete 16-D Feature Vector Specification

| Index | Feature Key Name | Data Type & Range | Mathematical Transformation | Security / Threat Significance |
| :---: | :--- | :---: | :--- | :--- |
| $[0]$ | `cpu_utilization` | Float ($0.0 - 1.0$) | Min-Max scaling of physical CPU allocation percentage. | sustained spikes indicate crypto-mining or active file encryption. |
| $[1]$ | `memory_utilization` | Float ($0.0 - 1.0$) | Min-Max scaling of physical RAM allocation percentage. | Spikes flag buffer overflow attempts or LSASS memory dumping. |
| $[2]$ | `process_spawn_rate` | Float ($0.0 - 1.0$) | Normalized first derivative of process creation $\frac{d(P)}{dt}$. | High rate ($> 15\text{/s}$) flags fork-bombing or automated script loops. |
| $[3]$ | `socket_creation_rate`| Float ($0.0 - 1.0$) | Normalized first derivative of socket creation $\frac{d(S)}{dt}$. | High rate ($> 30\text{/s}$) flags port sweeps or C2 beacon enumeration. |
| $[4]$ | `failed_login_velocity`| Float ($0.0 - 1.0$) | Normalized rolling $60\text{s}$ sum of failed auth attempts per UUID. | Velocity $> 5\text{/min}$ indicates brute-force or credential stuffing. |
| $[5]$ | `file_entropy_score` | Float ($0.0 - 1.0$) | Shannon entropy calculation $H(X) / 8.0$. | Values $> 0.97$ ($H \ge 7.8$) indicate high-speed ransomware encryption. |
| $[6]$ | `network_bytes_in` | Float ($0.0 - 1.0$) | Min-Max scaling of log-transformed ingress $\log_{10}(\text{in} + 1)$. | Large ingress volumes indicate stage-2 payload download from C2. |
| $[7]$ | `network_bytes_out` | Float ($0.0 - 1.0$) | Min-Max scaling of log-transformed egress $\log_{10}(\text{out} + 1)$. | Abnormal egress spikes indicate unauthorized database exfiltration. |
| $[8]$ | `dns_query_frequency` | Float ($0.0 - 1.0$) | Normalized unique DNS queries per epoch second. | High frequency with long TXT queries flags DNS tunneling (`T1071.004`). |
| $[9]$ | `privilege_escalation`| Binary ($0.0 \text{ or } 1.0$) | Boolean indicator if `sudo`, `runas`, or `SeDebugPrivilege` invoked. | Flags attempts to elevate rights from standard user to `root`/`SYSTEM`. |
| $[10]$ | `unsigned_binary_exec`| Binary ($0.0 \text{ or } 1.0$) | Boolean indicator if an unsigned binary executed (`eBPF`/`ESF`). | Flags execution of unauthorized shellcode or downloaded trojans. |
| $[11]$ | `registry_mutation_rate`| Float ($0.0 - 1.0$) | Normalized rate of modifications to Windows Run keys/services. | Flags persistence establishment across system reboots. |
| $[12]$ | `failed_api_auth_rate`| Float ($0.0 - 1.0$) | Normalized rate of HTTP `401`/`403` errors generated by IP. | Flags API fuzzing, token guessing, and unauthorized endpoint scans. |
| $[13]$ | `yara_match_severity` | Float ($0.0 - 1.0$) | Normalized severity weight of matched memory YARA rules. | Direct confirmation of known memory trojans (`LSASS`, `CobaltStrike`). |
| $[14]$ | `mitre_ttp_weight` | Float ($0.0 - 1.0$) | Normalized risk weight of matched MITRE ATT&CK TTPs (`MitreMapper`). | Quantifies overall tactical progress along the cyber kill chain. |
| $[15]$ | `offline_buffer_backlog`| Float ($0.0 - 1.0$) | Normalized pending record count in `~/.aegis/agent_buffer.db`. | High backlog indicates intentional network severing during lateral move. |

---

## 5. Composite Risk Engine & Mathematical Formulation

The **Composite Risk Engine** aggregates outputs from our unsupervised statistical model ($S_{\text{IF}}$), supervised classifier ($S_{\text{XGB}}$), zero-day autoencoder ($S_{\text{AE}}$), MITRE TTP correlator ($S_{\text{TTP}}$), and YARA evaluation engine ($S_{\text{YARA}}$) to compute a single, unified, highly reliable **Composite Risk Score ($R_{\text{total}} \in [0.0, 100.0]$)**:

### 5.1 Exact Mathematical Formulation
$$R_{\text{total}} = \min\left(100.0, \quad M_{\text{asset}} \times \left[ \alpha S_{\text{IF}} + \beta S_{\text{XGB}} + \gamma S_{\text{AE}} + \delta S_{\text{TTP}} + \epsilon S_{\text{YARA}} \right] \right)$$

Where:
* $S_{\text{IF}} \in [0.0, 100.0]$: Outlier anomaly score derived from `Isolation Forest` path lengths.
* $S_{\text{XGB}} \in [0.0, 100.0]$: Maximum softmax classification probability across malicious taxonomy classes (`XGBoost`).
* $S_{\text{AE}} \in [0.0, 100.0]$: Normalized Mean Squared Error ($\mathcal{L}_{\text{MSE}}$) reconstruction loss (`PyTorch Autoencoder`).
* $S_{\text{TTP}} \in [0.0, 100.0]$: Cumulative severity weight of active MITRE ATT&CK TTPs (`MitreMapper`).
* $S_{\text{YARA}} \in [0.0, 100.0]$: Binary or graduated match score of embedded YARA memory evaluation rules.
* **Calibrated Ensemble Weights:**
  * $\alpha = 0.20$ (Statistical Anomaly Weight)
  * $\beta = 0.30$ (Supervised Behavioral Weight)
  * $\gamma = 0.35$ (Zero-Day Reconstruction Weight — highest priority to prevent zero-day misses)
  * $\delta = 0.10$ (MITRE TTP Context Weight)
  * $\epsilon = 0.05$ (YARA Direct Signature Weight)
* **Dynamic Asset Criticality Multiplier ($M_{\text{asset}} \in [1.0, 2.0]$):**
  * $M_{\text{asset}} = 1.0$: Standard employee workstation or citizen portal session.
  * $M_{\text{asset}} = 1.3$: Internal application server or secondary database.
  * $M_{\text{asset}} = 1.6$: Active SOC analyst workstation or authentication gateway.
  * $M_{\text{asset}} = 2.0$: Domain Controller, TimescaleDB Master, MinIO Evidence Vault, or Police Headquarters C2 node.

### 5.2 Severity Tier & Operational Action Matrix

| Composite Score ($R_{\text{total}}$) | Assigned Severity Tier | Automated System Action & SOAR Playbook Execution | SOC Analyst Workflow |
| :---: | :--- | :--- | :--- |
| **$0.0 - 59.9$** | **BENIGN / NORMAL** | Record persisted to `TimescaleDB` (`telemetry_events`) for baseline calculation and weekly retraining. No alert generated. | No action required. Telemetry visible across general dashboard graphs. |
| **$60.0 - 79.9$** | **WARNING / TRIAGE** | Logged to `siem_alerts`. Event broker broadcasts yellow WebSocket toast (`/api/websockets/alerts`) across SOC UI within $< 50\text{ms}$. | Analyst reviews alert; `AiCopilot` automatically generates MITRE TTP enrichment summary and potential root-cause narrative. |
| **$80.0 - 89.9$** | **HIGH / CRITICAL** | Flashing red high-priority WebSocket alert broadcasted. `AiCopilot` synthesizes immediate root-cause report and containment options. | `SOC_Lead` or `Analyst` prompted with one-click SOAR execution buttons (`ISOLATE_HOST`, `TERMINATE_PID`). |
| **$90.0 - 100.0$** | **EMERGENCY / ZERO-DAY** | **Autonomous SOAR Execution:** `SoarService` writes `ISOLATE_HOST` directly to target agent's Redis command queue (`soar:commands:{uuid}`). | Endpoint instantly enforces OS firewall quarantine ($< 3.0\text{s}$ MTTC), kills rogue PIDs, and updates UI status to **QUARANTINED**. |

---

## 6. Threat Intelligence Correlation Engine (`MitreMapper`)

The **Threat Intelligence Correlation Engine (`MitreMapper`)** bridges the gap between raw statistical numbers and actionable cyber warfare intelligence. When the core ensemble produces an anomaly score $\ge 60.0$, `MitreMapper` evaluates the event against our embedded graph of STIX/TAXII IOCs and MITRE ATT&CK v14 matrices:

```mermaid
graph LR
    Alert([Raw Anomaly Alert Score >= 60.0]) --> Parse[Extract Process Cmdline, Sockets & Hashes]
    
    Parse --> CheckIOC{Hash / IP / Domain Match?}
    CheckIOC -->|Match Found| EnrichIOC[Attach STIX/TAXII Campaign & Threat Actor Name]
    CheckIOC -->|No Match| CheckTTP[Evaluate Behavioral Regex & Syscall Rules]
    
    EnrichIOC --> CheckTTP
    CheckTTP -->|T1059.001 PowerShell| Tag1[Enrich: Execution via PowerShell]
    CheckTTP -->|T1003.001 LSASS Dump| Tag2[Enrich: Credential Dumping LSASS]
    CheckTTP -->|T1071.004 DNS C2| Tag3[Enrich: Command & Control DNS Tunneling]
    
    Tag1 & Tag2 & Tag3 ---> WeightCalc[Compute S_ttp Weight & Update R_total]
    WeightCalc ---> CopilotInput[Pass Enriched Graph to AiCopilot Transformer]
```

---

## 7. Model Inputs & Model Outputs (Strict Contracts)

All AI microservices communicate via standardized, strictly typed JSON / Pydantic schemas over REST and Redis queues:

### 7.1 Input Schema Contract (`TelemetryFeatureVector`)
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "TelemetryFeatureVector",
  "type": "object",
  "properties": {
    "agent_uuid": { "type": "string", "format": "uuid", "example": "4d930266-9a99-4c8e-8e50-2d6f1a8e1b33" },
    "timestamp_utc": { "type": "integer", "format": "int64", "example": 1784534400000 },
    "hostname": { "type": "string", "example": "hq-linux-srv-01" },
    "os_type": { "type": "string", "enum": ["Linux", "Windows", "macOS"], "example": "Linux" },
    "asset_criticality_multiplier": { "type": "number", "minimum": 1.0, "maximum": 2.0, "example": 1.6 },
    "vector_16d": {
      "type": "array",
      "items": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
      "minItems": 16,
      "maxItems": 16,
      "example": [0.85, 0.42, 0.91, 0.78, 0.60, 0.12, 0.45, 0.88, 0.95, 1.0, 1.0, 0.30, 0.65, 0.0, 0.80, 0.0]
    }
  },
  "required": ["agent_uuid", "timestamp_utc", "hostname", "os_type", "asset_criticality_multiplier", "vector_16d"]
}
```

### 7.2 Output Schema Contract (`ModelInferenceResult`)
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "ModelInferenceResult",
  "type": "object",
  "properties": {
    "inference_id": { "type": "string", "format": "uuid", "example": "9f8a3c11-4b22-4d1e-9a88-1c2b3d4e5f66" },
    "agent_uuid": { "type": "string", "format": "uuid", "example": "4d930266-9a99-4c8e-8e50-2d6f1a8e1b33" },
    "timestamp_utc": { "type": "integer", "format": "int64", "example": 1784534400003 },
    "inference_latency_ms": { "type": "number", "example": 3.82 },
    "scores": {
      "type": "object",
      "properties": {
        "isolation_forest_score": { "type": "number", "minimum": 0.0, "maximum": 100.0, "example": 88.4 },
        "xgboost_probability": { "type": "number", "minimum": 0.0, "maximum": 100.0, "example": 92.1 },
        "autoencoder_mse_loss": { "type": "number", "minimum": 0.0, "maximum": 100.0, "example": 95.6 },
        "mitre_ttp_weight": { "type": "number", "minimum": 0.0, "maximum": 100.0, "example": 80.0 },
        "yara_severity": { "type": "number", "minimum": 0.0, "maximum": 100.0, "example": 0.0 }
      },
      "required": ["isolation_forest_score", "xgboost_probability", "autoencoder_mse_loss", "mitre_ttp_weight", "yara_severity"]
    },
    "composite_risk_score": { "type": "number", "minimum": 0.0, "maximum": 100.0, "example": 94.2 },
    "severity_tier": { "type": "string", "enum": ["BENIGN", "WARNING", "CRITICAL", "EMERGENCY_ZERO_DAY"], "example": "EMERGENCY_ZERO_DAY" },
    "classified_threat_taxonomy": { "type": "string", "example": "ZERO_DAY_PROCESS_INJECTION_C2" },
    "mitre_ttp_matches": {
      "type": "array",
      "items": { "type": "string" },
      "example": ["T1055 - Process Injection", "T1071.004 - DNS Command and Control"]
    },
    "recommended_soar_action": { "type": "string", "enum": ["NONE", "LOG_ONLY", "ALERT_ANALYST", "ISOLATE_HOST", "TERMINATE_PID"], "example": "ISOLATE_HOST" }
  },
  "required": ["inference_id", "agent_uuid", "timestamp_utc", "inference_latency_ms", "scores", "composite_risk_score", "severity_tier", "classified_threat_taxonomy", "mitre_ttp_matches", "recommended_soar_action"]
}
```

---

## 8. Master AI Pipeline Architecture (Training, Inference & Retraining)

AEGIS AI separates the AI lifecycle into three distinct, highly optimized architectural pipelines to prevent heavy training calculations from degrading real-time inference latency:

```mermaid
graph TB
    subgraph Pipeline_Training [Pipeline A: Offline Batch Training Pipeline]
        T_DB[(TimescaleDB Historical Hypertables 90-Day)] --> T_Extract[Batch Data Extraction & Stratified Sampling]
        T_Extract --> T_Balance[Dataset Balancing 85% Benign / 15% Synthetic Attack]
        T_Balance --> T_Split[Train 70% / Validation 15% / Test 15% Split]
        T_Split --> T_Fit[Fit IsolationForest & XGBoost & PyTorch Autoencoder]
        T_Fit --> T_Eval{Verify Holdout SLAs Recall >= 96.5%?}
        T_Eval -->|Failed SLA| T_Tune[Hyperparameter Tuning & Re-weighting]
        T_Tune --> T_Fit
        T_Eval -->|Passed SLA| T_Export[Export ONNX model.onnx & TorchScript autoencoder.pt]
        T_Export --> T_Registry[(MinIO AI Model Registry Versioned Vault)]
    end

    subgraph Pipeline_Inference [Pipeline B: Real-Time Sub-4.5ms Inference Pipeline]
        I_Ingest[FastAPI /api/v1/endpoints/telemetry mTLS payload] --> I_Clean[Data Cleaning Imputation & UTC Check]
        I_Clean --> I_Vec[Feature Engineering 16-D Normalized Vector]
        I_Vec --> I_Workers[Concurrent ONNX / TorchScript Workers IsolationForest + XGB + Autoencoder]
        I_Workers --> I_Risk[Composite Risk Engine Formula R_total calculation]
        I_Risk --> I_Check{Composite Score R_total >= 80.0?}
        I_Check -->|No Score < 80| I_Persist[Persist to TimescaleDB & Log Baseline]
        I_Check -->|Yes Score >= 80| I_Alert[Publish WebSocket Alert Toast < 50ms]
        I_Alert --> I_Copilot[AiCopilot NLP Root-Cause Summary Generation]
        I_Alert --> I_Soar[SoarService Push ISOLATE_HOST to Redis Queue < 3.0s MTTC]
    end

    subgraph Pipeline_Retraining [Pipeline C: Continuous Automated Retraining Pipeline]
        R_Drift[Weekly Kolmogorov-Smirnov Statistical Drift Check] --> R_Check{Drift p-value < 0.05 or FPR > 1.2%?}
        R_Check -->|No Drift| R_Idle[Maintain Current Production Models]
        R_Check -->|Drift Detected| R_Trigger[Trigger Airflow / Celery Retraining DAG]
        R_Trigger --> Pipeline_Training
        T_Registry -->|Blue-Green Rolling Container Swap| I_Workers
    end
```

### 8.1 Pipeline A: Offline Batch Training Pipeline
* **Data Extraction:** Extracts 90 days of historical `telemetry_events` from `TimescaleDB`.
* **Stratified Balancing:** Balances data into $85\%$ benign baseline vs. $15\%$ historical/synthetic attack matrices (`Atomic Red Team`). Splits data into `70% Train`, `15% Validation`, and `15% Holdout Test`.
* **Model Fitting & SLA Verification:** Fits `IsolationForest`, `XGBoost`, and `PyTorch Autoencoder`. Evaluates against holdout validation sets. If Recall $< 96.5\%$ or False Positives $> 1.2\%$, the pipeline rejects the checkpoint and triggers automated hyperparameter tuning.
* **Serialization & Registry:** Verified models are exported to `ONNX` (`model.onnx`) and `TorchScript` (`autoencoder.pt`) and committed to the immutable `MinIO AI Model Registry` with SHA-256 integrity verification.

### 8.2 Pipeline B: Real-Time Sub-4.5ms Inference Pipeline
* **Ingestion & Vectorization:** Endpoint telemetry strikes `FastAPI`, undergoes missing-value imputation and UTC validation, and transforms into the normalized 16-D vector ($< 0.8\text{ms}$).
* **Concurrent Worker Execution:** Stateless `ONNX Runtime` and `PyTorch` C++ backend workers execute `IsolationForest`, `XGBoost`, and `Autoencoder` inference concurrently across multi-core CPU/GPU threads ($< 2.5\text{ms}$).
* **Risk Engine & Response Execution:** Composite Risk Score is computed ($< 0.5\text{ms}$). Total latency is sub-$4.5\text{ms}$. If $\text{Score} \ge 80.0$, the system simultaneously writes to TimescaleDB, broadcasts high-priority WebSocket alerts ($< 50\text{ms}$), invokes `AiCopilot`, and pushes `ISOLATE_HOST` to the target agent's Redis command queue ($< 3.0\text{s}$ MTTC).

### 8.3 Pipeline C: Continuous Automated Retraining Pipeline
* **Automated Drift Detection:** Every Sunday at 02:00 UTC, a background Celery worker executes a two-sample **Kolmogorov-Smirnov (K-S) statistical test** comparing the past week's production feature distributions against the baseline training distribution.
* **Retraining Trigger:** If the K-S test $p\text{-value} < 0.05$ (statistically significant drift) or the rolling False Positive Rate exceeds $1.2\%$, the Celery worker triggers an automated training pipeline (`Pipeline A`).
* **Blue-Green Container Hot-Swapping:** Once new ONNX/TorchScript models pass holdout verification, Docker container orchestration executes a rolling blue-green deployment. Inference workers swap memory models with zero downtime, maintaining continuous mTLS keepalives and zero dropped logs.

---

## 9. AI Microservices Container Topology

To guarantee scalability and fault tolerance under high load, AI capabilities are packaged as four decoupled, containerized microservices running inside our enterprise `Docker Compose` / `Kubernetes` orchestration stack:

```mermaid
graph TB
    subgraph Gateway_Tier [API Gateway Layer]
        API[FastAPI Ingestion Router /api/v1/endpoints/telemetry]
    end

    subgraph AI_Microservices_Tier [Stateless AI Microservices Containers]
        SRV_INF[ai-inference-service<br>ONNX Runtime + PyTorch Workers<br>Executes Sub-4.5ms Real-Time Inference]
        SRV_TRN[ai-training-service<br>GPU/CPU Celery Batch Workers<br>Executes Pipeline A Batch Training & Drift Check]
        SRV_COP[ai-copilot-service<br>Transformer & SentenceTransformers<br>Executes NLP Root-Cause & Playbook Generation]
    end

    subgraph Storage_Broker_Tier [Stateful Persistence & Brokers]
        TSDB[(TimescaleDB Hypertables)]
        REDIS[(Redis Async Cluster & Pub/Sub)]
        MINIO[(MinIO AI Model Registry & Evidence Vault)]
    end

    API ===>|Inference Request Payload| SRV_INF
    SRV_INF ===>|ModelInferenceResult JSON| API
    SRV_INF -.->|Read Cached Models| MINIO
    
    SRV_TRN <===>|Batch Query 90-Day Telemetry| TSDB
    SRV_TRN ===>|Commit New model.onnx & pt| MINIO
    SRV_TRN -.->|Trigger Rolling Hot-Swap| SRV_INF
    
    API <===>|Alert Context / Chat Queries| SRV_COP
    SRV_COP <===>|Fetch Historical MITRE / Log Context| TSDB & REDIS
```

### 9.1 Microservices Responsibility Map
1. **`ai-inference-service` (`Port 8001`):** Highly optimized, stateless Python/C++ container running `ONNX Runtime` and `PyTorch` inference engines under multi-process `Uvicorn` workers. Handles $100\%$ of real-time 16-D feature evaluation and composite risk calculation.
2. **`ai-training-service` (`Celery Worker`):** Background batch processing container equipped with GPU acceleration (`CUDA` compatible). Executes historical data extraction, dataset balancing, model fitting, and K-S drift evaluations without consuming API gateway CPU resources.
3. **`ai-copilot-service` (`Port 8002`):** Dedicated Natural Language Processing container housing `Mistral-7B-Instruct` / `SentenceTransformers` embeddings. Handles asynchronous root-cause narrative synthesis, MITRE ATT&CK reasoning, and interactive SOC analyst chat queries.
4. **`ai-model-registry` (`MinIO Bucket /aegis-ai-models/`):** Version-controlled object storage repository housing exact immutable snapshots of trained models (`v1.0.0/model.onnx`, `v1.0.0/autoencoder.pt`, `v1.0.0/metrics.json`) ensuring full reproducibility and audit trail verification.

---

## 10. Enterprise Scalable Folder Structure

To ensure maximum maintainability, clean separation of concerns, and compliance with our **DEVELOPMENT RULES**, the AI ecosystem inside our project directory is architected with strict directory segregation:

```text
CyberProtectionTool/
├── backend/
│   ├── app/
│   │   ├── ai_engines/                    # Core AI / ML Algorithms & Inference Implementations
│   │   │   ├── __init__.py
│   │   │   ├── anomaly_scorer.py          # Scikit-Learn IsolationForest engine & scoring logic
│   │   │   ├── behavioral_classifier.py   # XGBoost multi-class taxonomy classifier engine
│   │   │   ├── zero_day_autoencoder.py    # PyTorch Deep Autoencoder architecture & MSE loss calculation
│   │   │   ├── sequence_classifier.py     # 1D-CNN + Bi-LSTM temporal sequence evaluation engine
│   │   │   ├── ai_copilot.py              # Transformer / SentenceTransformers NLP reasoning & chat engine
│   │   │   └── ensemble_voter.py          # Composite Risk Engine weighted formula & threshold evaluation
│   │   │
│   │   ├── ai_services/                   # Domain AI Services, Feature Engineering & Pipeline Managers
│   │   │   ├── __init__.py
│   │   │   ├── feature_engineering/       # Data Cleaning, Preprocessing & Vector Transformation
│   │   │   │   ├── __init__.py
│   │   │   │   ├── cleaner.py             # Forward-fill imputation, outlier clipping & UTC normalization
│   │   │   │   ├── scaler.py              # Z-score, Min-Max scaling & Log10 bandwidth transformations
│   │   │   │   └── vector_builder.py      # 16-Dimensional continuous feature vector matrix assembly
│   │   │   │
│   │   │   ├── pipelines/                 # Training, Inference & Continuous Retraining Pipeline Controllers
│   │   │   │   ├── __init__.py
│   │   │   │   ├── inference_pipeline.py  # Real-time sub-4.5ms orchestration and SLA enforcement
│   │   │   │   ├── training_pipeline.py   # Offline 90-day extraction, stratified balancing & model fitting
│   │   │   │   └── retraining_pipeline.py # Celery weekly drift checker (K-S test) & hot-swap trigger
│   │   │   │
│   │   │   ├── risk_engine/               # Risk Prediction, Asset Criticality & MITRE Correlation
│   │   │   │   ├── __init__.py
│   │   │   │   ├── composite_scorer.py    # R_total mathematical formula and severity tier assignment
│   │   │   │   ├── asset_multiplier.py    # Dynamic asset criticality weighting (M_asset 1.0 - 2.0)
│   │   │   │   └── mitre_mapper.py        # MITRE ATT&CK v14 TTP correlation and STIX/TAXII enrichment
│   │   │   │
│   │   │   └── registry/                  # AI Model Versioning, ONNX Export & MinIO Storage Hooks
│   │   │       ├── __init__.py
│   │   │       ├── model_loader.py        # Hot-reloading in-memory ONNX Runtime / TorchScript weights
│   │   │       ├── model_exporter.py      # ONNX/TorchScript serialization and SHA-256 hash computation
│   │   │       └── registry_client.py     # MinIO bucket hooks (/aegis-ai-models) & audit logging
│   │   │
│   │   ├── schemas/
│   │   │   ├── ai_schemas.py              # Strict Pydantic v2 validation contracts (TelemetryFeatureVector)
│   │   │   └── ...
│   │   └── ...
│   │
│   └── tests/
│       ├── ai/                            # Comprehensive Automated Verification Suite for AI Layer
│       │   ├── test_feature_builder.py    # Unit tests validating 16-D vector math and entropy bounds
│       │   ├── test_isolation_forest.py   # Unit tests validating statistical outlier scoring SLAs
│       │   ├── test_xgboost_classifier.py # Unit tests validating taxonomy classification precision
│       │   ├── test_autoencoder_mse.py    # Unit tests validating zero-day reconstruction loss MSE
│       │   ├── test_composite_risk.py     # Unit tests verifying exact R_total formula and severity tiers
│       │   ├── test_inference_pipeline.py # Performance benchmarking asserting sub-4.5ms execution latency
│       │   └── test_drift_detection.py    # Integration tests verifying K-S drift triggers and retraining DAG
│       └── ...
├── docs/
│   ├── AI_Architecture_Specification_AEGIS_AI.md  # Master Permanent Copy of this AI Architecture Spec
│   └── ...
└── ...
```

---
**END OF AI ARCHITECTURE & SYSTEM DESIGN SPECIFICATION**  
*Document Reference: AEGIS-ARCH-AI-2026-V1.0 — Approved for Engineering Step 4 Review*
