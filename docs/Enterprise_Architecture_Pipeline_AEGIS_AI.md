# ENTERPRISE ARCHITECTURE & AI DATA PIPELINE SPECIFICATION
## AEGIS AI — Enterprise AI-Powered Cyber Defense Platform
**Document Reference:** AEGIS-ARCH-PIPE-2026-V2.0  
**Status:** Approved for Engineering Phase 3 Review  
**Author:** Enterprise Cyber Security Architecture & Engineering Practice (CTO Office)  
**Target Client:** Police Headquarters Cyber Security Department & Critical Infrastructure  
**Compliance Standards:** IEEE 1471-2000, ISO/IEC 42010, NIST SP 800-190, MITRE ATT&CK v14  

---

## Table of Contents
1. [Executive Overview & Architectural Philosophy](#1-executive-overview--architectural-philosophy)
2. [End-to-End Enterprise Data Pipeline Hierarchy](#2-end-to-end-enterprise-data-pipeline-hierarchy)
3. [Stage 1: Multi-Source Telemetry & Event Ingestion (9 Sources)](#3-stage-1-multi-source-telemetry--event-ingestion-9-sources)
4. [Stage 2: Raw Security Data Lake Layer (`TimescaleDB` + `MinIO`)](#4-stage-2-raw-security-data-lake-layer-timescaledb--minio)
5. [Stage 3: Data Cleaning & Normalization Engine](#5-stage-3-data-cleaning--normalization-engine)
6. [Stage 4: Feature Engineering & Vector Transformation (16-D Vector)](#6-stage-4-feature-engineering--vector-transformation-16-d-vector)
7. [Stage 5: Training Dataset Formulation & Stratification](#7-stage-5-training-dataset-formulation--stratification)
8. [Stage 6: Machine Learning Core & Ensemble Training](#8-stage-6-machine-learning-core--ensemble-training)
9. [Stage 7: Model Evaluation & Verification SLAs](#9-stage-7-model-evaluation--verification-slas)
10. [Stage 8: Production Deployment & Containerization](#10-stage-8-production-deployment--containerization)
11. [Stage 9: Real-Time Prediction & Autonomous SOAR Containment](#11-stage-9-real-time-prediction--autonomous-soar-containment)
12. [Master Enterprise Architecture Diagram](#12-master-enterprise-architecture-diagram)

---

## 1. Executive Overview & Architectural Philosophy

In response to our Phase 1 Software Requirements Specification (`AEGIS-SRS-GOV-2026-V1.0`), this document formalizes **Step 3: Enterprise Architecture & AI Data Pipeline Blueprint**. To defeat modern Advanced Persistent Threats (APTs), zero-day ransomware, and polymorphic malware, AEGIS AI unifies nine distinct enterprise telemetry sources into an immutable, high-throughput **Raw Security Data Lake**, feeding a continuous machine learning lifecycle that culminates in **Real-Time Threat Prediction and Sub-3-Second Autonomous Containment**.

Our architecture strictly adheres to **Zero Trust principles** and **Defense-in-Depth engineering**. Every single telemetry record is cryptographically authenticated via mutual TLS (`mTLS 1.3`) and dynamic HMAC-SHA256 headers before touching our ingestion pipeline, ensuring total resilience against replay attacks, data injection, and distributed denial of service (DDoS) saturation.

---

## 2. End-to-End Enterprise Data Pipeline Hierarchy

The following architectural hierarchy illustrates how raw, uncoordinated security events from nine disparate enterprise vectors are ingested, purified, engineered, trained, and executed in production across our microservice ecosystem:

```mermaid
graph TD
    subgraph Sources [Stage 1: Enterprise Telemetry Sources 9 Vectors]
        S1[1. Users Identity & MFA Logs]
        S2[2. Servers OS Syscalls & Processes]
        S3[3. Applications API Access & Status]
        S4[4. Network Sockets & PCAP Streams]
        S5[5. Firewall Dropped Packets & Rules]
        S6[6. Endpoints Linux/Win/Mac Sensors]
        S7[7. Cloud IAM & Storage Metadata]
        S8[8. Threat Intelligence STIX/TAXII/YARA]
        S9[9. Logs Structured JSON & Audit]
    end

    subgraph Edge [Zero Trust Edge Gateway]
        Ingest[FastAPI mTLS Ingestion Router /api/v1/endpoints/telemetry]
    end

    subgraph DataLake [Stage 2: Raw Security Data Lake]
        TSDB[(TimescaleDB Hypertables Partitioned by Time/UUID)]
        MinIO[(MinIO Object Store Immutable Evidence Bucket)]
    end

    subgraph Preprocessing [Stage 3 & 4: Cleaning & Feature Engineering]
        Clean[Stage 3: Data Cleaning Imputation & UTC Normalization]
        Feat[Stage 4: Feature Engineering 16-D Feature Vector Matrix]
    end

    subgraph Lifecycle [Stage 5, 6 & 7: AI Model Training & Evaluation]
        TrainSet[Stage 5: Training Dataset Stratified Split & Balancing]
        ML[Stage 6: Machine Learning Ensemble IF + XGB + PyTorch AE]
        Eval[Stage 7: Evaluation Precision / Recall / F1 / ROC-AUC]
    end

    subgraph Execution [Stage 8 & 9: Production Inference & Response]
        Deploy[Stage 8: Production Deployment Docker Workers & ONNX]
        Predict[Stage 9: Real-Time Prediction sub-4.5ms Inference]
        SOAR[Autonomous SOAR Containment ISOLATE_HOST < 3.0s]
    end

    S1 & S2 & S3 & S4 & S5 & S6 & S7 & S8 & S9 ===>|mTLS + HMAC Signature| Ingest
    Ingest ===> TSDB & MinIO
    TSDB ---> Clean
    Clean ---> Feat
    Feat ---> TrainSet
    TrainSet ---> ML
    ML ---> Eval
    Eval ---> Deploy
    Deploy ---> Predict
    Predict ===>|Composite Score >= 80| SOAR
    Predict -.->|Active Feedback Loop| TSDB
```

---

## 3. Stage 1: Multi-Source Telemetry & Event Ingestion (9 Sources)

The platform ingests events across nine critical security layers without creating siloed point solutions. All incoming payloads pass through our unified `FastAPI` ingestion edge (`/api/v1/endpoints/telemetry` and `/api/v1/siem/ingest`), validated by strict `Pydantic v2` schemas:

1. **Users (`Users`):**  
   * *Telemetry Content:* Zero Trust authentication attempts, JWT session rotation logs, `Argon2id` verification failures, Time-Based One-Time Password (`TOTP`) challenges, and role elevation requests (`SOC_Lead`, `Analyst`, `Forensics`).  
   * *Threat Focus:* Brute-force attacks, impossible travel anomalies, credential stuffing, and unauthorized privilege escalation.
2. **Servers (`Servers`):**  
   * *Telemetry Content:* Kernel-level syscall traces (`sys_enter_execve`, `sys_enter_fork`), process spawning hierarchies, parent-child PID relationships, and system daemon status across production Linux and Windows server farms.  
   * *Threat Focus:* Living-off-the-land (LotL) binary abuse, rootkit installation, unauthorized cron/service creation, and memory injection.
3. **Applications (`Applications`):**  
   * *Telemetry Content:* REST API access tokens, HTTP response status codes (`401 Unauthorized`, `403 Forbidden`, `500 Internal Error`), GraphQL query depths, and Cross-Origin Resource Sharing (`CORS`) violations.  
   * *Threat Focus:* SQL injection (`SQLi`), command injection, path traversal (`../../`), Broken Object Level Authorization (BOLA), and web scraping.
4. **Network (`Network`):**  
   * *Telemetry Content:* Active TCP/UDP socket creation (`sys_enter_socket`), DNS query logs, protocol indicators (`SYN`, `ACK`, `FIN`), connection velocity, and full packet capture (`.pcap`) streams.  
   * *Threat Focus:* TCP SYN-scan port sweeping, DNS tunneling (`T1071.004`), Command and Control (`C2`) beaconing, and lateral sub-net traversal.
5. **Firewall (`Firewall`):**  
   * *Telemetry Content:* Edge host drop/reject logs from Linux `iptables`/`nftables`, Windows Firewall COM state, macOS `pf` rules, and rate-limited connection attempts.  
   * *Threat Focus:* Perimeter breach attempts, distributed port scans, IP spoofing, and verification of automated quarantine enforcement.
6. **Endpoints (`Endpoints`):**  
   * *Telemetry Content:* Multi-OS sensor heartbeats, agent UUID signatures, hardware resource utilization (CPU, RAM, disk I/O), local SQLite buffer (`~/.aegis/agent_buffer.db`) offline sync payloads, and file system mutations.  
   * *Threat Focus:* Endpoint tampering, sensor killing, ransomware precursor file encryption spikes, and unauthorized USB/storage mounting.
7. **Cloud (`Cloud`):**  
   * *Telemetry Content:* Cloud IAM assume-role events, MinIO bucket policy modifications, object access tokens, and container runtime security metrics.  
   * *Threat Focus:* Cloud metadata service (`IMDSv2`) exfiltration, S3/MinIO bucket dumping, container escape attempts, and unauthorized API key rotation.
8. **Threat Intelligence (`Threat Intelligence`):**  
   * *Telemetry Content:* Automated ingestion of external STIX/TAXII feeds, MITRE ATT&CK v14 Tactics/Techniques signatures (`MitreMapper`), and enterprise YARA rule matches (`Trojan.LSASS.MemoryDump`, `CobaltStrike.Beacon`).  
   * *Threat Focus:* Known malicious IP correlation, hash-based Indicator of Compromise (`IOC`) matching, and historical campaign tracking.
9. **Logs (`Logs`):**  
   * *Telemetry Content:* Structured JSON system logs, syslog streams, application error backtraces, and immutable database audit trails (`audit_logs`).  
   * *Threat Focus:* Audit log wiping, tamper attempts, administrative policy violations, and compliance non-conformity.

---

## 4. Stage 2: Raw Security Data Lake Layer (`TimescaleDB` + `MinIO`)

All ingested telemetry bypasses transient memory buffers and is committed immediately to our dual-engine **Raw Security Data Lake** to guarantee absolute evidentiary persistence:

### 4.1 Relational Time-Series Hypertables (`TimescaleDB` / `PostgreSQL`)
* **Architecture:** Structured and semi-structured JSON telemetry payloads are stored in `telemetry_events` and `siem_alerts` hypertables.
* **Partitioning Strategy:** Automatically partitioned across two dimensions: **Time** ($1\text{-day}$ compressed chunks) and **Endpoint UUID** (`hash` partitioning across 16 logical buckets).
* **Compression & Retention:** Chunks older than 7 days undergo native time-series compression (90% disk reduction), ensuring sub-$15\text{ms}$ write throughput at sustained speeds of $\ge 25,000\text{ events/sec}$.

### 4.2 Immutable Evidentiary Object Vault (`MinIO` S3-Compatible)
* **Architecture:** Unstructured binary evidence dumps (`lsass_dump.dmp`, `.pcap` packet streams, malware samples) are uploaded via multipart streams to isolated MinIO buckets (`aegis-forensic-evidence`).
* **Cryptographic Chain of Custody:** The streaming handler computes `SHA-256` and `MD5` hashes concurrently on the byte stream without buffering the $2\text{ GB}$ file in RAM.
* **Retention Lock:** Objects are assigned an immutable **Write-Once-Read-Many (WORM)** retention lock preventing modification, overwriting, or deletion by any role during active investigations.

---

## 5. Stage 3: Data Cleaning & Normalization Engine

Before raw data enters the feature engineering pipeline, the **Data Cleaning & Normalization Engine** sanitizes and standardizes all records:

* **Missing Value Imputation:** Missing continuous metrics (e.g., transient CPU/RAM dropouts) are imputed using forward-fill (`ffill`) bounded to a maximum window of 30 seconds. If missing periods exceed 30 seconds, the event is tagged with an `ANOMALOUS_DROPOUT` flag.
* **Outlier Clipping (Winsorization):** Extreme hardware resource spikes ($> 100\%$ CPU due to reporting glitches) are clipped to standardized physical bounds $[0.0, 100.0]$ to prevent numerical overflow in neural autoencoder tensor layers.
* **Universal UTC Timestamp Normalization:** Every ingested record timestamp (`agent_timestamp`, `server_timestamp`) is converted strictly to epoch milliseconds (`UTC`). Requests exhibiting clock drift exceeding $\pm30\text{ seconds}$ from backend UTC time are rejected immediately at the API gateway as potential replay attacks.
* **Structured Flattening:** Nested JSON payloads (`event_payload`) are flattened into strict schema keys via `Pydantic v2` interceptors before passing into numerical matrix builders.

---

## 6. Stage 4: Feature Engineering & Vector Transformation (16-D Vector)

The cleaned event data is transformed into a standardized **16-Dimensional Numerical Feature Vector (`vector_16d`)** per endpoint window ($1\text{-second}$ sliding epoch window). This numerical vector serves as the exact input format for our hybrid machine learning ensemble:

| Vector Index | Feature Name | Data Type & Unit | Mathematical Transformation & Calculation | Security Significance |
| :---: | :--- | :---: | :--- | :--- |
| **$[0]$** | `cpu_utilization` | Float ($0.0 - 100.0$) | Normalized mean CPU usage across sliding $1\text{s}$ window. | High sustained CPU indicates crypto-mining or ransomware encryption. |
| **$[1]$** | `memory_utilization` | Float ($0.0 - 100.0$) | Normalized mean RAM allocation percentage. | Sudden memory spikes indicate LSASS dumping or buffer overflow attacks. |
| **$[2]$** | `process_spawn_rate` | Float ($\text{count/sec}$) | First derivative of process creation rate $\frac{d(P)}{dt}$. | Rapid spawning ($> 15\text{/s}$) indicates fork-bombing or automated script execution. |
| **$[3]$** | `socket_creation_rate` | Float ($\text{count/sec}$) | First derivative of outbound TCP/UDP socket creation $\frac{d(S)}{dt}$. | High rate ($> 30\text{/s}$) indicates port scanning or C2 beacon sweeps. |
| **$[4]$** | `failed_login_velocity` | Float ($\text{count/min}$) | Rolling $60\text{s}$ sum of failed authentication attempts per user/UUID. | Velocity $> 5\text{/min}$ flags brute-force or credential stuffing attacks. |
| **$[5]$** | `file_entropy_score` | Float ($0.0 - 8.0$) | Shannon entropy calculation $H(X) = -\sum P(x_i) \log_2 P(x_i)$ of written files. | Entropy approaching $8.0$ strongly indicates ransomware precursor file encryption. |
| **$[6]$** | `network_bytes_in` | Float ($\text{KB/sec}$) | Log-transformed ingress bandwidth $\log_{10}(\text{bytes\_in} + 1)$. | Large ingress volumes indicate stage-2 payload downloading from C2 servers. |
| **$[7]$** | `network_bytes_out` | Float ($\text{KB/sec}$) | Log-transformed egress bandwidth $\log_{10}(\text{bytes\_out} + 1)$. | Abnormal egress spikes indicate unauthorized database exfiltration. |
| **$[8]$** | `dns_query_frequency` | Float ($\text{count/sec}$) | Total unique DNS queries executed per epoch second. | High frequency with long TXT/A strings indicates DNS tunneling (`T1071.004`). |
| **$[9]$** | `privilege_escalation_flag`| Binary ($0.0 \text{ or } 1.0$) | Boolean indicator if `sudo`, `runas`, or `SeDebugPrivilege` was invoked. | Flags unauthorized attempts to transition from standard user to `root`/`SYSTEM`. |
| **$[10]$** | `unsigned_binary_exec` | Binary ($0.0 \text{ or } 1.0$) | Boolean indicator if an unverified or unsigned binary executed (`eBPF`/`ESF`). | Flags execution of unknown downloaded malware or compiled shellcode. |
| **$[11]$** | `registry_mutation_rate` | Float ($\text{count/sec}$) | Rate of modifications to Windows Run keys or startup services (`ETW`). | Flags persistence establishment across system reboots. |
| **$[12]$** | `failed_api_auth_rate` | Float ($\text{count/sec}$) | Rate of HTTP `401`/`403` responses generated by the endpoint IP. | Flags API fuzzing, token guessing, and endpoint scanning. |
| **$[13]$** | `yara_match_severity` | Float ($0.0 - 100.0$) | Normalized severity score if embedded `YaraScanner` matched memory rules. | Direct confirmation of known memory trojans (`LSASS`, `CobaltStrike`). |
| **$[14]$** | `mitre_ttp_weight` | Float ($0.0 - 100.0$) | Cumulative risk weight of matched MITRE ATT&CK TTPs (`MitreMapper`). | Quantifies overall tactical progress along the cyber kill chain. |
| **$[15]$** | `offline_buffer_backlog` | Float ($\text{record count}$) | Number of pending offline events in local `~/.aegis/agent_buffer.db`. | High backlog indicates intentional network severing during lateral movement. |

---

## 7. Stage 5: Training Dataset Formulation & Stratification

To train robust models that avoid false positives while capturing rare zero-day anomalies, the **Training Dataset Formulation Layer** constructs balanced historical datasets directly from our `TimescaleDB` hypertables:

* **Stratified Historical Sampling:** Historical telemetry is extracted over a $90\text{-day}$ rolling window, stratified by endpoint operating system (`Linux`, `Windows`, `macOS`) to prevent OS class imbalance.
* **Benign Baseline vs. Adversarial Simulation Balancing:**
  * **$85\%$ Benign Baseline Traffic:** Clean operational telemetry representing day-to-day enterprise activity (standard database queries, scheduled backups, legitimate employee logins).
  * **$15\%$ Synthetic & Historical Attack Vectors:** Curated telemetry matrices injected with confirmed past incident records and synthetic attack simulations (`Atomic Red Team`, `Caldera` execution scripts targeting our 16-D feature matrix).
* **Train / Validation / Test Split:**
  * `70% Training Set`: Used for gradient updates (`XGBoost`) and reconstruction loss optimization (`PyTorch Autoencoder`).
  * `15% Validation Set`: Used for hyperparameter tuning, early stopping verification, and ensemble weight balancing.
  * `15% Holdout Test Set`: Strictly sequestered for final pre-deployment evaluation against our objective SLAs.

---

## 8. Stage 6: Machine Learning Core & Ensemble Training

AEGIS AI rejects single-model fragility by implementing a **Multi-Tiered Hybrid Ensemble** that simultaneously evaluates every 16-D feature vector through three distinct algorithmic philosophies:

```mermaid
graph LR
    Vector([16-D Feature Vector Matrix]) ---> Model_IF[Isolation Forest Engine]
    Vector ---> Model_XGB[XGBoost Classifier Engine]
    Vector ---> Model_AE[PyTorch ZeroDayAutoencoder]
    
    Model_IF --->|Outlier Score S_if| Voting{Ensemble Scoring Engine}
    Model_XGB --->|Supervised Prob S_xgb| Voting
    Model_AE --->|Reconstruction MSE S_ae| Voting
    
    Voting --->|Weighted Composite Score| Result[Final Threat Anomaly Score 0.0 - 100.0]
```

### 8.1 Engine 1: Statistical Anomaly Scorer (`Isolation Forest`)
* **Algorithm & Framework:** `IsolationForest` (`Scikit-Learn`), utilizing 200 base estimators with isolation trees (`iTrees`).
* **Training Methodology:** Unsupervised training exclusively on clean, benign baseline data (`$85\%$ subset`). The model learns to isolate data instances by randomly selecting a feature and splitting values.
* **Scoring Output ($S_{\text{if}}$):** Anomalies require fewer random splits to isolate. The average path length $h(x)$ across all trees calculates the statistical outlier score $S_{\text{if}} \in [0.0, 100.0]$. Sub-$1.2\text{ms}$ inference latency.

### 8.2 Engine 2: Supervised Behavioral Classifier (`XGBoost`)
* **Algorithm & Framework:** `XGBoost Classifier` (`XGBoost 2.0+`), utilizing gradient-boosted decision trees (`max_depth=6`, `learning_rate=0.05`).
* **Training Methodology:** Supervised training on the balanced $85\%$ benign vs. $15\%$ adversarial training set. Labels correspond directly to specific attack profiles (e.g., `APT_C2_BEACON`, `LSASS_DUMP`, `RANSOMWARE_ENCRYPT`).
* **Scoring Output ($S_{\text{xgb}}$):** Returns the exact softmax probability $S_{\text{xgb}} \in [0.0, 100.0]$ that the 16-D vector belongs to a known threat class. Sub-$1.5\text{ms}$ inference latency.

### 8.3 Engine 3: Deep Neural Reconstruction Autoencoder (`PyTorch ZeroDayAutoencoder`)
* **Algorithm & Framework:** Deep Feedforward Autoencoder implemented in `PyTorch 2.2+`.
  * *Encoder Layer:* `Linear(16, 12)` $\to$ `BatchNorm1d` $\to$ `LeakyReLU(0.1)` $\to$ `Linear(12, 8)` $\to$ `LeakyReLU(0.1)` $\to$ `Linear(8, 4)` (Latent Bottleneck Space).
  * *Decoder Layer:* `Linear(4, 8)` $\to$ `LeakyReLU(0.1)` $\to$ `Linear(8, 12)` $\to$ `LeakyReLU(0.1)` $\to$ `Linear(12, 16)` $\to$ `Sigmoid()` normalization.
* **Training Methodology:** Unsupervised training strictly on clean baseline telemetry minimizing Mean Squared Error (`MSE`) reconstruction loss:
  $$\mathcal{L}_{\text{MSE}} = \frac{1}{16} \sum_{i=1}^{16} (x_i - \hat{x}_i)^2$$
* **Scoring Output ($S_{\text{ae}}$):** When a novel, unlearned zero-day attack occurs (e.g., unexpected kernel memory manipulation), the latent bottleneck fails to reconstruct the vector, causing a severe spike in $\mathcal{L}_{\text{MSE}}$. The normalized reconstruction loss yields $S_{\text{ae}} \in [0.0, 100.0]$. Sub-$1.8\text{ms}$ inference latency.

### 8.4 Ensemble Voting & Composite Risk Calculation
The final composite risk score $R_{\text{total}} \in [0.0, 100.0]$ is computed via weighted ensemble aggregation:
$$R_{\text{total}} = w_1 S_{\text{if}} + w_2 S_{\text{xgb}} + w_3 S_{\text{ae}}$$
Where production weights are calibrated to $w_1 = 0.25$ (Statistical), $w_2 = 0.35$ (Supervised), and $w_3 = 0.40$ (Zero-Day Autoencoder), prioritizing deep reconstruction loss to guarantee zero-day capture.

---

## 9. Stage 7: Model Evaluation & Verification SLAs

Before any AI model checkpoint is authorized for production deployment, it must pass automated evaluation against our **Holdout Test Set ($15\%$ sequestered data)** and exceed strict quantitative Service Level Agreements (SLAs):

| Quantitative Metric | Target SLA Requirement | Verification Formula & Evaluation Methodology | Strategic Engineering Goal |
| :--- | :---: | :--- | :--- |
| **True Positive Rate (Recall)** | $\ge \mathbf{96.5\%}$ | $\text{Recall} = \frac{\text{TP}}{\text{TP} + \text{FN}}$ across zero-day holdout vectors. | Guarantees that novel APT payloads and zero-day exploits are successfully detected before lateral movement occurs. |
| **False Positive Rate (FPR)** | $\le \mathbf{1.2\%}$ | $\text{FPR} = \frac{\text{FP}}{\text{FP} + \text{TN}}$ across clean operational baseline traffic. | Eliminates alert fatigue for Tier-1 SOC analysts, ensuring every critical alert warrants immediate investigation. |
| **Precision** | $\ge \mathbf{94.0\%}$ | $\text{Precision} = \frac{\text{TP}}{\text{TP} + \text{FP}}$ across all severity tiers. | Ensures high fidelity between reported anomalies and confirmed malicious activities. |
| **F1-Score** | $\ge \mathbf{95.2\%}$ | $\text{F1} = 2 \times \frac{\text{Precision} \times \text{Recall}}{\text{Precision} + \text{Recall}}$ composite accuracy metric. | Demonstrates balanced harmonic performance between sensitivity and specificity across diverse threat vectors. |
| **ROC-AUC Score** | $\ge \mathbf{0.985}$ | Area Under the Receiver Operating Characteristic Curve across full threshold sweeps. | Verifies outstanding discrimination capability between benign operations and hostile intrusions. |
| **Per-Vector Inference Latency**| $\le \mathbf{4.5\text{ms}}$ | Combined inference execution time ($S_{\text{if}} + S_{\text{xgb}} + S_{\text{ae}}$) on standard CPU worker units. | Enables real-time evaluation of $\ge 25,000\text{ events/sec}$ without creating backpressure queues. |

---

## 10. Stage 8: Production Deployment & Containerization

Once verified, models transition from the training pipeline into production inference workers via our automated DevSecOps deployment structure:

* **ONNX & TorchScript Export:** Trained `Scikit-Learn` (`IsolationForest`) and `XGBoost` models are serialized to Open Neural Network Exchange (`ONNX`) format (`model.onnx`). The `PyTorch ZeroDayAutoencoder` is compiled into optimized `TorchScript` (`autoencoder.pt`) for high-speed, C++ backend execution inside Python runtime wrappers.
* **Containerized Inference Workers:** Models are baked into immutable multi-stage Docker containers (`backend/Dockerfile`) running stateless FastAPI asynchronous workers under `Uvicorn`/`Gunicorn`.
* **Zero Downtime Hot-Reloading:** When model re-training pipelines complete weekly baseline updates, container orchestration performs rolling blue-green deployments, swapping memory weights without dropping active mTLS endpoint keepalives or pausing SIEM ingestion.

---

## 11. Stage 9: Real-Time Prediction & Autonomous SOAR Containment

The culmination of the data pipeline is real-time autonomous threat neutralization. When an ingested telemetry vector is evaluated by the production inference workers, the system immediately executes our **Automated Containment Matrix**:

```mermaid
stateDiagram-v2
    [*] --> IngestedVector: Telemetry Vector Arrives (16-D)
    IngestedVector --> EnsembleInference: Sub-4.5ms Evaluation
    
    state EnsembleInference {
        IsolationForest --> CompositeScore
        XGBoost --> CompositeScore
        ZeroDayAutoencoder --> CompositeScore
    }
    
    CompositeScore --> BaselineNormal: Score < 60.0 (Benign)
    CompositeScore --> WarningTriage: 60.0 <= Score < 80.0 (Suspicious)
    CompositeScore --> CriticalContainment: Score >= 80.0 (Severe / Zero-Day)
    
    BaselineNormal --> TimescaleDB: Persist for Historical Baseline
    
    WarningTriage --> TimescaleDB: Log Warning Event
    WarningTriage --> WebSocketFeed: Dispatch Yellow Analyst Alert (< 50ms)
    WarningTriage --> AiCopilot: Generate MITRE TTP Enrichment Narrative
    
    CriticalContainment --> TimescaleDB: Log Critical Incident & Audit Trail
    CriticalContainment --> WebSocketFeed: Broadcast Flashing Red High-Priority Alert (< 50ms)
    CriticalContainment --> AiCopilot: Synthesize Immediate Root-Cause Report
    CriticalContainment --> SoarRedisQueue: Push ISOLATE_HOST Directive to soar:commands:{uuid}
    
    SoarRedisQueue --> EndpointSensor: Agent Polling Loop Retrieves Command
    EndpointSensor --> HostFirewallLockdown: Enforce OS Firewall Quarantine (< 3.0s MTTC)
    HostFirewallLockdown --> KillRoguePID: Terminate Malicious Process (kill -9 / TerminateProcess)
    KillRoguePID --> SOCCommandCenter: Update Host UI Status to QUARANTINED
```

### 11.1 Operational Response Thresholds
* **Score $< 60.0$ (Benign Baseline):** Record is persisted to `TimescaleDB` hypertables for historical baseline calculations and future weekly retraining. No SOC alert is generated.
* **$60.0 \le \text{Score} < 80.0$ (Suspicious / Warning Triage):** Record is logged to `siem_alerts` with warning severity. The event broker broadcasts a yellow toast notification over WebSockets (`/api/websockets/alerts`) to active SOC analysts. The `AiCopilot` natural language engine enriches the record with matched MITRE ATT&CK TTPs for manual analyst review.
* **$\text{Score} \ge 80.0$ (Critical Threat / Zero-Day Containment):**
  1. **Immediate Alerting ($< 50\text{ms}$):** Flashing red critical alert broadcasted across all SOC Command Center screens.
  2. **Automated SOAR Dispatching:** `SoarService` writes an `ISOLATE_HOST` directive directly to the target agent's Redis asynchronous command queue (`soar:commands:{endpoint_uuid}`).
  3. **Instantaneous Host Lockdown ($< 3.0\text{s}$ MTTC):** The endpoint sensor retrieves the command and instantly reconfigures local OS firewalls (`iptables`/`nftables` on Linux, Windows Firewall via COM, `pf` on macOS) to drop all network traffic except encrypted mTLS communication with the AEGIS SIEM gateway.
  4. **Process Termination:** The sensor executes hard process termination (`kill -9` / `TerminateProcess`) against the offending PID and updates the SOC Command Center interface to display **"QUARANTINED"** with full cryptographic chain-of-custody logs attached to the incident timeline.

---

## 12. Master Enterprise Architecture Diagram

The comprehensive enterprise architecture diagram below illustrates the unified interaction between our 9 telemetry sources, Zero Trust gateway, TimescaleDB/MinIO Data Lake, hybrid AI ensemble, and automated SOAR containment loop:

```mermaid
graph TB
    subgraph Layer1 [Layer 1: 9 Enterprise Telemetry Sources]
        SRC1[1. Users Identity & MFA]
        SRC2[2. Servers OS & Syscalls]
        SRC3[3. Applications API Access]
        SRC4[4. Network Sockets & PCAP]
        SRC5[5. Firewall Dropped Packets]
        SRC6[6. Endpoints Fleet Linux/Win/Mac]
        SRC7[7. Cloud IAM & Storage]
        SRC8[8. Threat Intelligence STIX/TAXII]
        SRC9[9. Logs JSON & Audit]
    end

    subgraph Layer2 [Layer 2: Zero Trust Edge & Security Gateway]
        NGINX[Nginx Edge SSL Reverse Proxy]
        API[FastAPI Asynchronous Gateway /api/v1/endpoints/telemetry]
        AUTH[Starlette mTLS / Argon2id / JWT Auth Middleware]
    end

    subgraph Layer3 [Layer 3: Raw Security Data Lake]
        TSDB[(TimescaleDB Hypertables Time + UUID Partitioned)]
        MINIO[(MinIO Object Store Immutable Evidence Bucket)]
    end

    subgraph Layer4 [Layer 4: Data Preprocessing & Feature Engineering]
        CLEAN[Data Cleaning Engine Imputation & UTC Normalization]
        VEC[16-Dimensional Feature Vector Matrix Builder]
    end

    subgraph Layer5 [Layer 5: Hybrid AI & ML Ensemble Layer]
        IF[Isolation Forest Statistical Outlier Scorer]
        XGB[XGBoost Supervised Behavioral Classifier]
        AE[PyTorch ZeroDayAutoencoder Reconstruction Loss]
        COPILOT[AiCopilot Natural Language Transformer Engine]
    end

    subgraph Layer6 [Layer 6: SOAR & Operational Execution Broker]
        REDIS[(Redis Async Cluster Pub/Sub & SOAR Queues)]
        SOAR_SVC[SOAR Playbook Dispatcher ISOLATE_HOST / TERMINATE_PID]
    end

    subgraph Layer7 [Layer 7: SOC Command Center Presentation UI]
        UI[React 18 / TypeScript Dark Glassmorphic Shell]
        CHARTS[Recharts Live Telemetry & Threat Visualizations]
    end

    SRC1 & SRC2 & SRC3 & SRC4 & SRC5 & SRC6 & SRC7 & SRC8 & SRC9 ===>|mTLS 1.3 + HMAC Signatures| NGINX
    NGINX ---> API
    API ---> AUTH
    AUTH ---> TSDB & MINIO
    
    TSDB ---> CLEAN
    CLEAN ---> VEC
    VEC ---> IF & XGB & AE
    
    IF & XGB & AE ===>|Composite Score >= 80| REDIS
    IF & XGB & AE --->|Alert Context| COPILOT
    COPILOT ---> UI
    
    REDIS <===> SOAR_SVC
    SOAR_SVC ===>|ISOLATE_HOST Command (< 3.0s)| SRC6
    
    API <===>|REST & WebSockets (< 50ms)| UI
    TSDB & REDIS -.-> CHARTS
```

---
**END OF ENTERPRISE ARCHITECTURE & AI DATA PIPELINE SPECIFICATION**  
*Document Reference: AEGIS-ARCH-PIPE-2026-V2.0 — Approved for Engineering Phase 3 Review*
