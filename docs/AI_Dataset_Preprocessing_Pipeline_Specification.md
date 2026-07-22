# AI DATASET PREPROCESSING & FEATURE ENGINEERING SPECIFICATION
## AEGIS AI — Enterprise AI-Powered Cyber Defense Platform
**Document Reference:** AEGIS-PREPROC-PIPE-2026-V1.0  
**Status:** Approved for Engineering Step 5 Review  
**Author:** Enterprise Cyber Security Architecture & Data Science Practice (CTO Office)  
**Target Client:** Police Headquarters Cyber Security Department & Critical Infrastructure  
**Compliance Standards:** IEEE Std 1471, ISO/IEC 42010, NIST AI 100-1 (AI Risk Management Framework)  

---

## Table of Contents
1. [Executive Overview & Preprocessing Philosophy](#1-executive-overview--preprocessing-philosophy)
2. [Dataset Catalog & Target Folder Structure](#2-dataset-catalog--target-folder-structure)
3. [Step 1: Data Cleaning & Outlier Winsorization Engine](#3-step-1-data-cleaning--outlier-winsorization-engine)
4. [Step 2: Missing Value Imputation & Anomaly Sanitization](#4-step-2-missing-value-imputation--anomaly-sanitization)
5. [Step 3: Normalization & Logarithmic Scaling Matrix](#5-step-3-normalization--logarithmic-scaling-matrix)
6. [Step 4: Domain-Specific Feature Engineering (The 5 Datasets)](#6-step-4-domain-specific-feature-engineering-the-5-datasets)
   * [6.1 CICIDS2017 (Network Intrusion & DoS/DDoS)](#61-cicids2017-network-intrusion--dosddos)
   * [6.2 EMBER (Endgame PE Windows Malware Binaries)](#62-ember-endgame-pe-windows-malware-binaries)
   * [6.3 PhishTank (Malicious Phishing & Benign URLs)](#63-phishtank-malicious-phishing--benign-urls)
   * [6.4 Enron (Corporate Email Social Engineering & NLP)](#64-enron-corporate-email-social-engineering--nlp)
   * [6.5 UNSW-NB15 (Comprehensive 9-Class Network Attacks)](#65-unsw-nb15-comprehensive-9-class-network-attacks)
7. [Step 5: Stratified Dataset Splitting & Parquet Export (`70/15/15`)](#7-step-5-stratified-dataset-splitting--parquet-export-701515)
8. [Pipeline Orchestration & CLI Execution Guide](#8-pipeline-orchestration--cli-execution-guide)

---

## 1. Executive Overview & Preprocessing Philosophy

To build an enterprise-grade AI defense platform capable of maintaining **Sub-$4.5\text{ms}$ inference latency, $\ge 96.5\%$ zero-day recall, and $\le 1.2\%$ false positive rates**, data purity is paramount. Raw cybersecurity datasets (`CICIDS2017`, `EMBER`, `PhishTank`, `Enron`, `UNSW-NB15`) contain severe structural corruption: infinite numerical division errors (`np.inf`), unstandardized missing value markers (`-1`, `-`), high-variance network byte distributions spanning eight orders of magnitude, and extreme class imbalance where zero-day payloads represent less than $0.1\%$ of records.

The **AEGIS AI Preprocessing Pipeline** solves these challenges through an automated, 5-stage purification workflow. Implemented in high-performance Python packages under [`backend/app/ai_services/feature_engineering/`](file:///Users/umeshgupta/Downloads/KAVACH-main-3/CyberProtectionTool/backend/app/ai_services/feature_engineering), this pipeline ingests raw multi-format datasets, cleans and normalizes them, engineers our standardized **16-Dimensional Feature Vector Matrix (`vector_16d`)**, and partitions the data into immutable `train.parquet`, `val.parquet`, and `test.parquet` splits without training any models prematurely.

---

## 2. Dataset Catalog & Target Folder Structure

The preprocessing engine is configured to mount and discover the five benchmark datasets across the following directory topology:

```text
/datasets/
├── CICIDS2017/                    # Network Intrusion, PortScans, DoS Hulk, DDoS, Infiltration CSVs
│   ├── Monday-WorkingHours.pcap_ISCX.csv
│   ├── Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv
│   └── ...
├── EMBER/                         # Endgame PE Windows Binaries (2381-D LIEF features in Parquet/JSONL)
│   ├── train_features_0.parquet
│   ├── test_features.parquet
│   └── ...
├── PhishTank/                     # Verified Phishing URL feeds and Benign URL CSV/JSON structures
│   ├── online-valid.csv
│   └── ...
├── Enron/                         # RFC 822 Corporate Email Corpus (headers, body text, mbox/eml exports)
│   ├── enron_emails.csv
│   └── ...
└── UNSW-NB15/                     # Comprehensive Network Attacks (Fuzzers, Backdoors, Exploits, Worms)
    ├── UNSW_NB15_training-set.csv
    └── UNSW_NB15_testing-set.csv
```

All cleaned and normalized outputs are deposited into `/datasets/processed/{DatasetName}/` formatted as compressed Apache Parquet tables with JSON schema audit logs.

---

## 3. Step 1: Data Cleaning & Outlier Winsorization Engine

Raw data enters our [`DataCleaner`](file:///Users/umeshgupta/Downloads/KAVACH-main-3/CyberProtectionTool/backend/app/ai_services/feature_engineering/base_preprocessor.py) class, which enforces four rigorous structural checks across every dataset:

1. **Header & Column Sanitization:** Column names across CICIDS2017 (`" Flow Duration"`, `" Total Fwd Packets"`) and UNSW-NB15 are stripped of leading/trailing spaces, converted to lowercase, and standardized by replacing slashes and spaces with underscores (`flow_duration`, `total_fwd_packets`).
2. **Whitespace Stripping & Duplicate Elimination:** String attributes (`process_name`, `url`, `service`) are stripped of invisible carriage returns (`\r\n`). Exact duplicate rows generated by overlapping packet captures are identified and dropped (`df.drop_duplicates(inplace=True)`).
3. **Infinite Value Neutralization:** In network flow generators (such as CICFlowMeter in CICIDS2017), packets with `flow_duration == 0` produce division-by-zero overflow resulting in `np.inf` or `-np.inf` inside `flow_bytes_s` and `flow_packets_s`. `DataCleaner` intercepts these anomalies and converts infinite values directly to `np.nan` for unified statistical imputation.
4. **Outlier Winsorization (Quantile Clipping):** Extreme hardware reporting glitches ($> 10,000\%$ CPU usage or impossible packet burst rates) can distort neural network gradient updates. Continuous variables undergo Winsorization clipping bounded between the $0.05\%$ ($q = 0.0005$) and $99.95\%$ ($q = 0.9995$) quantiles:
   $$x_{\text{clipped}} = \max\left( Q_{0.0005}, \min(x, Q_{0.9995}) \right)$$

---

## 4. Step 2: Missing Value Imputation & Anomaly Sanitization

The [`MissingValueHandler`](file:///Users/umeshgupta/Downloads/KAVACH-main-3/CyberProtectionTool/backend/app/ai_services/feature_engineering/base_preprocessor.py) resolves missing entries without distorting underlying class distributions:

* **Continuous Numerical Imputation (`Median Strategy`):** Missing numerical metrics (`flow_bytes_s`, section entropy) are imputed using the **median** of the respective feature column (`df[col].fillna(df[col].median())`). The median is selected over the mean because cybersecurity metrics exhibit extreme positive skewness during denial-of-service bursts.
* **Categorical Imputation (`Mode & UNKNOWN`):** Missing categorical fields (e.g., protocol, service, state) are imputed with the column mode. In `UNSW-NB15`, missing services designated by `-` are converted explicitly to `'UNKNOWN'`.
* **Domain-Specific Missing Marker Resolution:**
  * **EMBER PE Binaries:** LIEF feature extraction outputs `-1` or `-1.0` when a Windows Portable Executable lacks optional headers, TLS directories, or relocations. The preprocessor identifies these `-1.0` markers across continuous section variables and converts them to `np.nan` before median imputation. Unlabeled instances (`label == -1`) are dropped from the training corpus.
* **High-Dropout Flagging:** If any row exhibits $> 40\%$ missing features across its vector, the handler sets a binary quality indicator (`is_high_missing_dropout = 1`), preserving audit visibility for down-stream confidence weighting.

---

## 5. Step 3: Normalization & Logarithmic Scaling Matrix

The [`DataNormalizer`](file:///Users/umeshgupta/Downloads/KAVACH-main-3/CyberProtectionTool/backend/app/ai_services/feature_engineering/base_preprocessor.py) ensures all features fall within bounded numerical ranges suitable for multi-layer perceptrons, XGBoost decision trees, and PyTorch autoencoder reconstruction loss calculations:

### 5.1 Logarithmic Bandwidth & Timing Transformation (`Log10`)
Network byte counts (`flow_bytes_s`, `sbytes`, `dbytes`) and duration spans (`flow_duration`, `dur`) span from $1\text{ byte}$ to $10\text{ GB}$. To prevent exponential domination over small numerical features (like entropy scores or login velocity), high-variance columns undergo $\log_{10}(x + 1)$ transformation:
$$x_{\text{log}} = \log_{10}(\max(x, 0.0) + 1.0)$$

### 5.2 Min-Max Continuous Normalization (`[0.0, 1.0]`)
All continuous features inside the final vector are scaled strictly to $[0.0, 1.0]$ via Min-Max scaling:
$$x_{\text{norm}} = \frac{x - x_{\min}}{x_{\max} - x_{\min}}$$
Where $x_{\min}$ and $x_{\max}$ are computed on the clean training partition and saved to `preprocessing_metadata.json` to ensure identical scaling during live production inference.

---

## 6. Step 4: Domain-Specific Feature Engineering (The 5 Datasets)

Every dataset undergoes domain-specific feature engineering inside dedicated processor modules to extract the **AEGIS 16-Dimensional Feature Vector Matrix (`vector_16d`)** alongside categorical and binary threat tensors:

### 6.1 CICIDS2017 (Network Intrusion & DoS/DDoS)
* **Script Location:** [`backend/app/ai_services/feature_engineering/cicids2017_preprocessor.py`](file:///Users/umeshgupta/Downloads/KAVACH-main-3/CyberProtectionTool/backend/app/ai_services/feature_engineering/cicids2017_preprocessor.py)
* **Domain Engineering:** Synthesizes packet rate derivatives (`process_spawn_rate = flow_packets_s / 500.0`), socket velocity proxies, and network byte ratios (`network_bytes_in`, `network_bytes_out`).
* **Multi-Class Taxonomy Mapping:** Preserves exact attack labels: `BENIGN`, `DoS Hulk`, `PortScan`, `DDoS`, `Bot`, `Infiltration`, `Web Attack - Brute Force`, `Web Attack - XSS`, and `Web Attack - Sql Injection`.

### 6.2 EMBER (Endgame PE Windows Malware Binaries)
* **Script Location:** [`backend/app/ai_services/feature_engineering/ember_preprocessor.py`](file:///Users/umeshgupta/Downloads/KAVACH-main-3/CyberProtectionTool/backend/app/ai_services/feature_engineering/ember_preprocessor.py)
* **Domain Engineering:** Extracts PE section entropy (`section_entropy_mean`), virtual vs. physical size density ratios (`vsize / (size + 1.0)`), and import/export API call counts (`num_imports`, `num_exports`).
* **Binary Malware Mapping:** Maps `label == 1` to `MALICIOUS_PE` ($Y = 1.0$) and `label == 0` to `BENIGN_PE` ($Y = 0.0$). Assigns high YARA severity weighting ($0.90$) and MITRE TTP risk weights ($0.85$) to confirmed malicious binaries.

### 6.3 PhishTank (Malicious Phishing & Benign URLs)
* **Script Location:** [`backend/app/ai_services/feature_engineering/phishtank_preprocessor.py`](file:///Users/umeshgupta/Downloads/KAVACH-main-3/CyberProtectionTool/backend/app/ai_services/feature_engineering/phishtank_preprocessor.py)
* **Domain Engineering:** Parses URL strings (`urllib.parse`) to extract lexical indicators:
  * `url_length`, `hostname_length`, `path_length`, `num_subdomains` (dot count minus 1).
  * `has_ip_in_url`: Boolean indicator if the hostname is a raw IPv4/IPv6 address.
  * `num_special_chars`: Frequency of `@`, `-`, `?`, `=`, `%`, `_`, `~`.
  * `url_entropy`: Shannon entropy calculation across the URL character distribution to catch base64/obfuscated strings.
  * `num_sensitive_keywords`: Keyword hits across `{login, signin, verify, secure, bank, account, update, password, paypal, appleid}`.
* **Binary Phishing Mapping:** Maps verified phishing entries (`PHISHING_URL`, $Y = 1.0$) vs. benign corporate/web baselines (`BENIGN_URL`, $Y = 0.0$).

### 6.4 Enron (Corporate Email Social Engineering & NLP)
* **Script Location:** [`backend/app/ai_services/feature_engineering/enron_preprocessor.py`](file:///Users/umeshgupta/Downloads/KAVACH-main-3/CyberProtectionTool/backend/app/ai_services/feature_engineering/enron_preprocessor.py)
* **Domain Engineering:** Cleans raw email bodies by stripping HTML tags (`<[^>]+>`), quoted reply chains (`-----Original Message-----`, `> `), and signature footers. Extracts structural and NLP features:
  * `body_char_count`, `body_word_count`, `subject_length`.
  * `uppercase_ratio`: Ratio of uppercase characters in body/subject indicating shouting or social engineering urgency.
  * `num_urgency_keywords`: Frequency of keywords `{urgent, immediate, wire, confidential, secret, transfer, invoice, payment, bank}`.
  * `has_attachment_mention`: Boolean check if `{ .zip, .exe, .doc, .scr, .pif, attachment }` exists in text.
* **NLP & Insider Threat Mapping:** Maps suspicious social engineering/urgency emails (`INSIDER_THREAT_EMAIL`, $Y = 1.0$) vs. standard corporate communications (`BENIGN_CORPORATE_EMAIL`, $Y = 0.0$).

### 6.5 UNSW-NB15 (Comprehensive 9-Class Network Attacks)
* **Script Location:** [`backend/app/ai_services/feature_engineering/unswnb15_preprocessor.py`](file:///Users/umeshgupta/Downloads/KAVACH-main-3/CyberProtectionTool/backend/app/ai_services/feature_engineering/unswnb15_preprocessor.py)
* **Domain Engineering:** One-hot and frequency encodes categorical connection variables (`proto`, `service`, `state`). Engineers socket creation density from `ct_dst_ltm` and connection state TTL tracking.
* **9-Class Attack Taxonomy Mapping:** Preserves full multi-class classification labels across the 10 target categories: `Normal`, `Fuzzers`, `Analysis`, `Backdoors`, `DoS`, `Exploits`, `Generic`, `Reconnaissance`, `Shellcode`, and `Worms`.

---

## 7. Step 5: Stratified Dataset Splitting & Parquet Export (`70/15/15`)

After feature synthesis, the [`DatasetSplitter`](file:///Users/umeshgupta/Downloads/KAVACH-main-3/CyberProtectionTool/backend/app/ai_services/feature_engineering/base_preprocessor.py) partitions each dataset into exact training, validation, and holdout test sets:

```mermaid
graph LR
    NormalizedData([Cleaned & Normalized 16-D Feature Matrix]) --> StratCheck{Evaluate Class Distribution Across Target Label}
    StratCheck -->|Multi-Class / Binary Target| StratifiedSplit[Execute Stratified Split via Scikit-Learn]
    StratCheck -->|Rare Classes < 3 instances| MergeRare[Merge Rare into OTHER_RARE & Stratify]
    
    StratifiedSplit & MergeRare --> Train[Train Split 70%<br>Exported to {Dataset}_train.parquet]
    StratifiedSplit & MergeRare --> Val[Validation Split 15%<br>Exported to {Dataset}_val.parquet]
    StratifiedSplit & MergeRare --> Test[Holdout Test Split 15%<br>Exported to {Dataset}_test.parquet]
    
    Train & Val & Test ---> MetaGen[Generate JSON Audit Schema Report<br>{Dataset}_preprocessing_metadata.json]
```

### 7.1 Stratification & Class Balance Assurance
To prevent the model from ignoring minority attack classes (`Shellcode`, `Worms`, `Infiltration`), splitting is executed using **Stratified Sampling (`stratify=df[target_col]`)**. Every split (`train`, `val`, `test`) maintains the exact identical percentage distribution of attack families and benign records.

### 7.2 Parquet Artifacts & Metadata JSON
Each dataset outputs four permanent, high-speed files into `/datasets/processed/{DatasetName}/`:
1. `{DatasetName}_train.parquet` ($70\%$ corpus, used for model gradient updates).
2. `{DatasetName}_val.parquet` ($15\%$ corpus, used for hyperparameter tuning & early stopping).
3. `{DatasetName}_test.parquet` ($15\%$ sequestered holdout corpus, strictly reserved for final SLA verification).
4. `{DatasetName}_preprocessing_metadata.json` (Complete audit trail containing row counts, class distributions, Min-Max scaling bounds, and imputation statistics).

---

## 8. Pipeline Orchestration & CLI Execution Guide

The entire multi-dataset pipeline is managed by our unified orchestrator script located at [`backend/app/ai_services/feature_engineering/pipeline_orchestrator.py`](file:///Users/umeshgupta/Downloads/KAVACH-main-3/CyberProtectionTool/backend/app/ai_services/feature_engineering/pipeline_orchestrator.py).

### 8.1 Command-Line Execution
To execute data cleaning, normalization, imputation, feature engineering, and splitting across all 5 datasets without training any models, run:

```bash
# Navigate to the workspace root
cd /Users/umeshgupta/Downloads/KAVACH-main-3/CyberProtectionTool

# Execute the master preprocessing orchestrator across all mounted datasets
python -m backend.app.ai_services.feature_engineering.pipeline_orchestrator \
  --input-dir /datasets \
  --output-dir /datasets/processed
```

Upon completion, the orchestrator compiles a master audit report at `/datasets/processed/master_preprocessing_audit_report.json` logging execution times, row counts, and error-free completion statuses across all five enterprise datasets.

---
**END OF AI DATASET PREPROCESSING & FEATURE ENGINEERING SPECIFICATION**  
*Document Reference: AEGIS-PREPROC-PIPE-2026-V1.0 — Approved for Engineering Step 5 Review*
