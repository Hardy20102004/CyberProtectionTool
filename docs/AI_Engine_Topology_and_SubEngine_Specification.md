# AI ENGINE TOPOLOGY & 15 SUB-ENGINE ARCHITECTURE SPECIFICATION
## AEGIS AI — Enterprise AI-Powered Cyber Defense Platform
**Document Reference:** AEGIS-ENGINE-TOPOLOGY-15-2026-V1.0  
**Status:** Approved for Engineering Step 5 Review  
**Author:** Enterprise Cyber Security Architecture & Data Science Practice (CTO Office)  
**Target Architecture:** Master AEGIS AI ENGINE Controller and All 15 Specialized AI Sub-Engines  
**Compliance Standards:** MITRE ATT&CK Matrix, NIST SP 800-207 (Zero Trust Architecture), OWASP Top 10 / API Top 10  

---

## Table of Contents
1. [Executive Summary & Master Topology Blueprint](#1-executive-summary--master-topology-blueprint)
2. [Exact Mapping: 15 AI Sub-Engines to 10 Enterprise Modules & 16 Preprocessors](#2-exact-mapping-15-ai-sub-engines-to-10-enterprise-modules--16-preprocessors)
3. [Deep-Dive Specifications: The 15 Specialized AI Sub-Engines](#3-deep-dive-specifications-the-15-specialized-ai-sub-engines)
4. [Standardized Inference Interface & Canonical 16-D Feature Vector Binding](#4-standardized-inference-interface--canonical-16-d-feature-vector-binding)
5. [Model Training Strategy Transition (Step 5 to Step 6 Phase Gate)](#5-model-training-strategy-transition-step-5-to-step-6-phase-gate)

---

## 1. Executive Summary & Master Topology Blueprint

To defend an enterprise across edge, cloud, identity, endpoint, and network without single-point-of-failure blind spots, **AEGIS AI** organizes its artificial intelligence capabilities into a hierarchical **Master AI Engine Topology**. At the top sits the **Master AEGIS AI ENGINE Controller**, which orchestrates and aggregates inference decisions from exactly **15 Specialized AI Sub-Engines**:

```mermaid
graph TD
    Master[AEGIS AI ENGINE Controller & Zero Trust PDP Fusion]
    
    subgraph SubEngines [15 Specialized AI Sub-Engines]
        T[Threat AI]
        M[Malware AI]
        P[Phishing AI]
        N[Network AI]
        F[Fraud AI]
        B[Behavior AI]
        I[Insider AI]
        R[Risk AI]
        C[Chat AI]
        D[DDoS AI]
        S[SQL AI]
        Bo[Bot AI]
        A[API AI]
        Cl[Cloud AI]
        Fo[Forensics AI]
    end
    
    T --> Master
    M --> Master
    P --> Master
    N --> Master
    F --> Master
    B --> Master
    I --> Master
    R --> Master
    C --> Master
    D --> Master
    S --> Master
    Bo --> Master
    A --> Master
    Cl --> Master
    Fo --> Master
```

Every sub-engine is formally codified inside [`backend/app/ai_services/engine_registry.py`](file:///Users/umeshgupta/Downloads/KAVACH-main-3/CyberProtectionTool/backend/app/ai_services/engine_registry.py) and directly bound to our **16 Enterprise Preprocessors** ($100\%$ dataset coverage) and our canonical **16-Dimensional Feature Vector Matrix (`vector_16d`)** **without prematurely training any models**.

---

## 2. Exact Mapping: 15 AI Sub-Engines to 10 Enterprise Modules & 16 Preprocessors

| # | AI Sub-Engine Name | Target Enterprise Module(s) | Bound Preprocessing Pipeline(s) | Primary Machine Learning & Deep Learning Strategy |
| :---: | :--- | :--- | :--- | :--- |
| **1** | **Threat AI Engine** | Module 1 (Threat Intel) | `PhishTankPreprocessor`, `ZeroTrustFusionPreprocessor` | Supervised Gradient Boost (`XGBoost`), Multi-Layered PDP Fusion |
| **2** | **Malware AI Engine** | Module 2 (Deep Learning Malware) | `EMBERPreprocessor`, `DFIRArtifactsPreprocessor` | PyTorch ZeroDayAutoencoder (Reconstruction Error), `XGBoost` |
| **3** | **Phishing AI Engine** | Module 1 (Intel) & Module 6 (Fraud) | `PhishTankPreprocessor`, `EnronPreprocessor` | NLP Transformer (`DistilBERT` Lexical/Semantic), `XGBoost` |
| **4** | **Network AI Engine** | Module 5 (Network DLP) & Module 10 | `UNSWNB15Preprocessor`, `FirewallBlockPreprocessor` | Unsupervised `Isolation Forest`, Supervised Flow Classifier (`XGBoost`) |
| **5** | **Fraud AI Engine** | Module 6 (Fraud & Account Takeover) | `UEBAAuthPreprocessor`, `BruteForcePreprocessor` | Graph Neural Network (`GNN` Lateral Movement), Supervised `XGBoost` |
| **6** | **Behavior AI Engine** | Module 3 (UEBA) & Module 6 (Fraud) | `BotBiometricsPreprocessor`, `BrowserFingerprintPreprocessor` | Unsupervised `Isolation Forest`, Client DOM Biometrics Classifier |
| **7** | **Insider AI Engine** | Module 5 (Endpoint & Network DLP) | `DLPInsiderPreprocessor`, `DFIRArtifactsPreprocessor` | Unsupervised `Isolation Forest`, PyTorch ZeroDayAutoencoder |
| **8** | **Risk AI Engine** | Module 8 (SOAR & Zero Trust PDP) | `ZeroTrustFusionPreprocessor` | Weighted Neural Decision PDP, Multi-Vector Ensemble Fusion |
| **9** | **Chat AI Engine** | Module 9 (Generative AI Security SOC) | `EnronPreprocessor`, `HostOSLogsPreprocessor` | Large Language Model (`LLM`) / NLP Transformer Conversational Query |
| **10** | **DDoS AI Engine** | Module 10 (Zero Trust API & WAF) | `CICIDS2017Preprocessor`, `UNSWNB15Preprocessor` | Volumetric Anomaly Detector (`Isolation Forest`), Flow Classifier |
| **11** | **SQL AI Engine** | Module 10 (Zero Trust API & WAF) | `WAFPayloadPreprocessor` | NLP Transformer (`DistilBERT` Lexical Grammar), Supervised `XGBoost` |
| **12** | **Bot AI Engine** | Module 6 (Fraud) & Module 10 | `BotBiometricsPreprocessor`, `BrowserFingerprintPreprocessor`, `BruteForcePreprocessor` | Anti-Detect Hardware Mismatch Classifier, `Isolation Forest` |
| **13** | **API AI Engine** | Module 10 (Zero Trust API Gateway) | `APISecurityPreprocessor` | Supervised `XGBoost`, Zero-Trust Token Tamper Detector (`Autoencoder`) |
| **14** | **Cloud AI Engine** | Module 4 (Cloud/CSPM) & Module 3 | `ZeroTrustFusionPreprocessor`, `HostOSLogsPreprocessor` | Cloud Workload Anomaly (`Isolation Forest`), `GNN` IAM Graph |
| **15** | **Forensics AI Engine** | Module 7 (Automated DFIR Engine) | `DFIRArtifactsPreprocessor` | PyTorch ZeroDayAutoencoder (Memory Dump Analysis), Supervised `XGBoost` |

---

## 3. Deep-Dive Specifications: The 15 Specialized AI Sub-Engines

1. **Threat AI (`ENG-01-THREAT`)**: Processes STIX/TAXII threat feeds, domain reputation matrices, and known IOC signatures. Maps directly to `threat_intelligence` and `sha256_reputation_score` across Datasets 3 and 16.
2. **Malware AI (`ENG-02-MALWARE`)**: Deep learning engine inspecting Windows PE headers, section entropy, DLL imports, and unbacked memory regions (`malfind`). Targets MITRE `T1055`, `T1059`, and `T1486`.
3. **Phishing AI (`ENG-03-PHISHING`)**: Evaluates domain typosquatting (`phishtank`) and corporate email body NLP semantics (`enron`) to neutralize credential harvesting and Business Email Compromise (BEC).
4. **Network AI (`ENG-04-NETWORK`)**: Multi-class flow anomaly detector analyzing 9-class attack telemetry (`UNSW-NB15`) and edge firewall block dispositions (`Firewall Blocks`) for port scans (`T1046`) and lateral exploits (`T1210`).
5. **Fraud AI (`ENG-05-FRAUD`)**: Monitors authentication attempt velocities (`attempts_velocity_log`), password spraying (`T1110.003`), and credential stuffing to catch account takeovers (`T1078`).
6. **Behavior AI (`ENG-06-BEHAVIOR`)**: Tracks client DOM interaction anomalies, mouse movement linearity, keystroke flight timing, canvas hash entropy, and anti-detect spoofing (`T1585`).
7. **Insider AI (`ENG-07-INSIDER`)**: Isolates off-hours data hoarding, unauthorized USB drive exfiltrations (`USBSTOR`), and mass file copies across corporate workstations (`T1052`).
8. **Risk AI (`ENG-08-RISK`)**: Our master Policy Decision Point (PDP) fusion engine aggregating sub-scores from Threat, Malware, and Behavior across Location, Device, Cloud, Network, and Files (`TA0040`).
9. **Chat AI (`ENG-09-CHAT`)**: SOC conversational assistant enabling CISO and security engineers to query raw system logs (`auth.log`, `syslog`) using natural language (`TA0038`).
10. **DDoS AI (`ENG-10-DDOS`)**: High-velocity network flow analyzer detecting volumetric SYN floods, UDP amplification, and HTTP slowloris attacks (`CICIDS2017`, `UNSW-NB15`).
11. **SQL AI (`ENG-11-SQL`)**: Deep lexical and grammar-based WAF payload engine inspecting HTTP query strings, POST bodies, and headers for SQLi, XSS, and RCE injection strings (`T1190`).
12. **Bot AI (`ENG-12-BOT`)**: Identifies automated scraping tools (`postmanruntime`, `curl`), zero-delay execution anomalies ($\le 50\text{ms}$), and spoofed hardware profiles (`macOS` with `RTX 4090`).
13. **API AI (`ENG-13-API`)**: Validates JSON Web Token cryptographic structure (detecting `alg: none` downgrade stripping) and catches rapid BOLA object identifier enumeration bursts (`OWASP API1:2023`).
14. **Cloud AI (`ENG-14-CLOUD`)**: Evaluates cloud storage container exposure (`Public-Bucket`), IAM root escalations, and Linux host audit logs (`auditd` syscalls, `cron` persistence tasks).
15. **Forensics AI (`ENG-15-FORENSICS`)**: Automated DFIR engine parsing Volatility memory dumps (`malfind` hollowed regions), Windows registry run keys (`RunOnce`), and EXIF steganography (`T1027`).

---

## 4. Standardized Inference Interface & Canonical 16-D Feature Vector Binding

To ensure all 15 sub-engines can execute collaboratively under the **Master AEGIS AI ENGINE Controller**, every sub-engine adheres to an immutable inference contract defined inside `engine_registry.py`:

```python
# Standardized Inference Contract across all 15 AI Sub-Engines
@dataclass
class EngineInferenceResult:
    engine_id: str                      # e.g., 'ENG-02-MALWARE'
    threat_score: float                 # Continuous Risk Score [0.0 -> 1.0]
    predicted_label: str                # e.g., 'RANSOMWARE_PAYLOAD'
    confidence: float                   # Statistical Confidence [0.0 -> 1.0]
    canonical_vector_16d: np.ndarray    # Standardized 16-Element Float32 Tensor
    mitre_ttp_matches: List[str]        # e.g., ['T1055', 'T1486']
    recommended_soar_action: str        # e.g., 'AUTOMATED_SOAR_ISOLATION'
```

---

## 5. Model Training Strategy Transition (Step 5 to Step 6 Phase Gate)

We have now formally codified our **Master AI Engine Topology** across all **15 Specialized AI Sub-Engines**, fully bound to our **16 Enterprise Preprocessors** ($100\%$ schema coverage) and our **16-Dimensional Feature Vector Matrix**.

```text
Step 1: Threat Assessment & CISO Mandate        [COMPLETED]
Step 2: Software Requirements Specification (SRS)[COMPLETED]
Step 3: Enterprise Architecture Blueprint        [COMPLETED]
Step 4: AI Architecture & Ensemble Strategy     [COMPLETED]
Step 5: Complete Preprocessing Architecture      [COMPLETED across All 16 Schemas & 15 AI Engines]
---------------------------------------------------------------------------------------------------
Step 6: AI Model Training Architecture           [NEXT PHASE GATE]
```

---
**END OF AI ENGINE TOPOLOGY & 15 SUB-ENGINE ARCHITECTURE SPECIFICATION**  
*Document Reference: AEGIS-ENGINE-TOPOLOGY-15-2026-V1.0 — Approved for Engineering Step 5 Review*
