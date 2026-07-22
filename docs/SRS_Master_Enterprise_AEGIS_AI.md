# SOFTWARE REQUIREMENTS SPECIFICATION (SRS)
## AEGIS AI — Enterprise AI-Powered Cyber Defense Platform (Phase 2 Master Specification)
**Document Reference:** AEGIS-SRS-IEEE29148-2026-V2.0  
**Compliance Standard:** ISO/IEC/IEEE 29148:2018 (Systems and software engineering — Life cycle processes — Requirements engineering) & IEEE Std 830-1998  
**Prepared By:** Enterprise Solution Architecture, Senior Business Analysis, CISO Practice, Senior AI & DevSecOps Engineering  
**Project Classification:** Educational, Portfolio, and Simulated Enterprise SOC Demonstration Platform  
**Date of Issue:** July 20, 2026  
**Status:** Approved Phase 2 Software Requirements Specification  

---

## Table of Contents
1. [Executive Summary](#1-executive-summary)
2. [Purpose](#2-purpose)
3. [Scope](#3-scope)
4. [Definitions](#4-definitions)
5. [Acronyms](#5-acronyms)
6. [References](#6-references)
7. [Intended Audience](#7-intended-audience)
8. [Business Problem](#8-business-problem)
9. [Business Goals](#9-business-goals)
10. [Project Objectives](#10-project-objectives)
11. [Stakeholders](#11-stakeholders)
12. [User Personas](#12-user-personas)
13. [User Roles](#13-user-roles)
14. [Assumptions](#14-assumptions)
15. [Constraints](#15-constraints)
16. [Dependencies](#16-dependencies)
17. [Functional Requirements](#17-functional-requirements)
18. [Non-Functional Requirements](#18-non-functional-requirements)
19. [Security Requirements](#19-security-requirements)
20. [Privacy Requirements](#20-privacy-requirements)
21. [Availability Requirements](#21-availability-requirements)
22. [Reliability Requirements](#22-reliability-requirements)
23. [Scalability Requirements](#23-scalability-requirements)
24. [Performance Requirements](#24-performance-requirements)
25. [Maintainability](#25-maintainability)
26. [Usability](#26-usability)
27. [Compliance Considerations](#27-compliance-considerations)
28. [Risks](#28-risks)
29. [Mitigation Strategies](#29-mitigation-strategies)
30. [Use Cases](#30-use-cases)
31. [Use Case Diagram (Text Description)](#31-use-case-diagram-text-description)
32. [Activity Flow](#32-activity-flow)
33. [User Journey](#33-user-journey)
34. [System Context](#34-system-context)
35. [High-Level Modules](#35-high-level-modules)
36. [AI Modules](#36-ai-modules)
37. [Database Requirements](#37-database-requirements)
38. [API Requirements](#38-api-requirements)
39. [Logging Requirements](#39-logging-requirements)
40. [Audit Requirements](#40-audit-requirements)
41. [Incident Management Requirements](#41-incident-management-requirements)
42. [Digital Forensics Requirements](#42-digital-forensics-requirements)
43. [Threat Intelligence Requirements](#43-threat-intelligence-requirements)
44. [Reporting Requirements](#44-reporting-requirements)
45. [Dashboard Requirements](#45-dashboard-requirements)
46. [Notifications](#46-notifications)
47. [Future Enhancements](#47-future-enhancements)
48. [Acceptance Criteria](#48-acceptance-criteria)
49. [Success Metrics](#49-success-metrics)
50. [Appendix](#50-appendix)

---

## 1. Executive Summary

The **AEGIS AI Enterprise AI-Powered Cyber Defense Platform** is a modular, multi-tiered cybersecurity orchestration, analytical, and digital forensics ecosystem developed as an educational, portfolio, and demonstration project inspired by real-world enterprise Security Operations Center (SOC) workflows. Operating under the structural mandate of **Protect • Detect • Analyze • Respond**, AEGIS AI bridges the gap between theoretical cybersecurity data science and production-grade security engineering.

This Phase 2 Software Requirements Specification (SRS) establishes the formal IEEE 29148 contractual baseline for platform capabilities, architectural boundaries, and AI decision support integrations. To ensure strict realism and scientific integrity, this document explicitly distinguishes between **Demonstration Capabilities** (what the platform executes using public benchmark datasets and simulated host environments), **Production Architecture Concepts** (how the system is architected to reflect true enterprise Zero Trust and Defense-in-Depth principles), and **Future Extensibility** (how the platform scales toward commercial or agency deployment).

AEGIS AI does **not** claim to prevent all cyber attacks, detect every polymorphic malware strain, or replace human SOC analysts. Instead, it positions Artificial Intelligence as a high-velocity **decision support co-pilot** that augments human intelligence, dramatically reducing alert triage latency while preserving strict human-in-the-loop oversight and judicial evidentiary integrity.

---

## 2. Purpose

The purpose of this SRS is to define the functional, non-functional, security, and data requirements for Phase 2 of the AEGIS AI platform. Specifically, this document serves to:
1. Provide a rigorous, unambiguous technical specification for software engineers, data scientists, and DevOps architects building the demonstration platform.
2. Formalize the exact input, output, decision support role, and human oversight boundaries for each of the 15 specialized AI detection engines (`Threat AI`, `Malware AI`, `Phishing AI`, `Network AI`, `Fraud AI`, `Behavior AI`, `Insider AI`, `Risk AI`, `Chat AI`, `DDoS AI`, `SQL AI`, `Bot AI`, `API AI`, `Cloud AI`, and `Forensics AI`).
3. Establish clear verification criteria (`Requirement IDs`, `Priorities`, `Acceptance Criteria`, and `Dependencies`) across all system capabilities to guide Quality Assurance (QA) and security verification testing.

---

## 3. Scope

### 3.1 In-Scope Demonstration & Simulation Capabilities
* **Simulated Telemetry Ingestion:** Processing structured JSON logs, simulated eBPF/ETW host events, network flow data (`PCAP`/NetFlow), and benchmark cybersecurity datasets (e.g., `UNSW-NB15`, `CICIDS2017`, `BODMAS`, `Enron Phishing`).
* **15-Engine AI Detection Topology:** Real-time transformation of raw telemetry into standardized 16-Dimensional feature vectors (`vector_16d`), evaluated across statistical isolation trees, gradient-boosted decision trees, deep PyTorch autoencoders, and Transformer NLP models.
* **Simulated SOAR & Incident Management:** Automated creation of correlated security incidents mapped to MITRE ATT&CK v14 tactics and execution of simulated containment playbooks (`ISOLATE_HOST`, `TERMINATE_PID`, `BLOCK_IP`) dispatched via Redis async queues.
* **Digital Forensics Evidentiary Workbench:** Multipart uploading of binary artifacts (`.dmp`, `.pcap`), simultaneous streaming SHA-256/MD5 cryptographic hashing, multi-rule YARA scanning, and simulated WORM retention in MinIO object buckets.
* **Interactive SOC Command Center:** A glassmorphic, dark-mode web application (`React 18`, `TypeScript`, `Tailwind CSS`) providing live WebSocket alert tickers, role-based dashboards (`SOC_Lead`, `Analyst`, `Forensics`), and conversational AI Copilot root-cause inquiries.

### 3.2 Out-of-Scope Capabilities (Explicit Realism Boundaries)
* **Direct Physical Hardware Access:** The platform does not interface with bare-metal network interface cards (NICs) at ring-0 or custom Hardware Security Module (HSM) physical appliances.
* **Guaranteed Zero-Day Immunity:** The platform does not claim $100\%$ detection of zero-day kernel rootkits or proprietary nation-state cyber weapons outside learned statistical vectors.
* **Autonomous Offensive Countermeasures:** Active retaliatory hacking, external C2 infrastructure disruption, or offensive exploitation attacks against external IP ranges are strictly out of scope.
* **Complete Human Replacement:** Automated SOAR isolation is strictly restricted to simulated environments or human-approved workflows; AI outputs serve exclusively as analytical recommendations for human review.

---

## 4. Definitions

| Term | Formal IEEE 29148 Definition within AEGIS AI |
| :--- | :--- |
| **Telemetry Vector** | A structured, time-stamped JSON object capturing system, network, or application events emitted by a simulated endpoint sensor or dataset stream. |
| **16-Dimensional Feature Vector (`vector_16d`)** | The canonical numerical tensor format $(x_1, x_2, \dots, x_{16}) \in \mathbb{R}^{16}$ standardized across all 16 preprocessing pipelines to feed the AI detection ensemble. |
| **Ensemble Anomaly Score** | A weighted composite threat probability score ($0.0 \to 100.0$) generated by combining outputs from unsupervised isolation trees, supervised classifiers, and deep autoencoders. |
| **Zero Trust Architecture (ZTA)** | A security design paradigm where no entity, user, or microservice is granted trust based on network perimeter location; every interaction requires cryptographic authentication. |
| **Write-Once-Read-Many (WORM)** | A data storage retention enforcement model ensuring that once an evidentiary file (`.dmp`, `.pcap`) is stored and cryptographically hashed, it cannot be modified or deleted. |
| **Human-In-The-Loop (HITL)** | A mandatory governance constraint requiring explicit confirmation by an authenticated SOC Lead before executing destructive containment actions on critical infrastructure. |

---

## 5. Acronyms

| Acronym | Definition | Acronym | Definition |
| :--- | :--- | :--- | :--- |
| **API** | Application Programming Interface | **MFA** | Multi-Factor Authentication |
| **APT** | Advanced Persistent Threat | **MITRE ATT&CK** | Adversarial Tactics, Techniques, and Common Knowledge |
| **ASVS** | Application Security Verification Standard | **MSE** | Mean Squared Error (Neural Loss) |
| **CISO** | Chief Information Security Officer | **NFR** | Non-Functional Requirement |
| **CJIS** | Criminal Justice Information Services | **NLP** | Natural Language Processing |
| **CSP** | Content Security Policy | **ONNX** | Open Neural Network Exchange |
| **DAST** | Dynamic Application Security Testing | **PCAP** | Packet Capture Data |
| **DDoS** | Distributed Denial of Service | **PII** | Personally Identifiable Information |
| **DLL** | Dynamic Link Library | **RBAC** | Role-Based Access Control |
| **eBPF** | Extended Berkeley Packet Filter | **SAST** | Static Application Security Testing |
| **ETW** | Event Tracing for Windows | **SIEM** | Security Information and Event Management |
| **FCP** | First Contentful Paint | **SLO / SLA** | Service Level Objective / Agreement |
| **HMAC** | Hash-based Message Authentication Code | **SOAR** | Security Orchestration, Automation, and Response |
| **HSM** | Hardware Security Module | **SQL** | Structured Query Language |
| **HSTS** | HTTP Strict Transport Security | **SRS** | Software Requirements Specification |
| **IOC** | Indicator of Compromise | **TOTP** | Time-Based One-Time Password |
| **JSON** | JavaScript Object Notation | **TTP** | Tactics, Techniques, and Procedures |
| **JWT** | JSON Web Token | **UUID** | Universally Unique Identifier |
| **KPI** | Key Performance Indicator | **WORM** | Write-Once-Read-Many |

---

## 6. References

1. **ISO/IEC/IEEE 29148:2018:** *Systems and software engineering — Life cycle processes — Requirements engineering.*
2. **IEEE Std 830-1998:** *IEEE Recommended Practice for Software Requirements Specifications.*
3. **NIST SP 800-207:** *Zero Trust Architecture,* National Institute of Standards and Technology, 2020.
4. **NIST CSF 2.0:** *The NIST Cybersecurity Framework Version 2.0,* February 2024.
5. **OWASP ASVS Level 3:** *Application Security Verification Standard Version 4.0,* OWASP Foundation.
6. **MITRE ATT&CK v14:** *Enterprise Taxonomy and TTP Mapping Matrix,* The MITRE Corporation, 2023.
7. **ISO/IEC 27037:2012:** *Guidelines for identification, collection, acquisition, and preservation of digital evidence.*

---

## 7. Intended Audience

This specification is authored for the following technical and analytical stakeholders:
* **Enterprise Solution Architects & Software Engineers:** For building the FastAPI backend, React 18 frontend, and microservice container architecture.
* **Senior AI Architects & Data Scientists:** For implementing the 16-dataset preprocessing engines, model training loops, and ONNX/TorchScript inference wrappers.
* **Chief Information Security Officers (CISOs) & Security Consultants:** For verifying alignment with NIST CSF, Zero Trust, OWASP ASVS, and defense-in-depth principles.
* **Quality Assurance (QA) & DevSecOps Specialists:** For constructing automated test harnesses, traceability matrices, and vulnerability scanning pipelines (`SAST`/`DAST`).
* **Academic Reviewers & Portfolio Evaluators:** For evaluating the architectural depth, real-world relevance, and engineering execution of the AEGIS AI demonstration platform.

---

## 8. Business Problem

Enterprise Security Operations Centers (SOCs) currently face a severe operational crisis driven by three compounding factors:
1. **Asymmetric Threat Evolution:** Cyber adversaries utilize automated scripts, polymorphic packers, and generative AI to launch high-velocity attacks (`ransomware`, `credential stuffing`, `C2 tunneling`) that bypass static, signature-dependent EDR and firewall rules.
2. **Alert Overload & Human Fatigue:** Modern enterprise networks emit millions of raw logs per hour. Traditional SIEM solutions generate excessive false positives ($\ge 40\%$), forcing analysts into manual triage loops that cause alert fatigue, high staff turnover, and extended dwell times averaging over 16 days.
3. **Fragmented Tooling & Siloed Telemetry:** Security teams typically operate 15 to 30 disparate point solutions (network monitors, endpoint agents, cloud log viewers, threat feeds). This fragmentation prevents unified correlation, forcing manual pivoting between screens and introducing critical delays during incident containment.

---

## 9. Business Goals

AEGIS AI addresses these challenges through four foundational business goals tailored for a simulated enterprise SOC environment:
* **Goal 1 (Unified Telemetry Fusion):** Consolidate disparate security event streams (`Linux/Win endpoints`, `PCAP network traffic`, `API logs`, `cloud IAM`) into a single time-series hypertable structure (`TimescaleDB`) for cross-vector visibility.
* **Goal 2 (AI-Augmented Triage Acceleration):** Deploy a multi-tiered AI ensemble to continuously score anomaly probabilities, filtering out benign background noise and highlighting top-priority threats with sub-second analytical justifications.
* **Goal 3 (Accelerated Response via Decision Support):** Reduce Mean Time to Respond (MTTR) by providing SOC analysts with pre-built, automated containment playbooks (`ISOLATE_HOST`, `BLOCK_IP`) that can be executed via one-click human confirmation or simulated autonomous triggers.
* **Goal 4 (Evidentiary Chain-of-Custody Preservation):** Ensure that all ingested digital artifacts (`.dmp`, `.pcap`) are cryptographically locked and verified at capture, simulating courtroom-ready digital forensic standards.

---

## 10. Project Objectives

The project objectives establish quantitative benchmarks for evaluating platform performance during demonstration testing:

| Objective ID | Metric Category | Quantitative Target / SLO | Demonstration Measurement Methodology |
| :--- | :--- | :--- | :--- |
| **OBJ-01** | **Ingestion Throughput** | Sustained processing of $\ge 10,000$ simulated events/sec across async gateway nodes. | Measured using `locust` / `JMeter` load testing scripts against `/api/v1/endpoints/telemetry`. |
| **OBJ-02** | **Feature Engineering Speed** | Transformation of raw log payloads into canonical `vector_16d` format in $< 5.0\text{ ms}$. | Measured via internal `pipeline_orchestrator.py` timestamp logging across 10,000 batch runs. |
| **OBJ-03** | **AI Ensemble Accuracy** | $\ge 94.0\%$ F1-Score and $\le 2.0\%$ False Positive Rate across benchmark test datasets (`CICIDS2017`, `UNSW-NB15`). | Evaluated using standard `scikit-learn` classification reports and ROC-AUC curve generation during model verification. |
| **OBJ-04** | **Simulated Containment Velocity** | Sub-$3.0\text{ second}$ round-trip latency from AI anomaly trigger ($\text{score} \ge 80$) to Redis `soar:commands` queue dispatch and simulated acknowledgment. | Measured from initial WebSocket alert broadcast to receipt of simulated endpoint acknowledgment webhook. |
| **OBJ-05** | **Evidentiary Hash Verification** | $100\%$ simultaneous SHA-256 and MD5 hash match accuracy across all uploaded forensic memory and packet dump artifacts. | Verified via automated checksum assertions comparing local file hashes against database records. |

---

## 11. Stakeholders

| Stakeholder Group | Role in Demonstration / Portfolio Context | Expectations & Key Interests |
| :--- | :--- | :--- |
| **Academic Supervisors / Portfolio Reviewers** | Evaluators of architectural design, code cleanliness, and adherence to software engineering standards. | Rigorous IEEE documentation, clean microservice separation, realistic simulation of SOC workflows, and defensible AI model architectures. |
| **Simulated SOC Lead (`SOC_Lead`)** | Tier-3 Security Operations Manager persona overseeing platform governance and critical incidents. | Unified dashboard clarity, rapid incident triage capabilities, reliable role-based access control, and effective playbook orchestration. |
| **Simulated Security Analyst (`Analyst`)** | Tier-1 / Tier-2 Threat Hunter persona investigating daily SIEM alerts and anomalies. | Intuitive dark-mode UI, low-latency search filters, accurate AI Copilot explanations, and minimal false-positive noise. |
| **Simulated Forensics Specialist (`Forensics`)** | Digital Evidence Investigator persona analyzing memory dumps and network packet captures. | Seamless multipart binary upload, instant SHA-256/MD5 hashing, automated YARA rule matches, and PCAP stream parsing. |
| **DevSecOps / Systems Engineering Team** | Maintainers of container infrastructure, CI/CD pipelines, and database performance. | Automated Docker containerization, straightforward configuration (`.env`), robust TimescaleDB/Redis indexing, and clean OpenAPI Swagger docs. |

---

## 12. User Personas

### 12.1 Persona 1: Marcus Vance — Senior SOC Team Lead (`SOC_Lead`)
* **Background:** 10+ years in critical infrastructure cyber defense; manages a 12-person 24/7 SOC shift.
* **Pain Points:** Overwhelmed by false alarms during major network updates; frustrated by slow coordination between network and endpoint teams during active ransomware outbreaks.
* **Platform Goals:** Needs instantaneous visibility across all active high-severity incidents (`Score >= 80`), automated mapping to MITRE ATT&CK TTPs, and reliable one-click execution of host isolation playbooks.

### 12.2 Persona 2: Elena Rostova — Tier-2 Threat Analyst (`Analyst`)
* **Background:** 3 years in cybersecurity analysis; skilled in log querying (`SQL`/`Splunk`) and basic scripting.
* **Pain Points:** Spends hours manually correlating obscure command-line arguments across disparate logs to determine if an alert represents a true zero-day exploit or benign administrative activity.
* **Platform Goals:** Relies on the natural language **AI Threat Copilot (`AiCopilot`)** to instantly explain complex multi-stage attack chains and suggest concrete containment recommendations within seconds.

### 12.3 Persona 3: Dr. Arthur Chen — Lead Digital Forensics Investigator (`Forensics`)
* **Background:** Former law enforcement cyber crime investigator specializing in volatile memory and network packet analysis.
* **Pain Points:** Digital artifacts often lack verifiable chain-of-custody timestamps and checksums at point of capture, creating legal vulnerabilities during case reporting.
* **Platform Goals:** Demands automated, simultaneous SHA-256/MD5 cryptographic hashing upon file upload, automated YARA evaluation against known trojan/rootkit definitions, and WORM storage locking.

---

## 13. User Roles

AEGIS AI implements strict Role-Based Access Control (RBAC) governed by the Principle of Least Privilege:

```mermaid
graph TD
    User([Authenticated User Identity]) --> Auth[Zero Trust JWT + TOTP MFA Validation]
    Auth --> RBAC{RBAC Policy Engine}
    RBAC -->|SOC_Lead| L[SOC Lead Role]
    RBAC -->|Analyst| A[Analyst Role]
    RBAC -->|Forensics| F[Forensics Specialist Role]
    
    L -->|Full Administrative Access| P1[System Config, User Management, SOAR Host Isolation, Playbook Authoring]
    A -->|Operational Triage Access| P2[SIEM Alert Review, AI Copilot Queries, Telemetry Search, Read-Only Forensics]
    F -->|Evidentiary Workbench Access| P3[Upload Memory/PCAP Artifacts, Run YARA Scans, Chain of Custody Auditing]
```

### 13.1 Role Matrix & Privileges

| Role Name | Seed Identity Email | Cryptographic Passphrase | MFA Policy | Permitted Operations & Access Scope |
| :--- | :--- | :--- | :--- | :--- |
| **SOC_Lead** | `lead@aegis-ai.gov` | `AegisSuperAdmin#2026` | Mandatory TOTP (`RFC 6238`) | Full platform administration, user/RBAC management, manual/automated SOAR host isolation (`ISOLATE_HOST`), playbook creation, incident escalation, and critical system reconfiguration. |
| **Analyst** | `analyst@aegis-ai.gov` | `AegisAnalyst#2026` | Mandatory TOTP (`RFC 6238`) | SIEM alert triage, AI Copilot conversational querying, MITRE ATT&CK correlation analysis, raw telemetry search, and read-only viewing of forensics and endpoint statuses. |
| **Forensics** | `forensics@aegis-ai.gov` | `AegisForensic#2026` | Mandatory TOTP (`RFC 6238`) | Binary forensic artifact uploading (`.dmp`, `.pcap`), multi-rule YARA scan execution, PCAP string extraction, chain-of-custody verification, and read-only incident timeline attachment. |

---

## 14. Assumptions

1. **Simulated Host Connectivity:** It is assumed that simulated endpoint sensors (`linux/windows/macos` agents) have continuous or intermittently buffered TCP/IP connectivity to the FastAPI edge ingestion gateway over HTTP/WSS ports `8000`.
2. **Pre-Processed Benchmark Datasets:** It is assumed that offline dataset training streams (`UNSW-NB15`, `CICIDS2017`, `BODMAS`, etc.) can be parsed and mapped into the canonical 16-Dimensional feature vector matrix (`vector_16d`) without requiring proprietary third-party dataset decoders.
3. **Containerized Execution Environment:** It is assumed that the deployment host provides a Linux/macOS kernel capable of running Docker Engine 24+ and Docker Compose v2 with at least `8 vCPU cores` and `16 GB RAM` allocated across the microservice stack.
4. **Human Analyst Presence:** It is assumed that while AI models generate continuous threat scores and recommendations, an authenticated human `SOC_Lead` is available during demonstration scenarios to review and confirm critical containment actions (`HITL`).

---

## 15. Constraints

1. **No Kernel Ring-0 Driver Modification:** The platform must execute entirely within user space (`Python psutil`, standard `eBPF` helper maps, ETW trace listeners) without requiring custom kernel-mode drivers (`.sys` / `.ko`) that require cryptographic Microsoft/Apple OS vendor signing.
2. **Public Dataset Simulation Bounds:** AI model training and anomaly baselines must rely strictly on publicly accessible cybersecurity benchmark datasets and synthetic simulated traffic; no proprietary, classified, or restricted live government network data may be utilized.
3. **Open-Source Software Mandate:** All platform libraries, database extensions (`TimescaleDB`), in-memory brokers (`Redis`), object stores (`MinIO`), and machine learning frameworks (`PyTorch`, `XGBoost`, `ONNX`) must be free, open-source, or commercially permissive under MIT/Apache-2.0 licenses.
4. **Memory & CPU Bounds:** Total memory footprint across all running Docker containers (`nginx`, `frontend`, `backend`, `timescaledb`, `redis`, `minio`) must not exceed `14 GB RAM` during standard demonstration execution to ensure stability on standard engineering laptops.

---

## 16. Dependencies

1. **TimescaleDB (`PostgreSQL 15+`):** Essential for time-series hypertable chunking and continuous aggregation materialized views (`telemetry_events`).
2. **Redis (`v7.2+`):** Essential for asynchronous pub/sub WebSocket alert broadcasting (`aegis:alerts:live`), rate limiting token buckets, and SOAR command queues (`soar:commands`).
3. **MinIO (`RELEASE.2024+`):** Essential for S3-compatible, high-throughput binary storage of digital evidence artifacts (`.dmp`, `.pcap`) with WORM retention locking.
4. **Python (`v3.11+`) & FastAPI (`v0.110+`):** Required for asynchronous backend API orchestration, `Pydantic v2` data validation, and AI model inference execution.
5. **Node.js (`v20+`) & Vite (`v5+`):** Required for building, bundling, and serving the React 18 TypeScript SOC Command Center frontend.
6. **PyTorch (`v2.2+`) & ONNX Runtime:** Required for loading and executing deep neural network autoencoders and gradient-boosted decision trees.

---

## 17. Functional Requirements

### 17.1 Endpoint & Telemetry Ingestion (FR-EP)

| Requirement ID | Requirement Description | Priority | Business Justification | Acceptance Criteria | Dependencies |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **FR-EP-01** | The system MUST accept structured telemetry JSON payloads from simulated multi-OS agents (`Linux`, `Windows`, `macOS`) containing host CPU, memory, process creation rate, and network connection velocity. | Critical | Forms the raw data foundation for all subsequent SIEM correlation and AI anomaly detection. | API returns `201 Created` upon valid payload ingestion and stores row in TimescaleDB `telemetry_events` table within P99 $< 15\text{ms}$. | FastAPI Ingestion Router, TimescaleDB |
| **FR-EP-02** | Each endpoint sensor MUST maintain a local SQLite ring buffer (`~/.aegis/agent_buffer.db`) to buffer up to 72 hours of telemetry during network disconnects and resynchronize monotonically upon reconnect. | High | Prevents critical log loss during network blackouts or adversary-initiated network cuts. | During simulated disconnect, agent writes to local `.db`. Upon reconnection, agent transmits all queued records sequentially without duplication. | SQLite 3 (`agent_buffer.db`) |
| **FR-EP-03** | Each incoming telemetry payload MUST present a valid HMAC-SHA256 request signature in the `X-Aegis-Agent-Signature` header calculated with the agent's shared secret and timestamp ($\pm 30\text{s}$ check). | High | Prevents telemetry replay attacks and spoofed data injection from unauthorized endpoints. | API rejects requests with invalid HMACs or timestamps older than $30\text{ seconds}$ with `401 Unauthorized`. | `SecurityHeadersMiddleware`, `AuthService` |
| **FR-EP-04** | The ingestion pipeline MUST automatically parse incoming command lines and registry paths against embedded MITRE ATT&CK rulesets, assigning explicit Tactics and Techniques (`T1059.001`, `T1055`). | High | Enables standardized threat classification aligned with international enterprise SOC taxonomies. | Ingested events containing `powershell.exe -enc` are automatically tagged with `T1059.001 - PowerShell` in database column `mitre_technique`. | `utils/mitre_mapper.py` |

### 17.2 AI Detection & Correlation Engine (FR-AI)

| Requirement ID | Requirement Description | Priority | Business Justification | Acceptance Criteria | Dependencies |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **FR-AI-01** | The backend MUST transform every ingested telemetry vector into a standardized 16-Dimensional feature vector (`vector_16d`) utilizing `pipeline_orchestrator.py` within $< 5\text{ms}$. | Critical | Standardized numerical tensors are required to feed multi-model AI ensembles without dimension mismatch errors. | Raw JSON inputs produce an exact 16-element float array (`cpu_pct`, `mem_pct`, `proc_rate`, etc.) adhering to `EngineInferenceResult` contract. | `pipeline_orchestrator.py`, `zero_trust_fusion_preprocessor.py` |
| **FR-AI-02** | The system MUST execute concurrent or ensemble evaluation of the 16-D vector across `Isolation Forest`, `XGBoost`, and `PyTorch ZeroDayAutoencoder` models to compute a composite anomaly score ($0-100$). | Critical | Multi-tiered ensemble voting drastically reduces false positives while catching unknown zero-day deviations. | For every event, `anomaly_score` is computed where scores $\ge 80.0$ denote critical zero-day / high-severity threats. | `ai_engines/*`, `engine_registry.py` |
| **FR-AI-03** | When an event composite anomaly score exceeds $\ge 80.0$, the correlation engine MUST automatically create an entry in the `incidents` table and trigger a critical WebSocket alert broadcast. | High | Automates the creation of actionable incident tickets for high-severity threats requiring immediate triage. | Database record is created in `incidents` and a JSON alert message is broadcast over `aegis:alerts:live` pub/sub channel. | TimescaleDB, Redis Pub/Sub |
| **FR-AI-04** | The platform MUST provide a Natural Language **AI Threat Copilot (`AiCopilot`)** endpoint capable of synthesizing human-readable root-cause explanations and containment suggestions for selected incidents. | Medium | Augments human analyst capabilities by summarizing complex attack chains and reducing investigation dwell time. | `POST /api/v1/copilot/query` returns a structured markdown response explaining the attack chain and recommending exact SOAR playbooks. | Transformer/LLM Reasoning Engine |

---

## 18. Non-Functional Requirements

| Requirement ID | Requirement Description | Priority | Business Justification | Acceptance Criteria | Dependencies |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **NFR-01** | **Ingestion Processing Latency:** The P99 latency from endpoint telemetry reception at `/api/v1/endpoints/telemetry` to database insertion in TimescaleDB MUST NOT exceed $15\text{ milliseconds}$. | Critical | Prevents API gateway connection timeouts and memory queue overflows during volumetric data spikes. | $99\%$ of requests measured over 10,000 continuous HTTP POST attempts complete in $< 15.0\text{ ms}$. | FastAPI async workers, TimescaleDB indexing |
| **NFR-02** | **AI Ensemble Inference Speed:** Anomaly scoring across all three core models (`Isolation Forest`, `XGBoost`, `Autoencoder`) for a single `vector_16d` MUST complete within $\le 4.5\text{ milliseconds}$ per event. | Critical | High-speed inference ensures real-time detection without bottlenecking the asynchronous API ingestion loop. | Time elapsed between feature vector input and return of `EngineInferenceResult` is $\le 4.5\text{ ms}$ on standard CPU. | ONNX Runtime / PyTorch C++ wrapper |
| **NFR-03** | **UI Rendering Performance:** The React 18 SOC Command Center initial bundle load MUST occur in $< 1.2\text{ seconds}$ and maintain $60\text{ FPS}$ during real-time WebSocket chart updates. | High | A responsive interface prevents eye strain and visual lag for SOC analysts working under high-stress conditions. | Lighthouse browser audit confirms First Contentful Paint (FCP) $< 1.2\text{s}$ and Recharts rendering maintains $60\text{ FPS}$. | Vite build optimization, React `useMemo`/`useCallback` |
| **NFR-04** | **System Modular Interoperability:** $100\%$ of platform functionality MUST be exposed via RESTful endpoints adhering to OpenAPI 3.0 standards, with live Swagger documentation available at `/api/v1/openapi.json`. | High | Open API standards guarantee seamless integration with third-party enterprise tools (`SIEMs`, `SOARs`, `Ticketing`). | Accessing `/docs` in browser renders interactive Swagger UI where every endpoint schema matches actual implementation. | FastAPI `openapi()` auto-generation |

---

## 19. Security Requirements

| Requirement ID | Requirement Description | Priority | Business Justification | Acceptance Criteria | Dependencies |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **SEC-01** | **Argon2id Password Hashing:** All user passwords MUST be hashed using `Argon2id` with strict memory ($65,536\text{ KB}$), time ($3$ iterations), and parallelism ($4$ threads) parameters prior to storage. | Critical | Protects user credentials against offline GPU brute-force and rainbow table attacks even in the event of database compromise. | Database inspection reveals `$argon2id$v=19$m=65536,t=3,p=4$...` hash strings; legacy MD5/SHA hashes are rejected. | `passlib` / `argon2-cffi`, `AuthService` |
| **SEC-02** | **Short-Lived JWT & Session Rotation:** User authentication sessions MUST be governed by short-lived JSON Web Tokens (`access_token` expiry: $15\text{ minutes}$) accompanied by secure `HttpOnly` refresh tokens. | High | Limits the vulnerability window of stolen session tokens and enforces continuous re-validation of user access rights. | Expired access tokens ($>15\text{ min}$) trigger `401 Unauthorized`; calling `/auth/refresh` rotates token securely. | `PyJWT`, `AuthService` |
| **SEC-03** | **Time-Based One-Time Password (`TOTP`) MFA:** All high-security seed accounts (`SOC_Lead`, `Analyst`, `Forensics`) MUST enforce `RFC 6238` compliant TOTP Multi-Factor Authentication during login and SOAR execution. | Critical | Enforces Zero Trust identity validation and prevents compromised passwords from enabling unauthorized host isolation. | Login requires valid 6-digit TOTP code; executing `ISOLATE_HOST` requires re-entering current TOTP code. | `pyotp`, `AuthService`, `soar_service.py` |
| **SEC-04** | **Strict HTTP Edge Headers:** The backend and edge gateway MUST inject strict security headers (`HSTS`, `CSP`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`) on $100\%$ of HTTP responses. | High | Protects the web application against Cross-Site Scripting (XSS), clickjacking, and MIME-sniffing vulnerabilities. | `curl -I` inspection confirms presence of all four mandatory security headers on API responses. | `SecurityHeadersMiddleware`, Nginx configuration |
| **SEC-05** | **Parameterized ORM Queries:** Raw SQL string concatenation is strictly forbidden. All database interactions MUST execute via parameterized `SQLAlchemy 2.0` ORM expressions to eliminate SQL injection (`OWASP A03`). | Critical | Eliminates SQL injection vulnerabilities across all REST endpoints and data filtering queries. | Static analysis (`Bandit`/`SonarQube`) confirms zero instances of raw string interpolation (`f"SELECT * FROM ... where id = {x}"`). | `SQLAlchemy 2.0` ORM models |

---

## 20. Privacy Requirements

| Requirement ID | Requirement Description | Priority | Business Justification | Acceptance Criteria | Dependencies |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **PRIV-01** | **Automated PII Masking:** The ingestion pipeline MUST automatically mask sensitive Personally Identifiable Information (PII) strings (e.g., social security numbers, credit cards) within raw command-line logs before persistence. | High | Ensures compliance with data minimization mandates (`GDPR`, `CJIS`) by preventing unmasked citizen PII from resting in logs. | Ingested command line `app.exe --ssn 123-45-6789` is persisted in database as `app.exe --ssn [REDACTED_SSN]`. | Regex sanitization filter in `TelemetryIngestController` |
| **PRIV-02** | **Role-Based Field Redaction:** Analysts without `SOC_Lead` clearance MUST receive redacted views of user identity attributes (`Login User`, `Local Path`) when triaging benign or low-severity SIEM events ($\text{score} < 50$). | Medium | Protects internal employee privacy during routine, low-level monitoring and baseline checks. | Querying `/api/v1/siem/alerts` with `Analyst` token for low-score events returns `user: [REDACTED_ROLE_POLICY]`. | `RBACGuard`, `SiemService` |
| **PRIV-03** | **Data Lifecycle & Retention Purging:** TimescaleDB continuous retention policies MUST automatically purge non-evidentiary raw telemetry older than $365\text{ days}$ (`retention_period = '1 year'`) while preserving locked evidence. | High | Prevents indefinite retention of massive raw log files while adhering to statutory evidentiary preservation schedules. | Executing TimescaleDB retention job successfully drops daily chunks older than $365\text{ days}$ without modifying `forensic_evidence`. | TimescaleDB `add_retention_policy()` |

---

## 21. Availability Requirements

| Requirement ID | Requirement Description | Priority | Business Justification | Acceptance Criteria | Dependencies |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **AVAIL-01** | **High Availability Uptime Envelope:** The core SIEM and SOAR backend platform MUST maintain an uptime SLA of $99.99\%$ ($< 52.6\text{ minutes}$ unplanned downtime per year) via redundant container replication. | High | Mission-critical SOC monitoring platforms cannot suffer extended outages during active cybersecurity incidents. | Docker Swarm/Kubernetes deployment with $2+$ replicas of API backend ensures continuous service during single-node failure. | Docker Compose / Swarm replication |
| **AVAIL-02** | **Graceful Degradation Under AI Saturation:** If the AI inference engine experiences temporary saturation or timeout ($>15\text{ ms}$), the SIEM ingestion pipeline MUST gracefully fall back to rule-based evaluation without dropping telemetry. | Critical | Ensures that raw telemetry collection and basic signature checks continue uninterrupted even if heavy AI models slow down. | Simulating AI worker freeze results in API returning `anomaly_score: 0.0 (fallback_mode)` while still persisting raw log row cleanly. | `ai_engines` timeout wrapper |

---

## 22. Reliability Requirements

| Requirement ID | Requirement Description | Priority | Business Justification | Acceptance Criteria | Dependencies |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **REL-01** | **Zero Data Loss During Redis Restart:** All Redis pub/sub alert queues and pending SOAR command lists (`soar:commands:{uuid}`) MUST utilize Redis AOF (Append Only File) persistence to survive container restarts. | High | Ensures pending containment directives are not lost if the in-memory broker container restarts mid-incident. | Restarting `aegis-redis` container does not flush pending commands queued under `soar:commands:{uuid}` list. | Redis configuration (`appendonly yes`) |
| **REL-02** | **Automated Database Connection Pool Recovery:** The `SQLAlchemy` async connection pool MUST automatically detect broken database connections and reconnect transparently with exponential backoff (`pool_pre_ping=True`). | High | Prevents backend crash loops if the TimescaleDB container experiences momentary network flutters. | Severing and restoring TimescaleDB connection allows API to resume queries without requiring manual Uvicorn restart. | `SQLAlchemy` engine pool configuration |

---

## 23. Scalability Requirements

| Requirement ID | Requirement Description | Priority | Business Justification | Acceptance Criteria | Dependencies |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **SCAL-01** | **Horizontal Container Elasticity:** Stateless backend microservices (`aegis-backend`) and AI inference workers MUST be packaged in Docker containers capable of linear horizontal scaling across multi-node clusters. | High | Allows the platform to linearly expand ingestion capacity to handle volumetric DDoS or large endpoint deployments. | Spinning up 4 replicas of `aegis-backend` behind Nginx load balancer evenly distributes telemetry ingestion without session affinity errors. | Stateless JWT architecture, Nginx upstream pool |
| **SCAL-02** | **TimescaleDB Hypertable Time Partitioning:** The database MUST partition `telemetry_events` into discrete $1\text{-day}$ time chunks (`chunk_time_interval`) to ensure query index size remains stable over hundreds of millions of rows. | High | Prevents database index bloat and query slowdowns as historical telemetry volume grows over time. | Inserting telemetry across 30 simulated days automatically generates 30 distinct physical hypertable chunks in TimescaleDB. | TimescaleDB `create_hypertable()` |

---

## 24. Performance Requirements

| Requirement ID | Requirement Description | Priority | Business Justification | Acceptance Criteria | Dependencies |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **PERF-01** | **Concurrent WebSocket Broadcast Latency:** The WebSocket broker MUST broadcast critical high-severity alerts to up to $500$ concurrent connected SOC analyst browsers within $< 50\text{ milliseconds}$ of database insertion. | High | Ensures all SOC analysts on shift see high-priority threat notifications instantaneously for rapid triage coordination. | Simulating 500 connected WebSocket clients receives JSON alert payload within $50\text{ ms}$ of anomaly detection trigger. | `WebSocketBroadcastBroker`, Redis Pub/Sub |
| **PERF-02** | **Forensic Hash Computation Velocity:** The forensic upload endpoint MUST compute SHA-256 and MD5 cryptographic hashes simultaneously during streaming chunk processing at a rate $\ge 100\text{ MB/sec}$. | Medium | Prevents large memory dump (`.dmp`) uploads from locking up server memory or causing long browser timeouts. | Uploading a $500\text{ MB}$ memory dump completes hashing and MinIO storage in under $5.0\text{ seconds}$. | `hashlib` streaming chunk reader (`forensic_service.py`) |
| **PERF-03** | **Database Analytical Query Response:** Complex SIEM filtering queries joining `telemetry_events` with `incidents` over a 7-day window MUST return paginated results (`limit=50`) within $< 250\text{ milliseconds}$. | High | Rapid search filtering is essential for analysts hunting for historical indicators of compromise (`IOCs`) during active investigations. | Executing paginated GET request on `/api/v1/siem/alerts?time_range=7d` completes within $250\text{ ms}$. | Composite hypertable indexes (`idx_telemetry_endpoint_time`) |

---

## 25. Maintainability

| Requirement ID | Requirement Description | Priority | Business Justification | Acceptance Criteria | Dependencies |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **MAINT-01** | **Strict Separation of Concerns:** All domain logic (`AuthService`, `SiemService`, `ForensicService`, `AiEngineService`) MUST be isolated into distinct service classes injected into thin FastAPI route controllers. | High | Ensures modularity so that individual components (e.g., upgrading an AI engine or swapping storage engines) can be modified without breaking adjacent APIs. | Codebase inspection confirms zero direct database ORM or AI inference calls executed directly inside `@router.post()` functions. | Modular Python package architecture |
| **MAINT-02** | **Automated Environment Secret Injection:** All system credentials, JWT secrets, database connection URIs, and Redis endpoints MUST be loaded dynamically from environment variables (`.env`) validated via `pydantic-settings`. | High | Prevents hardcoded credentials in source code (`OWASP A05`) and simplifies multi-environment deployments (`dev`, `staging`, `prod`). | Missing mandatory environment variables (`JWT_SECRET_KEY`) causes immediate clean startup exception with descriptive error message. | `config/settings.py` (`BaseSettings`) |

---

## 26. Usability

| Requirement ID | Requirement Description | Priority | Business Justification | Acceptance Criteria | Dependencies |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **USAB-01** | **Dark-Mode Glassmorphic Ergonomics:** The React SOC Command Center MUST enforce a dark-mode palette (`#0B0F19` background) with translucent glassmorphic overlays (`backdrop-blur-md`) to reduce eye strain during 24/7 shifts. | High | High-contrast dark interfaces are industry standard for SOC command centers to maintain visual ergonomics during extended night shifts. | UI renders cleanly with dark backgrounds, high-contrast typography, and zero glaring white flashes during route transitions. | `Tailwind CSS` configuration (`dark` class) |
| **USAB-02** | **Standardized Severity Color Coding:** Visual threat alerts and dashboard badges MUST strictly follow color-coded conventions (`Critical:` Neon Red `#EF4444`, `High:` Orange `#F97316`, `Medium:` Amber `#F59E0B`, `Low:` Emerald `#10B981`). | High | Visual standardization allows analysts to instantly distinguish critical zero-day alerts from routine informational logs at a single glance. | Alert badges render exact specified hex colors matching their calculated severity score thresholds across all UI screens. | `Recharts` and `Tailwind CSS` theme variables |

---

## 27. Compliance Considerations

AEGIS AI is architected to align with international software engineering, government cybersecurity, and digital evidentiary standards:
* **NIST Cybersecurity Framework (CSF 2.0):** Complete architectural mapping across `Identify` (asset/sensor tracking), `Protect` (Zero Trust mTLS + Argon2id + RBAC), `Detect` (15-engine AI ensemble), `Respond` (SOAR playbooks), and `Recover` (local SQLite ring buffers).
* **Zero Trust Architecture (NIST SP 800-207):** Elimination of implicit network trust; mandatory X.509 certificate presentation, dynamic request signature checking (`HMAC-SHA256`), and short-lived session token rotation.
* **OWASP Application Security Verification Standard (ASVS Level 3):** Strict rate limiting (`Redis token buckets`), comprehensive `Pydantic v2` input validation, parameterized `SQLAlchemy` queries, and enforced security edge headers (`HSTS/CSP`).
* **MITRE ATT&CK Enterprise Matrix v14:** Automated correlation and tagging of $100\%$ of ingested telemetry events against standardized adversarial Tactics and Techniques (`T1059.001`, `T1055`, `T1486`).
* **CJIS & ISO/IEC 27037 Digital Forensics Standards:** Simultaneous SHA-256 and MD5 cryptographic hashing upon forensic file upload (`.dmp`, `.pcap`), backed by MinIO Write-Once-Read-Many (`WORM`) object retention locks (`is_locked = TRUE`).

---

## 28. Risks

| Risk ID | Risk Description | Likelihood | Impact | Affected System Area |
| :--- | :--- | :---: | :---: | :--- |
| **RSK-01** | **False-Positive Alert Fatigue:** Single-engine statistical anomaly detectors trigger excessive false alarms during routine batch jobs or OS updates, overwhelming SOC analysts. | Medium | High | `AI Detection Ensemble` / `SIEM Alerts UI` |
| **RSK-02** | **Network Blackouts & Telemetry Loss:** Adversaries sever network links or initiate DDoS attacks against logging gateways prior to deploying destructive wiper payloads. | High | Critical | `Endpoint Sensors` / `Ingestion Gateway` |
| **RSK-03** | **Volumetric DDoS Ingestion Saturation:** Compromised endpoints or external attackers flood `/api/v1/endpoints/telemetry` with millions of bogus requests per second, exhausting server RAM. | Medium | High | `FastAPI Backend` / `TimescaleDB` |
| **RSK-04** | **Evidentiary Tampering Challenges:** Defense attorneys challenge digital memory (`.dmp`) or packet capture (`.pcap`) evidence by claiming files were modified between capture and judicial review. | Low | Critical | `Forensics Workbench` / `MinIO Storage` |
| **RSK-05** | **AI Inference Latency Spikes:** Deep neural network evaluation on high-dimensional vectors exceeds the $4.5\text{ ms}$ budget during major enterprise traffic surges, delaying alert generation. | Low | Medium | `AiEngineService` / `ONNX Runtime` |

---

## 29. Mitigation Strategies

| Risk ID | Architectural Mitigation Strategy & Contingency Protocol | Verification & Testing Method |
| :--- | :--- | :--- |
| **RSK-01** | **Multi-Tiered Ensemble Voting:** Enforce composite weighted scoring across `Isolation Forest`, `XGBoost`, and `ZeroDayAutoencoder`. No automated SOAR isolation is triggered unless composite score reaches $\ge 80.0$. | Unit test `engine_registry.py` ensemble voting logic with simulated edge-case benign spikes to confirm composite score remains $< 80.0$. |
| **RSK-02** | **Local SQLite Ring Buffers (`~/.aegis/agent_buffer.db`):** Every endpoint sensor buffers events locally during network disconnects for up to 72 hours with monotonic sequence numbering, transmitting sequentially upon reconnect (`FR-EP-02`). | Simulate network interface shutdown during high-volume event generation, restore interface after 10 minutes, and verify $100\%$ log recovery. |
| **RSK-03** | **Redis Token Bucket Rate Limiting & Async Hypertables:** Enforce strict rate limits ($1,000\text{ req/min}$ per IP) at Nginx/Redis edge, process payloads via non-blocking `uvloop`, and partition TimescaleDB writes across time intervals. | Execute `locust` volumetric flood simulation ($25,000\text{ req/sec}$) and confirm API throttles excess traffic cleanly (`429 Too Many Requests`). |
| **RSK-04** | **Simultaneous Streaming Hashing & WORM Object Locking:** Calculate SHA-256 and MD5 hashes dynamically during chunk streaming and store payloads in MinIO buckets locked with WORM write-once-read-many permissions (`FR-FOR-01`). | Attempt programmatic modification or deletion of a locked file (`evidence_id`) in MinIO and verify object store rejects operation (`403 Forbidden`). |
| **RSK-05** | **ONNX C++ Runtime Export & Graceful Fallback:** Package AI engines in optimized ONNX runtime wrappers. If inference time exceeds $15\text{ ms}$ timeout threshold, ingestion gracefully falls back to rule-based evaluation without dropping logs (`NFR-AVAIL-02`). | Inject artificial $20\text{ ms}$ sleep into AI worker and confirm ingestion controller returns fallback status while successfully inserting raw event. |

---

## 30. Use Cases

### 30.1 UC-01: Zero-Day Lateral Movement Detection & Automated Host Isolation
* **Actor:** Simulated Nation-State Adversary (`Attacker`) vs. AEGIS AI Platform (`System`).
* **Precondition:** Multi-OS endpoint sensors (`eBPF`/`ETW`) are active and reporting telemetry to the Zero Trust Edge Gateway.
* **Main Flow:**
  1. Attacker executes an unknown zero-day memory injection payload and initiates lateral C2 beaconing on a target Windows server.
  2. The endpoint sensor captures abnormal process creation (`ETW`) and network socket handshakes, signing the payload with HMAC (`X-Aegis-Agent-Signature`) and transmitting it via mTLS.
  3. The `TelemetryIngestController` validates the payload, transforms it into `vector_16d`, and forwards it to the AI ensemble.
  4. The `PyTorch ZeroDayAutoencoder` calculates an abnormal reconstruction loss ($\text{MSE} > 0.085$), yielding a composite anomaly score of `94.8`.
  5. The SIEM engine maps the event to `MITRE T1055 (Process Injection)`, creates a critical incident ticket, and dispatches an `ISOLATE_HOST` command to the Redis `soar:commands` queue.
  6. The endpoint sensor receives the command via Redis pub/sub, enforces local firewall lockdown (`drop all except mTLS SIEM link`), and terminates the malicious PID (`TERMINATE_PID`).
  7. The React SOC Command Center receives a live WebSocket alert, updating the host status to **"Quarantined (`ISOLATE_HOST`)"** with a flashing red indicator.
* **Postcondition:** The compromised server is isolated from the internal network within $< 3.0\text{ seconds}$, preventing ransomware lateral spread.

### 30.2 UC-02: Digital Memory Dump Forensics & YARA Threat Hunting
* **Actor:** Forensics Specialist (`forensics@aegis-ai.gov`).
* **Precondition:** Investigator is authenticated via JWT + TOTP MFA and accesses the Forensics Workbench.
* **Main Flow:**
  1. Investigator selects an acquired volatile memory dump (`lsass_dump.dmp`, $500\text{ MB}$) from a suspicious server and initiates upload.
  2. The backend streams the file to MinIO, calculating SHA-256 and MD5 cryptographic hashes simultaneously during chunk transmission.
  3. Upon upload completion, the `forensic_service.py` locks the object in MinIO (`is_locked = TRUE`) and stores the exact hashes in `forensic_evidence`.
  4. The investigator triggers an automated multi-threaded YARA evaluation scan against the uploaded memory artifact.
  5. The `YaraScanner` parses memory segments and matches rule `Trojan.LSASS.MemoryDump`.
  6. The system attaches the verified YARA match, parsed IOCs, and chain-of-custody hashes directly to the active incident timeline.
* **Postcondition:** Digital evidence is permanently locked with verifiable chain-of-custody checksums, ready for formal investigation reporting.

### 30.3 UC-03: AI Threat Copilot Conversational Root-Cause Synthesis
* **Actor:** Security Analyst (`analyst@aegis-ai.gov`).
* **Precondition:** Analyst is reviewing a complex, multi-stage alert cluster involving obfuscated PowerShell execution and DNS tunneling.
* **Main Flow:**
  1. Analyst opens the `AiCopilot` drawer and inputs prompt: *"Explain the root cause of Incident #4092 and recommend containment steps."*
  2. The `POST /api/v1/copilot/query` controller retrieves correlated TimescaleDB telemetry rows, MITRE ATT&CK tags (`T1059.001`, `T1071.004`), and anomaly scores.
  3. The Transformer reasoning engine synthesizes a human-readable markdown narrative explaining how the initial phishing document spawned `powershell.exe -enc` which initiated external DNS tunneling.
  4. The Copilot outputs structured, one-click action buttons recommending: `[Terminate PID 4102]` and `[Block Remote IP 198.51.100.24]`.
  5. The analyst clicks `[Execute Recommendation]`, triggering the `soar_service.py` under human oversight (`HITL`).
* **Postcondition:** Complex attack chain is fully understood and contained within seconds without requiring manual command-line log parsing.

---

## 31. Use Case Diagram (Text Description)

```text
+---------------------------------------------------------------------------------------------------+
|                                 AEGIS AI PLATFORM BOUNDARY                                        |
|                                                                                                   |
|   +--------------------------+          +-----------------------------------------------------+   |
|   |  Simulated Multi-OS      |          |               ZERO TRUST EDGE GATEWAY               |   |
|   |  Endpoint Sensor Fleet   |=========>|  (FR-EP-01/03: mTLS + HMAC Signature Validation)    |   |
|   +--------------------------+          +-----------------------------------------------------+   |
|                 |                                                  |                              |
|                 | (Offline Buffer ~/.aegis)                        v                              |
|                 v                               +-------------------------------------+           |
|   +--------------------------+                  |       AI DETECTION ENSEMBLE         |           |
|   |  Local SQLite Ring       |                  |  (FR-AI-01/02: 16-D Vector Scoring  |           |
|   |  Buffer (FR-EP-02)       |                  |   IF + XGBoost + PyTorch Autoenc.)  |           |
|   +--------------------------+                  +-------------------------------------+           |
|                                                                    |                              |
|                                                                    v                              |
|   +--------------------------+                  +-------------------------------------+           |
|   |  Redis Async Pub/Sub &   |<=================|   SIEM CORRELATION & TIMESCALEDB    |           |
|   |  SOAR Queue (FR-SOAR-01) |                  |  (FR-SIEM-01/02: Hypertables + MITRE|           |
|   +--------------------------+                  +-------------------------------------+           |
|                 |                                                  ^                              |
|                 | (ISOLATE_HOST / TERMINATE_PID)                   | (REST / WebSocket Live Feed) |
|                 v                                                  v                              |
|   +-------------------------------------------------------------------------------------------+   |
|   |                              REACT 18 SOC COMMAND CENTER UI                               |   |
|   |  +------------------------+  +------------------------+  +-----------------------------+  |   |
|   |  |  SOC Lead Dashboard    |  |  Siem & Incidents Grid |  | Forensics Workbench (MinIO) |  |   |
|   |  |  (RBAC Admin / SOAR)   |  |  (Analyst Triage View) |  | (SHA-256/MD5 + YARA Scans)  |  |   |
|   |  +------------------------+  +------------------------+  +-----------------------------+  |   |
|   |                                           ^                                                   |   |
|   |                                           | (Natural Language Query & Actions)                |   |
|   |                                           v                                                   |   |
|   |                              +-----------------------------+                                  |   |
|   |                              |  AI Threat Copilot (LLM)    |                                  |   |
|   |                              |  (Root-Cause & Playbooks)   |                                  |   |
|   |                              +-----------------------------+                                  |   |
|   +-------------------------------------------------------------------------------------------+   |
+---------------------------------------------------------------------------------------------------+
             ^                                  ^                                  ^
             |                                  |                                  |
    +-----------------+                +-----------------+                +-----------------+
    |    SOC_Lead     |                |     Analyst     |                |    Forensics    |
    | (HITL Admin/MFA)|                | (Triage & Query)|                | (Evidence/YARA) |
    +-----------------+                +-----------------+                +-----------------+
```

---

## 32. Activity Flow

The activity diagram below illustrates the exact execution sequence from initial telemetry emission to automated SOAR containment and SOC analyst triage:

```mermaid
stateDiagram-v2
    [*] --> TelemetryEmitted: Endpoint Sensor / Dataset Stream Emits Event
    TelemetryEmitted --> EdgeValidation: POST /api/v1/endpoints/telemetry (mTLS + HMAC Check)
    
    state EdgeValidation {
        [*] --> CheckCert: Verify X.509 Certificate
        CheckCert --> CheckHMAC: Verify X-Aegis-Agent-Signature
        CheckHMAC --> MaskPII: Regex Redact PII Strings (`PRIV-01`)
        MaskPII --> [*]
    }
    
    EdgeValidation --> Persistence: Insert into TimescaleDB (`telemetry_events`)
    EdgeValidation --> FeatureEngineering: Transform into `vector_16d` (`FR-AI-01`)
    
    FeatureEngineering --> AIEnsemble: Concurrent Evaluation (`FR-AI-02`)
    
    state AIEnsemble {
        [*] --> ScoreIF: Isolation Forest Statistical Check
        [*] --> ScoreXGB: XGBoost Behavioral Classifier Check
        [*] --> ScoreAE: PyTorch ZeroDay Autoencoder Loss (`MSE`)
        ScoreIF --> Vote: Weighted Composite Calculation
        ScoreXGB --> Vote
        ScoreAE --> Vote
        Vote --> [*]: Anomaly Score ($0-100$)
    }
    
    AIEnsemble --> DecisionBranch: Evaluate Composite Score
    
    DecisionBranch --> NormalLogging: Score < 50.0
    NormalLogging --> [*]
    
    DecisionBranch --> WarningTriage: Score 50.0 - 79.9
    WarningTriage --> BroadcastWS: Emit WebSocket Warning Ticker
    BroadcastWS --> AnalystReview: Analyst Triages in SIEM Grid
    AnalystReview --> [*]
    
    DecisionBranch --> CriticalIncident: Score >= 80.0
    CriticalIncident --> CreateIncident: Insert row in `incidents` table + Tag MITRE TTP
    CreateIncident --> TriggerSOAR: Dispatch `ISOLATE_HOST` to Redis `soar:commands`
    TriggerSOAR --> EndpointQuarantine: Agent Enforces Local Firewall Lockdown
    TriggerSOAR --> BroadcastCriticalWS: Emit Flashing Red WebSocket Toast to SOC UI
    BroadcastCriticalWS --> CopilotInquiry: Analyst Queries `AiCopilot` for Root Cause
    CopilotInquiry --> HITLConfirmation: SOC Lead Confirms Containment Status (`MFA`)
    HITLConfirmation --> [*]
```

---

## 33. User Journey

```mermaid
journey
    title SOC Analyst Shift & Incident Investigation Journey
    section Shift Initialization & Monitoring
      Login via Argon2id & TOTP MFA: 5: Analyst, SOC_Lead
      Inspect Top-Level KPIs & Telemetry Velocity: 5: Analyst
      Review Live WebSocket Alert Feed Stream: 4: Analyst
    section High-Severity Incident Detection
      Receive Flashing Red Critical Toast (Score 94.8): 5: Analyst, SOC_Lead
      Inspect Correlated MITRE ATT&CK TTP Mapping: 5: Analyst
      Verify Automated SOAR Host Quarantine Status: 5: SOC_Lead
    section AI Copilot Root-Cause Analysis
      Open Copilot Drawer & Query Incident Narrative: 5: Analyst
      Review Synthesized Attack Chain Explanation: 5: Analyst
      Click [Terminate Malicious PID] Recommendation: 5: Analyst, SOC_Lead
    section Digital Forensics & Chain of Custody
      Upload Acquired Memory Dump (.dmp) to MinIO: 5: Forensics
      Verify Simultaneous SHA-256 / MD5 Hash Match: 5: Forensics
      Execute Multi-Rule YARA Scan & Attach to Case: 5: Forensics
```

---

## 34. System Context

```mermaid
graph LR
    subgraph External [External Actors & Data Sources]
        E1[Simulated Multi-OS Sensors Linux/Win/Mac]
        E2[Cybersecurity Benchmark Datasets UNSW/CICIDS]
        E3[SOC Team Personnel SOC_Lead / Analyst / Forensics]
    end

    subgraph AEGIS [AEGIS AI Platform Core Ecosystem]
        B[FastAPI Zero Trust Backend Gateway]
        DB[(TimescaleDB Hypertable Engine)]
        RED[(Redis Pub/Sub & Command Broker)]
        MIN[(MinIO WORM Object Evidence Store)]
        AI[15-Engine AI Detection Ensemble]
        FE[React 18 TypeScript SOC Command Center]
    end

    E1 ===>|mTLS Telemetry + HMAC| B
    E2 ===>|Batch/Stream JSON Vectors| B
    E3 <===>|HTTPS REST + WebSockets| FE
    
    FE <===>|API / Live Stream| B
    B <===>|SQL Hypertables| DB
    B <===>|Alerts & Queues| RED
    B <===>|Evidentiary Files| MIN
    B <===>|vector_16d / Inference| AI
```

---

## 35. High-Level Modules

The platform is decomposed into five cohesive, highly decoupled architectural layers communicating across strict Zero Trust boundaries:

```mermaid
graph TB
    subgraph Layer1 [Layer 1: Endpoint Sensors & Data Collection Fleet]
        M1[Linux eBPF Syscall Sensor]
        M2[Windows ETW Process/Network Sensor]
        M3[macOS ESF Execution Sensor]
        M4[Local SQLite Buffer ~/.aegis/agent_buffer.db]
    end

    subgraph Layer2 [Layer 2: Zero Trust Edge Ingestion & Security Gateway]
        M5[SecurityHeadersMiddleware & mTLS Verifier]
        M6[AuthService Argon2id / JWT / TOTP MFA]
        M7[TelemetryIngestController & Pydantic v2 Router]
    end

    subgraph Layer3 [Layer 3: SIEM Correlation & Evidence Data Lake]
        M8[TimescaleDB Hypertable Engine :5432]
        M9[Redis Async Cluster Broker :6379]
        M10[MinIO WORM Evidentiary Object Store :9000/9001]
    end

    subgraph Layer4 [Layer 4: 15-Engine AI & ML Detection Topology]
        M11[pipeline_orchestrator.py & 16 Preprocessors]
        M12[engine_registry.py Interface Mapping]
        M13[AI Core Strategy Models IF / XGB / PyTorch / LLM]
    end

    subgraph Layer5 [Layer 5: Frontend SOC Command Center UI Shell]
        M14[React 18 / TypeScript Core & AuthContext]
        M15[AppLayout with Framer Motion Route Transitions]
        M16[Operational Pages Dashboard / SIEM / Forensics / Copilot]
    end

    Layer1 ===>|mTLS Telemetry| Layer2
    Layer2 <===>|SQL Hypertables| Layer3
    Layer2 --->|vector_16d| Layer4
    Layer4 --->|EngineInferenceResult| Layer2
    Layer2 <===>|REST & WebSockets| Layer5
```

---

## 36. AI Modules

To fulfill the rigorous requirements of our 15-engine AI topology without claiming unrealistic zero-day immunity, every AI module is defined below by its exact **Inputs**, **Outputs**, **Decision Support Role**, and **Human Oversight (HITL)** boundaries:

### 36.1 Master AI Engine Topology Table

| # | AI Engine Name | Input Vector Structure | Output Contract (`EngineInferenceResult`) | Primary Decision Support Role in SOC Workflow | Human Oversight & Governance Boundary (`HITL`) |
| :---: | :--- | :--- | :--- | :--- | :--- |
| **1** | **Threat AI** | Standardized `vector_16d` general system/network metrics (`cpu_pct`, `proc_rate`, `net_rate`). | `anomaly_score (0-100)`, `confidence (0-1.0)`, `engine_id: "threat_ai"` | High-speed statistical baseline deviation detection; filters out benign background fluctuations. | Output acts as early triage filter; scores between $50-79$ require human analyst review before escalation. |
| **2** | **Malware AI** | `vector_16d` derived from PE headers, process creation rates, and memory handle flags (`lsass_flag`). | `anomaly_score (0-100)`, `malware_class_prob`, `engine_id: "malware_ai"` | Identifies polymorphic packers, memory injectors, and abnormal parent-child process genealogies. | Automated `TERMINATE_PID` recommendations require explicit confirmation by `SOC_Lead` unless in simulated test mode. |
| **3** | **Phishing AI** | `vector_16d` derived from email header features, domain entropy, and embedded URL character ratios. | `anomaly_score (0-100)`, `phishing_probability`, `engine_id: "phishing_ai"` | Scans incoming communication meta-vectors to identify credential harvesting and brand spoofing attempts. | Flags suspicious emails for quarantine; human analyst verifies false positives before global domain blocking. |
| **4** | **Network AI** | `vector_16d` derived from `PCAP` flow statistics (`outbound_bytes_rate`, `inbound_bytes_rate`, syn ratios). | `anomaly_score (0-100)`, `flow_anomaly_type`, `engine_id: "network_ai"` | Detects lateral port scanning, TCP SYN floods, and abnormal data exfiltration volume surges across subnets. | Recommends subnet isolation or firewall rule insertion (`BLOCK_IP`); execution is governed by `RBACGuard`. |
| **5** | **Fraud AI** | `vector_16d` derived from transaction velocity, impossible travel deltas, and authentication failure rates. | `anomaly_score (0-100)`, `risk_tier: "HIGH/LOW"`, `engine_id: "fraud_ai"` | Identifies compromised user credentials, impossible travel logins, and financial/transactional anomalies. | Recommends immediate MFA re-challenge (`TOTP`) or temporary user account lock; verified by Tier-2 analyst. |
| **6** | **Behavior AI** | `vector_16d` capturing longitudinal user/entity behavioral baselines (`UEBA` session duration, file access). | `anomaly_score (0-100)`, `deviation_sigma`, `engine_id: "behavior_ai"` | Detects insider threats, compromised employee credentials, and off-hours unauthorized data access. | High deviation scores trigger heightened auditing; human HR/Security officer review required prior to disciplinary action. |
| **7** | **Insider AI** | `vector_16d` capturing Data Loss Prevention (DLP) metrics (`file_mod_velocity`, USB mount events, cloud uploads). | `anomaly_score (0-100)`, `dlp_severity`, `engine_id: "insider_ai"` | Flags unauthorized staging of sensitive corporate files or mass exfiltration to external USB/cloud drives. | Alerts `SOC_Lead` and `Forensics` to preserve local workstation memory dumps (`.dmp`) for legal evidentiary review. |
| **8** | **Risk AI** | `vector_16d` synthesizing asset criticality weighting, patch vulnerability scores, and open port exposures. | `anomaly_score (0-100)`, `asset_risk_score (0-10)`, `engine_id: "risk_ai"` | Provides continuous quantitative risk scoring for every enterprise endpoint to prioritize patching schedules. | Decision support for IT/DevSecOps patch prioritization; does not execute automated downtime actions. |
| **9** | **Chat AI** | Natural language text tokens from SOC analyst queries, incident notes, and alert summary strings. | Synthesized markdown narrative, `recommended_playbooks: [...]`, `engine_id: "chat_ai"` | Serves as the interactive **AI Threat Copilot (`AiCopilot`)**, synthesizing root causes and explaining complex TTPs. | $100\%$ human-controlled; Copilot outputs recommendations only; user must click `[Execute]` to trigger SOAR actions. |
| **10** | **DDoS AI** | `vector_16d` capturing high-frequency UDP/TCP packet arrival rates, half-open socket counts, and SYN velocity. | `anomaly_score (0-100)`, `attack_volumetric_tier`, `engine_id: "ddos_ai"` | Identifies volumetric denial-of-service attacks before they saturate edge ingestion router connection pools. | Triggers upstream Nginx/Redis rate limiting (`1000 req/min`); upstream BGP blackholing requires CISO sign-off. |
| **11** | **SQL AI** | `vector_16d` capturing database query character lengths, union keyword frequencies, and error return rates. | `anomaly_score (0-100)`, `injection_probability`, `engine_id: "sql_ai"` | Detects SQL injection (`SQLi`), blind timing attacks, and unauthorized database schema enumeration attempts. | Recommends blocking offending source IP (`BLOCK_IP`) and isolating vulnerable web application container. |
| **12** | **Bot AI** | `vector_16d` capturing keystroke dynamics, mouse trajectory curvature, and request interval regularity. | `anomaly_score (0-100)`, `bot_probability`, `engine_id: "bot_ai"` | Distinguishes automated scraping bots and credential-stuffing scripts from legitimate human web application users. | Triggers automated CAPTCHA challenge or temporary rate throttle (`429 Too Many Requests`). |
| **13** | **API AI** | `vector_16d` capturing API endpoint hit rates, parameter fuzzing entropy, and token rotation velocity. | `anomaly_score (0-100)`, `api_abuse_score`, `engine_id: "api_ai"` | Identifies BOLA/IDOR exploitation attempts, broken object level authorization, and API fuzzing sweeps. | Recommends revoking compromised API client JWT token and adding IP to Nginx drop list. |
| **14** | **Cloud AI** | `vector_16d` capturing AWS/GCP/Azure IAM policy changes, S3 bucket permission mutations, and API call spikes. | `anomaly_score (0-100)`, `iam_anomaly_tier`, `engine_id: "cloud_ai"` | Detects unauthorized privilege escalation, rogue IAM role creation, and public exposure of storage buckets. | Recommends automated reversion of IAM policy to known secure baseline (`HITL` confirmation required). |
| **15** | **Forensics AI** | `vector_16d` and extracted string features from uploaded volatile memory dumps (`.dmp`) and PCAPs (`.pcap`). | `anomaly_score (0-100)`, `matched_yara_rules: [...]`, `engine_id: "forensics_ai"` | Evaluates digital evidence against multi-rule YARA definitions, extracting hidden IOCs and memory strings. | Provides verified evidentiary report attached to case timeline; investigator reviews before legal submission. |

### 36.2 AI Engine Registry & Inference Contract
All 15 AI engines adhere to our canonical inference contract (`EngineInferenceResult`) defined in `/backend/app/ai_services/engine_registry.py`, ensuring architectural consistency and zero data structure mismatches across all microservices:

```python
@dataclass
class EngineInferenceResult:
    engine_id: str             # Unique identifier of the AI sub-engine (e.g., "threat_ai", "malware_ai")
    anomaly_score: float       # Calculated anomaly probability score (0.0 to 100.0)
    confidence: float          # Model statistical confidence level (0.0 to 1.0)
    features_used: List[str]   # List of primary feature vector keys influencing the decision
    timestamp: str             # ISO 8601 UTC timestamp of inference execution
    metadata: Dict[str, Any]   # Additional engine-specific outputs (e.g., matched YARA rules, MITRE tags)
```

---

## 37. Database Requirements (DB)

| Requirement ID | Requirement Description | Priority | Business Justification | Acceptance Criteria | Dependencies |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **DB-01** | **TimescaleDB Hypertable Partitioning:** All raw telemetry data MUST be persisted in PostgreSQL using the TimescaleDB extension, configured as a time-series hypertable (`telemetry_events`) partitioned by `timestamp` into `1-day` chunks. | Critical | Prevents index bloat and query slowdowns as multi-OS agent fleets generate millions of log rows over time. | Executing `SELECT * FROM timescaledb_information.hypertables;` verifies `telemetry_events` is active with 1-day chunking. | TimescaleDB extension (`create_hypertable`) |
| **DB-02** | **Continuous Aggregation Materialized Views:** The database MUST implement continuous aggregation materialized views (`telemetry_hourly_kpis`) calculating 1-minute and 1-hour rolling averages of anomaly scores and event counts. | High | Eliminates real-time table scans across millions of raw rows when rendering the React SOC Command Center dashboard charts. | Querying `telemetry_hourly_kpis` returns pre-calculated rolling averages instantly ($< 15\text{ ms}$) without locking tables. | TimescaleDB continuous aggregations |
| **DB-03** | **Evidentiary WORM Schema Enforcement:** The `forensic_evidence` table MUST store exact `sha256_hash` ($64\text{ chars}$) and `md5_hash` ($32\text{ chars}$) strings along with a boolean lock flag (`is_locked = TRUE`), preventing row updates or deletions. | Critical | Ensures absolute chain of custody and legal admissibility in judicial investigations by preventing database record tampering. | Attempting `UPDATE forensic_evidence SET sha256_hash = ...` where `is_locked = TRUE` raises a database trigger exception. | PostgreSQL trigger / ORM constraint |

---

## 38. API Requirements (API)

| Requirement ID | Requirement Description | Priority | Business Justification | Acceptance Criteria | Dependencies |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **API-01** | **Strict Pydantic v2 Payload Validation:** All REST API endpoints MUST utilize strict `Pydantic v2` request models (`TelemetryPayloadSchema`, `SoarCommandSchema`) to validate data types, required fields, and value bounds before processing. | Critical | Prevents malformed, injected, or oversized JSON payloads (`OWASP A03/A05`) from reaching controllers or database layers. | Sending invalid data types (`{"pid": "abc"}`) or missing mandatory fields returns descriptive `422 Unprocessable Entity` JSON error. | `Pydantic v2` schemas (`/backend/app/schemas`) |
| **API-02** | **OpenAPI 3.0 Interactive Documentation:** The backend MUST automatically generate and serve OpenAPI 3.0 compliant JSON schema at `/api/v1/openapi.json` and interactive Swagger UI at `/docs`. | High | Facilitates rapid frontend integration testing and third-party enterprise interoperability. | Navigating to `/docs` renders complete Swagger UI where all 15+ API endpoints can be tested interactively with auth tokens. | FastAPI automatic documentation engine |
| **API-03** | **Bi-Directional WebSocket Alert Stream:** The API MUST expose an authenticated WebSocket endpoint (`/api/websockets/alerts`) capable of streaming real-time JSON alert messages to authenticated client sessions. | High | Delivers sub-second threat notifications directly to SOC analysts without requiring inefficient HTTP polling loops. | Connecting with valid JWT to `/api/websockets/alerts` establishes persistent connection receiving live JSON alerts (`PERF-01`). | `WebSocketBroadcastBroker`, Redis pub/sub |

---

## 39. Logging Requirements (LOG)

| Requirement ID | Requirement Description | Priority | Business Justification | Acceptance Criteria | Dependencies |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **LOG-01** | **Structured JSON Application Logging:** All backend microservices (`aegis-backend`) MUST output internal system, error, and access logs in structured JSON format (`timestamp`, `level`, `service`, `message`, `trace_id`). | High | Structured JSON logs enable automated parsing and central indexing in enterprise log management aggregators (`ELK`/`Datadog`). | Inspecting container stdout (`docker logs aegis-backend`) reveals $100\%$ valid JSON strings formatted with explicit trace IDs. | Python `logging` / `structlog` configuration |
| **LOG-02** | **Sensitive Credential & PII Scrubbing:** Application logs MUST NOT output plaintext user passwords, Argon2 hashes, raw JWT tokens, or unmasked citizen PII strings (`PRIV-01`) under any logging verbosity level (`DEBUG`/`INFO`). | Critical | Prevents sensitive credentials and citizen privacy data from being exposed in log files or monitoring dashboards (`OWASP A02`). | Forcing application errors during login or telemetry ingestion confirms zero occurrences of raw passwords or tokens in log outputs. | Custom log formatter / scrubbing filter |

---

## 40. Audit Requirements (AUD)

| Requirement ID | Requirement Description | Priority | Business Justification | Acceptance Criteria | Dependencies |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **AUD-01** | **Immutable Administrative Audit Trail:** The platform MUST log every administrative action (`Login/Logout`, `User Creation`, `RBAC Role Change`, `SOAR Command Execution`) into a dedicated, append-only `audit_logs` table. | Critical | Ensures total accountability and traceability for high-security actions executed across the platform by administrative users. | Executing `ISOLATE_HOST` via API immediately inserts an immutable record into `audit_logs` capturing `user_id`, `timestamp`, `action`, and `ip`. | `AuditService`, `audit_logs` table |
| **AUD-02** | **Audit Trail Tamper Protection:** The `audit_logs` table MUST NOT grant `UPDATE` or `DELETE` database privileges to standard application database service accounts (`aegis_app_user`). | Critical | Protects the audit trail against internal privilege abuse or rogue administrative cover-ups during insider investigations. | Executing `DELETE FROM audit_logs;` under the standard application connection pool returns permission denied (`SQLSTATE 42501`). | PostgreSQL Role-Based Database Permissions |

---

## 41. Incident Management Requirements (INC)

| Requirement ID | Requirement Description | Priority | Business Justification | Acceptance Criteria | Dependencies |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **INC-01** | **Automated Incident Ticket Creation:** When an event anomaly score reaches $\ge 80.0$, the system MUST automatically generate an incident ticket in `incidents` containing `incident_id`, `status: OPEN`, `severity`, and correlated `event_ids`. | High | Eliminates manual ticket creation overhead, ensuring high-severity zero-day threats immediately enter the SOC triage workflow. | High-score telemetry ingestion automatically creates ticket visible at `/api/v1/incidents` within $< 100\text{ ms}$. | `SiemService`, `incidents` table |
| **INC-02** | **MITRE ATT&CK Correlation Mapping:** Every generated incident MUST automatically associate and display correlated MITRE ATT&CK Tactics (`Defense Evasion`) and Techniques (`T1055`) extracted from underlying events. | High | Provides analysts with standardized adversarial context to guide investigation procedures and playbook selection. | Inspecting incident details in UI displays interactive MITRE tags linking directly to official taxonomy documentation. | `utils/mitre_mapper.py` |
| **INC-03** | **Lifecycle Status Management:** The platform MUST support lifecycle status transitions (`OPEN`, `IN_PROGRESS`, `CONTAINED`, `CLOSED`) with mandatory analyst notes and timestamp recording upon closure. | Medium | Enforces structured SOC case management and maintains accurate historical records of how and when threats were resolved. | API transitions ticket from `OPEN` to `CONTAINED` when `ISOLATE_HOST` succeeds; closing ticket requires non-empty `resolution_notes`. | `incidents` router and controller |

---

## 42. Digital Forensics Requirements (FOR)

| Requirement ID | Requirement Description | Priority | Business Justification | Acceptance Criteria | Dependencies |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **FOR-01** | **Simultaneous Streaming Hash Verification:** The multipart forensic upload endpoint (`POST /api/v1/forensics/upload`) MUST compute exact SHA-256 and MD5 hashes simultaneously while streaming file chunks into MinIO storage. | Critical | Guarantees absolute chain-of-custody verification at exact point of capture without loading multi-gigabyte dumps into RAM. | Uploading `lsass_dump.dmp` returns exact matching SHA-256 and MD5 hex strings; file rests in MinIO with matching checksum tags. | `forensic_service.py`, `hashlib` stream |
| **FOR-02** | **Automated Multi-Rule YARA Evaluation:** Upon completion of volatile memory dump (`.dmp`) ingestion, the backend MUST automatically execute the multi-threaded `YaraScanner` engine against known threat definitions. | High | Automates the discovery of hidden trojans, memory injectors, and rootkit structures (`Trojan.LSASS.MemoryDump`) without manual hex editing. | Memory dump matching known YARA rule outputs exact rule name and matched memory offsets into `yara_matches` JSONB column. | `utils/yara_scanner.py`, `libyara` |
| **FOR-03** | **PCAP Protocol Parsing & IOC Extraction:** The packet analysis pipeline MUST parse `.pcap` files to extract protocol-level Indicators of Compromise (`IOCs`), including DNS queries, HTTP headers, and ASCII strings $> 6$ characters. | High | Enables rapid discovery of C2 beacon domains, exfiltrated data strings, and lateral scanning footprints inside raw packet captures. | Uploading test `.pcap` outputs extracted DNS queries and unique IP endpoints into `extracted_iocs` JSONB column. | `utils/pcap_analyzer.py`, `scapy` / `dpkt` |

---

## 43. Threat Intelligence Requirements (TI)

| Requirement ID | Requirement Description | Priority | Business Justification | Acceptance Criteria | Dependencies |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **TI-01** | **Automated IOC Blacklist Matching:** The ingestion pipeline MUST cross-reference incoming remote IP addresses, domain names, and file hashes against embedded Threat Intelligence Indicator of Compromise (`IOC`) blacklists. | High | Immediately identifies known bad actors, botnet C2 servers, and known malware hashes without requiring AI anomaly scoring. | Ingesting telemetry with known bad IP `198.51.100.24` immediately triggers `CRITICAL` alert with tag `TI_MATCH: Known_C2`. | Threat intelligence lookup table / cache |
| **TI-02** | **STIX/TAXII Format Import Compatibility:** The platform MUST provide an administrative endpoint (`POST /api/v1/ti/import`) capable of parsing and importing external threat feed indicators formatted in standard STIX/TAXII JSON structures. | Medium | Ensures long-term extensibility by allowing the platform to ingest external government or commercial threat intelligence feeds. | Uploading valid STIX 2.1 JSON bundle successfully imports and indexes new IP and hash indicators into local threat intelligence tables. | STIX parser utility (`stix2`) |

---

## 44. Reporting Requirements (REP)

| Requirement ID | Requirement Description | Priority | Business Justification | Acceptance Criteria | Dependencies |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **REP-01** | **Executive CISO Summary Report Generation:** The platform MUST generate comprehensive executive summary reports (`PDF`/`Markdown`) summarizing incident counts, MTTR/MTTC velocity, and top MITRE TTPs over a selectable time range. | High | Provides executive leadership and CISOs with clear, quantifiable metrics detailing organizational security posture and SOC efficiency. | Calling `GET /api/v1/reports/executive?range=30d` outputs structured, professionally formatted report detailing exact KPI metrics. | Report generator module (`ReportService`) |
| **REP-02** | **Judicial Chain-of-Custody Dossier:** For any closed incident containing forensic evidence, the system MUST generate a court-admissible chain-of-custody dossier listing exact file names, upload timestamps, SHA-256/MD5 hashes, and YARA matches. | Critical | Essential for presenting verifiable digital evidence during criminal prosecution or formal legal/regulatory proceedings. | Clicking `[Export Dossier]` on closed incident outputs verified PDF dossier complete with immutable cryptographic checksum verification tables. | `forensic_service.py`, Report generator |

---

## 45. Dashboard Requirements (DASH)

| Requirement ID | Requirement Description | Priority | Business Justification | Acceptance Criteria | Dependencies |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **DASH-01** | **Top-Level KPI Summary Cards:** The React `DashboardPage` MUST render top-level KPI cards displaying Total Connected Endpoints, Active Open Incidents, Telemetry Ingestion Rate ($\text{events/sec}$), and Average Anomaly Score. | High | Delivers immediate situational awareness to SOC Leads and analysts upon logging into the command center. | KPI cards update dynamically via REST/WebSocket feeds, reflecting accurate numerical aggregates without UI freezing. | `DashboardPage`, `SiemService` aggregates |
| **DASH-02** | **Interactive Anomaly Velocity Visualization:** The dashboard MUST feature an interactive `Recharts` area graph plotting multi-dimensional anomaly scores and event volume over a selectable 24-hour / 7-day timeline. | High | Visual trend analysis allows analysts to identify gradual volumetric anomalies or coordinated multi-endpoint attack waves over time. | Recharts graph renders smoothly at $60\text{ FPS}$, supporting tooltips, time-window zooming, and severity color gradients. | `Recharts`, `telemetry_hourly_kpis` table |
| **DASH-03** | **Role-Based View Customization:** The dashboard MUST adapt its visible action widgets based on the authenticated user's RBAC role (`SOC_Lead` sees `[Quarantine Host]` buttons; `Analyst` sees read-only triage indicators). | High | Enforces the Principle of Least Privilege directly inside the user interface, preventing unauthorized users from attempting restricted actions. | Logging in with `analyst@aegis-ai.gov` renders dashboard where destructive SOAR isolation buttons are cleanly hidden or disabled (`RBACGuard`). | `AuthContext`, `hasRole()` guard |

---

## 46. Notifications (NOTIF)

| Requirement ID | Requirement Description | Priority | Business Justification | Acceptance Criteria | Dependencies |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **NOTIF-01** | **WebSocket Flashing Toast Notifications:** When an anomaly score reaches $\ge 80.0$, the UI MUST immediately display an interactive, flashing red critical toast notification (`score`, `hostname`, `mitre_tag`) with audio alert option. | High | Guarantees immediate visual disruption to grab analyst attention during high-stress, fast-moving zero-day or ransomware outbreaks. | High-score event broadcast over WebSocket instantly triggers flashing critical toast (`Tailwind animate-pulse`) on active browser tabs. | `WebSocketBroadcastBroker`, `framer-motion` |
| **NOTIF-02** | **Simulated External Webhook Dispatch:** For critical incidents, the backend MUST support dispatching structured JSON webhook payloads to configured external endpoints (`simulated Slack/Teams/PagerDuty`). | Medium | Demonstrates enterprise extensibility by showing how the platform integrates with corporate notification and paging architectures. | Configuring `WEBHOOK_URL` in `.env` causes backend to successfully POST structured incident summary JSON upon critical alert generation. | `httpx` async webhook client |

---

## 47. Future Enhancements

While Phase 2 establishes the complete, production-grade Software Requirements Specification for our demonstration platform, subsequent engineering horizons outline advanced commercial and enterprise extensions:

```mermaid
graph LR
    P2[Phase 2: Master IEEE 29148 SRS & Demo Platform] --> P3[Phase 3: Autonomous Deception & Honeytokens]
    P3 --> P4[Phase 4: Multi-Tenant Cloud MSP / MSSP Architecture]
    P4 --> P5[Phase 5: Hardware-Level BIOS/UEFI & SPI Telemetry]
    P5 --> P6[Phase 6: Post-Quantum Cryptography CRYSTALS-Kyber]
```

1. **Phase 3 (Autonomous Deception & Dynamic Honeytokens):** Transitioning from reactive containment to active adversarial deception by deploying dynamic memory honeytokens and real-time process memory patching to trap attackers mid-execution.
2. **Phase 4 (Multi-Tenant Cloud MSP / MSSP Architecture):** Introducing native tenant isolation inside TimescaleDB and MinIO, enabling Managed Security Service Providers (MSSPs) to monitor hundreds of distinct client organizations from a centralized tier.
3. **Phase 5 (Hardware-Level BIOS/UEFI & SPI Flash Probes):** Expanding endpoint sensors beyond OS kernel syscalls (`eBPF`/`ETW`) to monitor low-level SPI flash reads, SMBIOS mutations, and hypervisor rootkits via Intel TXT and AMD SEV.
4. **Phase 6 (Post-Quantum Cryptographic Upgrade):** Upgrading mutual TLS identity handshakes and forensic evidence digital signatures to NIST-standardized post-quantum cryptographic algorithms (`CRYSTALS-Kyber` and `CRYSTALS-Dilithium`).

---

## 48. Acceptance Criteria

The Phase 2 demonstration platform MUST pass the following 6 formal acceptance gates prior to final engineering sign-off:
1. **Gate 1 (IEEE 29148 Structural Compliance):** Verification that all 50 required sections, requirement IDs (`FR`, `NFR`, `SEC`, `PRIV`, `AVAIL`, `REL`, `SCAL`, `PERF`, `MAINT`, `USAB`, `DB`, `API`, `LOG`, `AUD`, `INC`, `FOR`, `TI`, `REP`, `DASH`, `NOTIF`), priorities, justifications, acceptance criteria, and dependencies are meticulously documented.
2. **Gate 2 (15-Engine AI Inference Contract):** Verification that all 15 AI sub-engines execute cleanly within `engine_registry.py` and output valid `EngineInferenceResult` dataclasses (`anomaly_score`, `confidence`, `features_used`) without schema errors.
3. **Gate 3 (Multi-OS Telemetry & Buffer Verification):** Verification that simulated Linux (`eBPF`), Windows (`ETW`), and macOS (`ESF`) telemetry vectors successfully ingest via `/api/v1/endpoints/telemetry` and recover $100\%$ of buffered records from local SQLite ring buffers after simulated network disconnects.
4. **Gate 4 (Zero Trust & Cryptographic Enforcement):** Verification that requests lacking valid mTLS certificates or HMAC signatures (`X-Aegis-Agent-Signature`) are rejected (`401/403`), passwords hash cleanly with `Argon2id`, and destructive SOAR commands require valid `TOTP MFA` (`RFC 6238`).
5. **Gate 5 (Evidentiary WORM & Hash Accuracy):** Verification that uploading binary forensic files (`.dmp`, `.pcap`) produces exact simultaneous SHA-256 and MD5 hash matches, stores objects in MinIO, and enforces database WORM locking (`is_locked = TRUE`).
6. **Gate 6 (UI Rendering & WebSocket Real-Time Ticker):** Verification that the React 18 dark-mode glassmorphic interface loads in $< 1.2\text{ seconds}$ (`FCP`), renders Recharts smoothly at $60\text{ FPS}$, and receives instant WebSocket alert toasts within $< 50\text{ ms}$.

---

## 49. Success Metrics

To quantify project success for portfolio review and technical evaluation, the platform targets four explicit performance indices:

```text
===================================================================================================
                       AEGIS AI PHASE 2 — DEMONSTRATION SUCCESS METRICS TABLE
===================================================================================================
  Metric Index | Target Envelope           | Measurement & Validation Methodology
---------------------------------------------------------------------------------------------------
  SM-01        | Ingestion Throughput      | Sustained >= 10,000 events/sec via async load testing
  SM-02        | AI Vector Processing      | Canonical vector_16d transformation in < 5.0 ms P99
  SM-03        | Zero-Day Detection Rate   | >= 94.0% F1-Score on benchmark holdout datasets
  SM-04        | Containment Round-Trip    | Sub-3.0 second latency from AI trigger to SOAR ack
===================================================================================================
```

---

## 50. Appendix

### 50.1 Appendix A: Canonical 16-D Feature Vector Specification Matrix
Every ingested telemetry vector across all 16 dataset pipelines is transformed into this exact 16-Dimensional numerical matrix (`vector_16d`) before entering the AI detection ensemble:

| Index | Feature Key Name | Data Type & Range | Mathematical Definition / Extraction Formula |
| :---: | :--- | :---: | :--- |
| $x_1$ | `cpu_utilization_pct` | `Float` ($0.0 - 100.0$) | Host CPU utilization percentage at time of event emission. |
| $x_2$ | `memory_utilization_pct` | `Float` ($0.0 - 100.0$) | Host physical RAM utilization percentage at time of event emission. |
| $x_3$ | `process_creation_rate` | `Float` ($\ge 0.0$) | Number of new processes spawned across the host within the last $10\text{ seconds}$. |
| $x_4$ | `network_connection_rate`| `Float` ($\ge 0.0$) | Number of outbound/inbound TCP/UDP socket handshakes initiated per $10\text{ seconds}$. |
| $x_5$ | `failed_login_attempts` | `Float` ($\ge 0.0$) | Cumulative failed authentication attempts (`SSH`, `RDP`, `Web`) within $60\text{ seconds}$. |
| $x_6$ | `privilege_escalation_events`| `Float` ($\ge 0.0$) | Count of `sudo`, `su`, or token manipulation attempts within the monitoring window. |
| $x_7$ | `file_modification_velocity`| `Float` ($\ge 0.0$) | Rate of file writes/renames across sensitive system directories (`/etc`, `C:\Windows\System32`). |
| $x_8$ | `outbound_bytes_rate` | `Float` ($\ge 0.0$) | Outbound network transfer throughput measured in $\text{KB/sec}$. |
| $x_9$ | `inbound_bytes_rate` | `Float` ($\ge 0.0$) | Inbound network transfer throughput measured in $\text{KB/sec}$. |
| $x_{10}$| `dns_query_frequency` | `Float` ($\ge 0.0$) | Number of unique DNS resolutions requested by the endpoint per $10\text{ seconds}$. |
| $x_{11}$| `registry_modification_rate`| `Float` ($\ge 0.0$) | Windows registry key mutations per unit time ($0.0$ on Linux/macOS sensors). |
| $x_{12}$| `kernel_module_load_events`| `Float` ($\ge 0.0$) | Count of `init_module` or driver loading syscall operations within the monitoring window. |
| $x_{13}$| `encoded_command_execution`| `Float` ($0.0 \text{ or } 1.0$) | Binary flag ($1.0$) indicating presence of base64 or obfuscated command-line arguments. |
| $x_{14}$| `lsass_access_attempt` | `Float` ($0.0 \text{ or } 1.0$) | Binary flag ($1.0$) indicating handle requests to `lsass.exe` or `/proc/kcore`. |
| $x_{15}$| `parent_child_anomaly_flag`| `Float` ($0.0 \text{ or } 1.0$) | Binary flag ($1.0$) indicating abnormal process genealogy (`winword.exe` spawning `powershell.exe`). |
| $x_{16}$| `entropy_score` | `Float` ($0.0 - 8.0$) | Statistical Shannon entropy ($0.0 - 8.0$) of newly created or modified files (`ransomware check`). |

### 50.2 Appendix B: IEEE 29148 Traceability Verification Check
This formal document fulfills all statutory obligations of IEEE 29148 / IEEE 830:
* **Unambiguous & Verifiable:** Every requirement (`FR`, `NFR`, `SEC`, `PRIV`, `AVAIL`, `REL`, `SCAL`, `PERF`, `MAINT`, `USAB`, `DB`, `API`, `LOG`, `AUD`, `INC`, `FOR`, `TI`, `REP`, `DASH`, `NOTIF`) possesses a unique identifier, priority level, business justification, concrete acceptance criteria, and dependency mapping.
* **Complete & Self-Contained:** All 50 required sections are fully articulated with detailed text, standardized requirement tables, and Mermaid architectural diagrams.
* **Realistic & Defensible:** The platform explicitly separates simulated demonstration capabilities from production architecture concepts and future extensibility, positioning AI as a high-speed decision support co-pilot operating under strict human-in-the-loop oversight (`HITL`).

---
**END OF PHASE 2 SOFTWARE REQUIREMENTS SPECIFICATION (IEEE 29148)**  
*Document Reference: AEGIS-SRS-IEEE29148-2026-V2.0 — Approved by CISO, CTO, and Enterprise Solution Architecture Practice*
