"""
AEGIS AI — Master AI Engine Topology & Sub-Engine Architecture Registry
Codifies the exact 15 Specialized AI Sub-Engines residing under the master AEGIS AI ENGINE controller:
[Threat AI, Malware AI, Phishing AI, Network AI, Fraud AI, Behavior AI, Insider AI, Risk AI,
 Chat AI, DDoS AI, SQL AI, Bot AI, API AI, Cloud AI, Forensics AI].

Each sub-engine class defines:
- Target Preprocessing Pipeline(s) (from our 16 enterprise preprocessors)
- Input Vector Specification (mapping to our canonical `vector_16d` tensor or specialized NLP/Memory arrays)
- Model Strategy (Isolation Forest, XGBoost, PyTorch ZeroDayAutoencoder, BERT/Transformer, Graph Neural Network)
- Standardized Output Contract (Continuous Risk Score [0.0 -> 1.0], Threat Classification Label, Confidence, and TTP Mapping)

DOES NOT TRAIN ANY MODELS YET. Establishes the clean engineering interfaces for Step 6 model training.
"""

import logging
from typing import Dict, List, Any, Optional, Union
from enum import Enum
from dataclasses import dataclass, field

logger = logging.getLogger("aegis.ai.engines.registry")
if not logger.handlers:
    handler = logging.StreamHandler()
    formatter = logging.Formatter("[%(asctime)s] [%(levelname)s] [AIEngineRegistry] %(message)s")
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)


class ModelStrategyType(Enum):
    UNSUPERVISED_ANOMALY = "Isolation Forest (Structural Outlier & Zero-Day Deviation)"
    SUPERVISED_GRADIENT_BOOST = "XGBoost / LightGBM (Multi-Class Threat Taxonomy)"
    DEEP_RECONSTRUCTION = "PyTorch ZeroDayAutoencoder (Reconstruction Error & Latent Representation)"
    NATURAL_LANGUAGE_PROCESSING = "Transformer / DistilBERT (Lexical & NLP Semantic Analysis)"
    GRAPH_RELATIONSHIP = "Graph Neural Network (Lateral Movement & Temporal Sequence Tracking)"
    MULTI_LAYERED_FUSION = "Weighted Neural Decision PDP (Ensemble Risk & Zero Trust Access Policy)"


@dataclass
class EngineSpecification:
    engine_name: str
    engine_id: str
    description: str
    target_module_id: str
    mapped_preprocessors: List[str]
    input_feature_dim: int
    model_strategies: List[ModelStrategyType]
    primary_threat_labels: List[str]
    mitre_ttp_coverage: List[str]
    is_trained: bool = False


class MasterAIEngineRegistry:
    """
    Master Registry governing all 15 Specialized AI Sub-Engines under the AEGIS AI ENGINE umbrella.
    Ensures that every preprocessor (`Dataset 1` to `Dataset 16`) is formally bound to an AI inference interface.
    """
    def __init__(self):
        self.engines: Dict[str, EngineSpecification] = {}
        self._register_all_15_engines()

    def _register_all_15_engines(self) -> None:
        logger.info("Registering all 15 Specialized AI Sub-Engines into Master Engine Topology...")

        # 1. Threat AI (Threat Intelligence, IOC Cross-Referencing & Feed Analysis)
        self.engines["threat_ai"] = EngineSpecification(
            engine_name="Threat AI Engine",
            engine_id="ENG-01-THREAT",
            description="Processes external STIX/TAXII threat feeds, real-time IOC reputation matrices, and known bad IP/hash lookups.",
            target_module_id="Module 1 (Threat Intelligence Engine)",
            mapped_preprocessors=["PhishTankPreprocessor", "ZeroTrustFusionPreprocessor"],
            input_feature_dim=16,
            model_strategies=[ModelStrategyType.SUPERVISED_GRADIENT_BOOST, ModelStrategyType.MULTI_LAYERED_FUSION],
            primary_threat_labels=["CONFIRMED_MALICIOUS_IOC", "SUSPICIOUS_REPUTATION", "BENIGN_IOC"],
            mitre_ttp_coverage=["T1583 (Acquire Infrastructure)", "T1584 (Compromise Infrastructure)"]
        )

        # 2. Malware AI (PE Header, Byte Entropy, Import Analysis & Zero-Day Detection)
        self.engines["malware_ai"] = EngineSpecification(
            engine_name="Malware AI Engine",
            engine_id="ENG-02-MALWARE",
            description="Deep learning engine evaluating Windows PE binaries, DLL imports, section entropy, and unbacked executable regions.",
            target_module_id="Module 2 (Deep Learning Malware Engine)",
            mapped_preprocessors=["EMBERPreprocessor", "DFIRArtifactsPreprocessor"],
            input_feature_dim=16,
            model_strategies=[ModelStrategyType.DEEP_RECONSTRUCTION, ModelStrategyType.SUPERVISED_GRADIENT_BOOST],
            primary_threat_labels=["RANSOMWARE_PAYLOAD", "ROOTKIT_OR_BACKDOOR", "TROJAN_INJECTION", "BENIGN_PE_BINARY"],
            mitre_ttp_coverage=["T1055 (Process Injection)", "T1059 (Command and Scripting Interpreter)", "T1486 (Data Encrypted for Impact)"]
        )

        # 3. Phishing AI (URL Lexical Analysis & Email Social Engineering NLP)
        self.engines["phishing_ai"] = EngineSpecification(
            engine_name="Phishing AI Engine",
            engine_id="ENG-03-PHISHING",
            description="Evaluates domain typosquatting, lexical path entropy, and corporate email NLP semantics for credential harvesting and BEC.",
            target_module_id="Module 1 (Threat Intel) & Module 6 (Fraud Engine)",
            mapped_preprocessors=["PhishTankPreprocessor", "EnronPreprocessor"],
            input_feature_dim=16,
            model_strategies=[ModelStrategyType.NATURAL_LANGUAGE_PROCESSING, ModelStrategyType.SUPERVISED_GRADIENT_BOOST],
            primary_threat_labels=["CREDENTIAL_HARVESTING_PHISH", "BUSINESS_EMAIL_COMPROMISE", "BENIGN_COMMUNICATION"],
            mitre_ttp_coverage=["T1566 (Phishing)", "T1078 (Valid Accounts)"]
        )

        # 4. Network AI (Comprehensive Network Attack Telemetry & Lateral Movement)
        self.engines["network_ai"] = EngineSpecification(
            engine_name="Network AI Engine",
            engine_id="ENG-04-NETWORK",
            description="Multi-class classifier and flow anomaly detector for port scans, exploits, reconnaissance, and lateral traffic.",
            target_module_id="Module 5 (Network & Endpoint DLP Engine) & Module 10 (Gateway)",
            mapped_preprocessors=["UNSWNB15Preprocessor", "FirewallBlockPreprocessor"],
            input_feature_dim=16,
            model_strategies=[ModelStrategyType.UNSUPERVISED_ANOMALY, ModelStrategyType.SUPERVISED_GRADIENT_BOOST],
            primary_threat_labels=["RECON_PORT_SCAN", "LATERAL_MOVEMENT_EXPLOIT", "PROTOCOL_ANOMALY", "BENIGN_TRAFFIC"],
            mitre_ttp_coverage=["T1046 (Network Service Discovery)", "T1210 (Exploitation of Remote Services)"]
        )

        # 5. Fraud AI (Account Takeover, Authentication Anomalies & Transaction Risk)
        self.engines["fraud_ai"] = EngineSpecification(
            engine_name="Fraud AI Engine",
            engine_id="ENG-05-FRAUD",
            description="Monitors authentication velocity, password spraying, credential stuffing, and session compromise indicators.",
            target_module_id="Module 6 (Fraud & Account Takeover Detection Engine)",
            mapped_preprocessors=["UEBAAuthPreprocessor", "BruteForcePreprocessor"],
            input_feature_dim=16,
            model_strategies=[ModelStrategyType.SUPERVISED_GRADIENT_BOOST, ModelStrategyType.GRAPH_RELATIONSHIP],
            primary_threat_labels=["BRUTE_FORCE_PASSWORD_GUESSING", "PASSWORD_SPRAYING_ATTACK", "SUCCESSFUL_ACCOUNT_COMPROMISE", "BENIGN_AUTH_ATTEMPT"],
            mitre_ttp_coverage=["T1110 (Brute Force)", "T1078 (Valid Accounts)"]
        )

        # 6. Behavior AI (Client DOM Biometrics, Keystroke Timing & Canvas Fingerprinting)
        self.engines["behavior_ai"] = EngineSpecification(
            engine_name="Behavior AI Engine",
            engine_id="ENG-06-BEHAVIOR",
            description="Analyzes mouse movement linearity, keystroke inter-flight delays, canvas hash entropy, and anti-detect spoofing.",
            target_module_id="Module 3 (UEBA Engine) & Module 6 (Fraud Engine)",
            mapped_preprocessors=["BotBiometricsPreprocessor", "BrowserFingerprintPreprocessor"],
            input_feature_dim=16,
            model_strategies=[ModelStrategyType.UNSUPERVISED_ANOMALY, ModelStrategyType.SUPERVISED_GRADIENT_BOOST],
            primary_threat_labels=["AUTOMATED_WAF_BOT", "ANTI_DETECT_SPOOFING_BOT", "HUMAN_DOM_BEHAVIOR"],
            mitre_ttp_coverage=["T1585 (Establish Accounts)", "T1090 (Proxy)"]
        )

        # 7. Insider AI (Endpoint DLP, USB Exfiltration & Sensitive File Hoarding)
        self.engines["insider_ai"] = EngineSpecification(
            engine_name="Insider AI Engine",
            engine_id="ENG-07-INSIDER",
            description="Monitors endpoint file copies, USB insertion events, email attachments, and off-hours hoarding by corporate users.",
            target_module_id="Module 5 (Network & Endpoint DLP Engine)",
            mapped_preprocessors=["DLPInsiderPreprocessor", "DFIRArtifactsPreprocessor"],
            input_feature_dim=16,
            model_strategies=[ModelStrategyType.UNSUPERVISED_ANOMALY, ModelStrategyType.DEEP_RECONSTRUCTION],
            primary_threat_labels=["USB_DATA_EXFILTRATION", "SENSITIVE_FILE_HOARDING", "BENIGN_INTERNAL_ACTIVITY"],
            mitre_ttp_coverage=["T1052 (Exfiltration Over Physical Medium)", "T1030 (Data Transfer Size Limits)"]
        )

        # 8. Risk AI (Master Zero Trust Policy Decision Point & Multi-Layered Threat Fusion)
        self.engines["risk_ai"] = EngineSpecification(
            engine_name="Risk AI Engine",
            engine_id="ENG-08-RISK",
            description="Master fusion decision engine aggregating Login, Malware, Behavior, and Threat Intel scores across Location, Device, Cloud, Network, and Files.",
            target_module_id="Module 8 (SOAR & Zero Trust PDP)",
            mapped_preprocessors=["ZeroTrustFusionPreprocessor"],
            input_feature_dim=16,
            model_strategies=[ModelStrategyType.MULTI_LAYERED_FUSION, ModelStrategyType.SUPERVISED_GRADIENT_BOOST],
            primary_threat_labels=["AUTOMATED_SOAR_ISOLATION", "ZERO_TRUST_QUARANTINE_ENFORCED", "DYNAMIC_MFA_STEPUP_REQUIRED", "BENIGN_ZERO_TRUST_ACCESS"],
            mitre_ttp_coverage=["TA0040 (Impact / Zero Trust Architecture Enforcement)"]
        )

        # 9. Chat AI (SOC Conversational Assistant & NLP Query Processing)
        self.engines["chat_ai"] = EngineSpecification(
            engine_name="Chat AI Engine",
            engine_id="ENG-09-CHAT",
            description="Natural language query engine allowing CISO and SOC analysts to converse with threat logs, trigger investigations, and explain incidents.",
            target_module_id="Module 9 (LLM / Generative AI Security Orchestrator)",
            mapped_preprocessors=["EnronPreprocessor", "HostOSLogsPreprocessor"],
            input_feature_dim=16,
            model_strategies=[ModelStrategyType.NATURAL_LANGUAGE_PROCESSING],
            primary_threat_labels=["SOC_INVESTIGATION_QUERY", "THREAT_EXPLANATION_SUMMARY", "AUTOMATED_PLAYBOOK_TRIGGER"],
            mitre_ttp_coverage=["TA0038 (Enterprise Defense Orchestration)"]
        )

        # 10. DDoS AI (Volumetric Network Flooding & DoS/DDoS Matrix)
        self.engines["ddos_ai"] = EngineSpecification(
            engine_name="DDoS AI Engine",
            engine_id="ENG-10-DDOS",
            description="Evaluates high-speed network flows, SYN floods, UDP amplification, and HTTP slowloris attacks.",
            target_module_id="Module 10 (Zero Trust API & WAF Gateway)",
            mapped_preprocessors=["CICIDS2017Preprocessor", "UNSWNB15Preprocessor"],
            input_feature_dim=16,
            model_strategies=[ModelStrategyType.UNSUPERVISED_ANOMALY, ModelStrategyType.SUPERVISED_GRADIENT_BOOST],
            primary_threat_labels=["VOLUMETRIC_SYN_FLOOD", "HTTP_SLOWLORIS_DOS", "UDP_AMPLIFICATION", "BENIGN_TRAFFIC"],
            mitre_ttp_coverage=["T1498 (Network Denial of Service)", "T1499 (Endpoint Denial of Service)"]
        )

        # 11. SQL AI (WAF HTTP Query String & Body Injection Inspection)
        self.engines["sql_ai"] = EngineSpecification(
            engine_name="SQL AI Engine",
            engine_id="ENG-11-SQL",
            description="Deep lexical and grammar-based inspection of HTTP URIs, query parameters, and JSON payloads for SQLi, XSS, and RCE.",
            target_module_id="Module 10 (Zero Trust API & WAF Gateway Engine)",
            mapped_preprocessors=["WAFPayloadPreprocessor"],
            input_feature_dim=16,
            model_strategies=[ModelStrategyType.NATURAL_LANGUAGE_PROCESSING, ModelStrategyType.SUPERVISED_GRADIENT_BOOST],
            primary_threat_labels=["SQL_INJECTION_ATTACK", "CROSS_SITE_SCRIPTING_XSS", "REMOTE_CODE_EXECUTION_RCE", "BENIGN_HTTP_PAYLOAD"],
            mitre_ttp_coverage=["T1190 (Exploit Public-Facing Application)"]
        )

        # 12. Bot AI (Automated Scraping, Rate Bursts & Headless Browser Fingerprinting)
        self.engines["bot_ai"] = EngineSpecification(
            engine_name="Bot AI Engine",
            engine_id="ENG-12-BOT",
            description="Detects programmatic API scraping, headless browser frameworks, zero-delay execution, and hardware mismatch profiles.",
            target_module_id="Module 6 (Fraud Engine) & Module 10 (Gateway)",
            mapped_preprocessors=["BotBiometricsPreprocessor", "BrowserFingerprintPreprocessor", "BruteForcePreprocessor"],
            input_feature_dim=16,
            model_strategies=[ModelStrategyType.UNSUPERVISED_ANOMALY, ModelStrategyType.SUPERVISED_GRADIENT_BOOST],
            primary_threat_labels=["ANTI_DETECT_SPOOFING_BOT", "AUTOMATED_WAF_BOT", "HUMAN_CLIENT"],
            mitre_ttp_coverage=["T1585 (Establish Accounts)", "T1110 (Brute Force)"]
        )

        # 13. API AI (Zero Trust JWT Inspection & BOLA Enumeration Detection)
        self.engines["api_ai"] = EngineSpecification(
            engine_name="API AI Engine",
            engine_id="ENG-13-API",
            description="Validates JSON Web Token cryptographic structure (`alg: none` stripping) and isolates high-velocity BOLA identifier sweeps.",
            target_module_id="Module 10 (Zero Trust API Gateway Engine)",
            mapped_preprocessors=["APISecurityPreprocessor"],
            input_feature_dim=16,
            model_strategies=[ModelStrategyType.SUPERVISED_GRADIENT_BOOST, ModelStrategyType.DEEP_RECONSTRUCTION],
            primary_threat_labels=["API_BOLA_ENUMERATION", "JWT_TOKEN_TAMPERING", "BENIGN_API_INVOCATION"],
            mitre_ttp_coverage=["T1190 (Exploit Public-Facing Application)", "T1552 (Unsecured Credentials)"]
        )

        # 14. Cloud AI (Cloud Workload, IAM Posture & CSPM Anomaly Detection)
        self.engines["cloud_ai"] = EngineSpecification(
            engine_name="Cloud AI Engine",
            engine_id="ENG-14-CLOUD",
            description="Evaluates cloud storage exposure, IAM privilege escalations, container anomalies, and host OS audit trails (`auditd`, `cron`).",
            target_module_id="Module 4 (Cloud & SaaS Posture Engine) & Module 3 (UEBA)",
            mapped_preprocessors=["ZeroTrustFusionPreprocessor", "HostOSLogsPreprocessor"],
            input_feature_dim=16,
            model_strategies=[ModelStrategyType.UNSUPERVISED_ANOMALY, ModelStrategyType.GRAPH_RELATIONSHIP],
            primary_threat_labels=["CLOUD_IAM_PRIVILEGE_ESCALATION", "PUBLIC_STORAGE_EXPOSURE", "HOST_OS_COMPROMISE_OR_PERSISTENCE", "BENIGN_CLOUD_WORKLOAD"],
            mitre_ttp_coverage=["T1078.004 (Cloud Accounts)", "T1543 (Create or Modify System Process)"]
        )

        # 15. Forensics AI (Automated DFIR, Volatility Memory Injection & EXIF Steganography)
        self.engines["forensics_ai"] = EngineSpecification(
            engine_name="Forensics AI Engine",
            engine_id="ENG-15-FORENSICS",
            description="Deep digital forensics engine parsing Volatility memory dumps (`malfind`), Windows registry persistence, and embedded EXIF macros.",
            target_module_id="Module 7 (Automated Digital Forensics & Incident Response - DFIR Engine)",
            mapped_preprocessors=["DFIRArtifactsPreprocessor"],
            input_feature_dim=16,
            model_strategies=[ModelStrategyType.DEEP_RECONSTRUCTION, ModelStrategyType.SUPERVISED_GRADIENT_BOOST],
            primary_threat_labels=["DFIR_MEMORY_INJECTION_OR_HOLLOWING", "DFIR_REGISTRY_PERSISTENCE", "DFIR_CONFIRMED_MALWARE_EXECUTION", "BENIGN_DFIR_ARTIFACT"],
            mitre_ttp_coverage=["T1055 (Process Injection)", "T1547 (Boot or Logon Autostart Execution)", "T1027 (Obfuscated Files or Information)"]
        )

        logger.info(f"Successfully registered {len(self.engines)} AI Sub-Engines into Master Registry.")

    def get_engine_spec(self, engine_key: str) -> Optional[EngineSpecification]:
        return self.engines.get(engine_key.lower())

    def get_all_engines(self) -> Dict[str, EngineSpecification]:
        return self.engines

    def summarize_topology(self) -> Dict[str, Any]:
        """Returns a high-level summary of the 15 AI Sub-Engines and their preprocessor bindings."""
        return {
            "master_controller": "AEGIS AI ENGINE",
            "total_sub_engines": len(self.engines),
            "canonical_vector_dimension": 16,
            "sub_engines": {k: {"name": v.engine_name, "id": v.engine_id, "module": v.target_module_id, "preprocessors": v.mapped_preprocessors} for k, v in self.engines.items()}
        }
