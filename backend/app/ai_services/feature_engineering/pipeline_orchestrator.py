"""
AEGIS AI — Master Dataset Preprocessing Orchestrator
Coordinates unified cleaning, normalization, imputation, feature engineering, and stratified splitting
across all 5 enterprise cybersecurity datasets:
1. CICIDS2017
2. EMBER
3. PhishTank
4. Enron
5. UNSW-NB15
"""

import os
import json
import time
import logging
from pathlib import Path
from typing import Dict, List, Any, Optional

from .cicids2017_preprocessor import CICIDS2017Preprocessor
from .ember_preprocessor import EMBERPreprocessor
from .phishtank_preprocessor import PhishTankPreprocessor
from .enron_preprocessor import EnronPreprocessor
from .unswnb15_preprocessor import UNSWNB15Preprocessor
from .ueba_auth_preprocessor import UEBAAuthPreprocessor
from .dlp_insider_preprocessor import DLPInsiderPreprocessor
from .bot_biometrics_preprocessor import BotBiometricsPreprocessor
from .waf_payload_preprocessor import WAFPayloadPreprocessor
from .api_security_preprocessor import APISecurityPreprocessor
from .brute_force_preprocessor import BruteForcePreprocessor
from .browser_fingerprint_preprocessor import BrowserFingerprintPreprocessor
from .firewall_block_preprocessor import FirewallBlockPreprocessor
from .host_os_logs_preprocessor import HostOSLogsPreprocessor
from .dfir_artifacts_preprocessor import DFIRArtifactsPreprocessor
from .zero_trust_fusion_preprocessor import ZeroTrustFusionPreprocessor

logger = logging.getLogger("aegis.ai.preprocessing.orchestrator")
if not logger.handlers:
    handler = logging.StreamHandler()
    formatter = logging.Formatter("[%(asctime)s] [%(levelname)s] [Orchestrator] %(message)s")
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)


class DatasetPreprocessingOrchestrator:
    """
    Master Orchestrator responsible for executing all 16 dataset pipelines sequentially or selectively.
    Generates summary data quality and split distribution reports.
    """
    def __init__(self, root_dataset_dir: Union[str, Path] = "/datasets", root_output_dir: Union[str, Path] = "/datasets/processed"):
        self.root_dataset_dir = Path(root_dataset_dir)
        self.root_output_dir = Path(root_output_dir)
        
        self.cicids_processor = CICIDS2017Preprocessor(raw_data_dir=self.root_dataset_dir / "CICIDS2017", output_dir=self.root_output_dir / "CICIDS2017")
        self.ember_processor = EMBERPreprocessor(raw_data_dir=self.root_dataset_dir / "EMBER", output_dir=self.root_output_dir / "EMBER")
        self.phishtank_processor = PhishTankPreprocessor(raw_data_dir=self.root_dataset_dir / "PhishTank", output_dir=self.root_output_dir / "PhishTank")
        self.enron_processor = EnronPreprocessor(raw_data_dir=self.root_dataset_dir / "Enron", output_dir=self.root_output_dir / "Enron")
        self.unswnb15_processor = UNSWNB15Preprocessor(raw_data_dir=self.root_dataset_dir / "UNSW-NB15", output_dir=self.root_output_dir / "UNSW-NB15")
        self.ueba_auth_processor = UEBAAuthPreprocessor(raw_data_dir=self.root_dataset_dir / "AEGIS_UEBA", output_dir=self.root_output_dir / "AEGIS_UEBA")
        self.dlp_insider_processor = DLPInsiderPreprocessor(raw_data_dir=self.root_dataset_dir / "AEGIS_DLP", output_dir=self.root_output_dir / "AEGIS_DLP")
        self.bot_biometrics_processor = BotBiometricsPreprocessor(raw_data_dir=self.root_dataset_dir / "AEGIS_Bot_Biometrics", output_dir=self.root_output_dir / "AEGIS_Bot_Biometrics")
        self.waf_payload_processor = WAFPayloadPreprocessor(raw_data_dir=self.root_dataset_dir / "AEGIS_WAF_Payloads", output_dir=self.root_output_dir / "AEGIS_WAF_Payloads")
        self.api_security_processor = APISecurityPreprocessor(raw_data_dir=self.root_dataset_dir / "AEGIS_API_Security", output_dir=self.root_output_dir / "AEGIS_API_Security")
        self.brute_force_processor = BruteForcePreprocessor(raw_data_dir=self.root_dataset_dir / "AEGIS_Brute_Force", output_dir=self.root_output_dir / "AEGIS_Brute_Force")
        self.browser_fingerprint_processor = BrowserFingerprintPreprocessor(raw_data_dir=self.root_dataset_dir / "AEGIS_Browser_Fingerprints", output_dir=self.root_output_dir / "AEGIS_Browser_Fingerprints")
        self.firewall_block_processor = FirewallBlockPreprocessor(raw_data_dir=self.root_dataset_dir / "AEGIS_Firewall_Blocks", output_dir=self.root_output_dir / "AEGIS_Firewall_Blocks")
        self.host_os_logs_processor = HostOSLogsPreprocessor(raw_data_dir=self.root_dataset_dir / "AEGIS_Host_OS_Logs", output_dir=self.root_output_dir / "AEGIS_Host_OS_Logs")
        self.dfir_artifacts_processor = DFIRArtifactsPreprocessor(raw_data_dir=self.root_dataset_dir / "AEGIS_DFIR_Artifacts", output_dir=self.root_output_dir / "AEGIS_DFIR_Artifacts")
        self.zero_trust_fusion_processor = ZeroTrustFusionPreprocessor(raw_data_dir=self.root_dataset_dir / "AEGIS_Zero_Trust_Fusion", output_dir=self.root_output_dir / "AEGIS_Zero_Trust_Fusion")

    def run_all_pipelines(self) -> Dict[str, Any]:
        """Executes preprocessing across all 16 datasets and compiles an enterprise audit report."""
        start_time = time.time()
        logger.info(f"=== LAUNCHING MASTER PREPROCESSING ORCHESTRATOR across root: {self.root_dataset_dir} ===")
        
        reports: Dict[str, Any] = {}

        # 1. CICIDS2017
        try:
            reports["CICIDS2017"] = self.cicids_processor.execute_pipeline()
        except Exception as e:
            logger.error(f"CICIDS2017 pipeline encountered error: {e}", exc_info=True)
            reports["CICIDS2017"] = {"status": "ERROR", "error": str(e)}

        # 2. EMBER
        try:
            reports["EMBER"] = self.ember_processor.execute_pipeline()
        except Exception as e:
            logger.error(f"EMBER pipeline encountered error: {e}", exc_info=True)
            reports["EMBER"] = {"status": "ERROR", "error": str(e)}

        # 3. PhishTank
        try:
            reports["PhishTank"] = self.phishtank_processor.execute_pipeline()
        except Exception as e:
            logger.error(f"PhishTank pipeline encountered error: {e}", exc_info=True)
            reports["PhishTank"] = {"status": "ERROR", "error": str(e)}

        # 4. Enron
        try:
            reports["Enron"] = self.enron_processor.execute_pipeline()
        except Exception as e:
            logger.error(f"Enron pipeline encountered error: {e}", exc_info=True)
            reports["Enron"] = {"status": "ERROR", "error": str(e)}

        # 5. UNSW-NB15
        try:
            reports["UNSW-NB15"] = self.unswnb15_processor.execute_pipeline()
        except Exception as e:
            logger.error(f"UNSW-NB15 pipeline encountered error: {e}", exc_info=True)
            reports["UNSW-NB15"] = {"status": "ERROR", "error": str(e)}

        # 6. UEBA Authentication & Fraud Dataset
        try:
            reports["AEGIS_UEBA_Auth"] = self.ueba_auth_processor.execute_pipeline()
        except Exception as e:
            logger.error(f"AEGIS_UEBA_Auth pipeline encountered error: {e}", exc_info=True)
            reports["AEGIS_UEBA_Auth"] = {"status": "ERROR", "error": str(e)}

        # 7. Endpoint DLP & Insider Threat Dataset
        try:
            reports["AEGIS_DLP_Insider"] = self.dlp_insider_processor.execute_pipeline()
        except Exception as e:
            logger.error(f"AEGIS_DLP_Insider pipeline encountered error: {e}", exc_info=True)
            reports["AEGIS_DLP_Insider"] = {"status": "ERROR", "error": str(e)}

        # 8. Behavioral Biometrics & WAF Bot Detection Dataset
        try:
            reports["AEGIS_Bot_Biometrics"] = self.bot_biometrics_processor.execute_pipeline()
        except Exception as e:
            logger.error(f"AEGIS_Bot_Biometrics pipeline encountered error: {e}", exc_info=True)
            reports["AEGIS_Bot_Biometrics"] = {"status": "ERROR", "error": str(e)}

        # 9. WAF HTTP Payload Inspection Dataset (SQLi, XSS, RCE, Path Traversal)
        try:
            reports["AEGIS_WAF_Payloads"] = self.waf_payload_processor.execute_pipeline()
        except Exception as e:
            logger.error(f"AEGIS_WAF_Payloads pipeline encountered error: {e}", exc_info=True)
            reports["AEGIS_WAF_Payloads"] = {"status": "ERROR", "error": str(e)}

        # 10. API Gateway Security, Zero Trust Token (JWT) & BOLA Dataset
        try:
            reports["AEGIS_API_Security"] = self.api_security_processor.execute_pipeline()
        except Exception as e:
            logger.error(f"AEGIS_API_Security pipeline encountered error: {e}", exc_info=True)
            reports["AEGIS_API_Security"] = {"status": "ERROR", "error": str(e)}

        # 11. Authentication Brute-Force, Password Spraying & Credential Stuffing Dataset
        try:
            reports["AEGIS_Brute_Force"] = self.brute_force_processor.execute_pipeline()
        except Exception as e:
            logger.error(f"AEGIS_Brute_Force pipeline encountered error: {e}", exc_info=True)
            reports["AEGIS_Brute_Force"] = {"status": "ERROR", "error": str(e)}

        # 12. Advanced Browser Fingerprinting & Anti-Detect Device Telemetry Dataset
        try:
            reports["AEGIS_Browser_Fingerprints"] = self.browser_fingerprint_processor.execute_pipeline()
        except Exception as e:
            logger.error(f"AEGIS_Browser_Fingerprints pipeline encountered error: {e}", exc_info=True)
            reports["AEGIS_Browser_Fingerprints"] = {"status": "ERROR", "error": str(e)}

        # 13. Firewall Edge Block & IPS/IDS Telemetry Dataset
        try:
            reports["AEGIS_Firewall_Blocks"] = self.firewall_block_processor.execute_pipeline()
        except Exception as e:
            logger.error(f"AEGIS_Firewall_Blocks pipeline encountered error: {e}", exc_info=True)
            reports["AEGIS_Firewall_Blocks"] = {"status": "ERROR", "error": str(e)}

        # 14. Host OS System Logs, SIEM Ingestion & Auditd Telemetry Dataset
        try:
            reports["AEGIS_Host_OS_Logs"] = self.host_os_logs_processor.execute_pipeline()
        except Exception as e:
            logger.error(f"AEGIS_Host_OS_Logs pipeline encountered error: {e}", exc_info=True)
            reports["AEGIS_Host_OS_Logs"] = {"status": "ERROR", "error": str(e)}

        # 15. Digital Forensics & Incident Response (DFIR) Evidence & Memory Artifact Dataset
        try:
            reports["AEGIS_DFIR_Artifacts"] = self.dfir_artifacts_processor.execute_pipeline()
        except Exception as e:
            logger.error(f"AEGIS_DFIR_Artifacts pipeline encountered error: {e}", exc_info=True)
            reports["AEGIS_DFIR_Artifacts"] = {"status": "ERROR", "error": str(e)}

        # 16. Master Zero Trust Policy Decision Point (PDP) & Multi-Layered Threat Fusion Dataset
        try:
            reports["AEGIS_Zero_Trust_Fusion"] = self.zero_trust_fusion_processor.execute_pipeline()
        except Exception as e:
            logger.error(f"AEGIS_Zero_Trust_Fusion pipeline encountered error: {e}", exc_info=True)
            reports["AEGIS_Zero_Trust_Fusion"] = {"status": "ERROR", "error": str(e)}

        total_elapsed = time.time() - start_time
        master_summary = {
            "orchestrator_version": "1.0.0",
            "execution_timestamp_utc": time.time(),
            "total_execution_time_seconds": total_elapsed,
            "dataset_reports": reports
        }

        self.root_output_dir.mkdir(parents=True, exist_ok=True)
        summary_path = self.root_output_dir / "master_preprocessing_audit_report.json"
        with open(summary_path, "w", encoding="utf-8") as f:
            json.dump(master_summary, f, indent=2, default=str)

        logger.info(f"=== MASTER ORCHESTRATION COMPLETE in {total_elapsed:.2f}s. Audit saved to {summary_path} ===")
        return master_summary


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="AEGIS AI Master Dataset Preprocessing Pipeline")
    parser.add_argument("--input-dir", type=str, default="/datasets", help="Root directory containing datasets")
    parser.add_argument("--output-dir", type=str, default="/datasets/processed", help="Root directory for processed parquet files")
    args = parser.parse_args()

    orchestrator = DatasetPreprocessingOrchestrator(root_dataset_dir=args.input_dir, root_output_dir=args.output_dir)
    orchestrator.run_all_pipelines()
