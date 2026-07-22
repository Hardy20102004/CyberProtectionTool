"""
AEGIS AI — Master Zero Trust Policy Decision Point (PDP) & Multi-Layered Threat Fusion Preprocessor Engine
Processes the 9-column Zero Trust Multi-Vector Fusion schema:
[`Login Risk`, `Malware Score`, `Behavior Score`, `Threat Intelligence`, `Location`, `Device`, `Cloud`, `Network`, `Files`].

Performs continuous risk score aggregation (`composite_threat_index`), impossible travel and geo-boundary verification
(`is_impossible_travel_flag`), device posture trust scoring (`device_posture_risk`), cloud workload exposure assessment
(`cloud_workload_exposure`), network transport trust evaluation (`network_trust_penalty`), file exfiltration and
ransomware indicator extraction (`file_exfiltration_severity`), mapping to the AEGIS 16-Dimensional Feature Vector
matrix (`vector_16d`), and stratified dataset splitting (`70% Train / 15% Validation / 15% Test`).
"""

import os
import re
import math
import logging
from pathlib import Path
from typing import Dict, List, Any, Optional, Union, Tuple

import numpy as np
import pandas as pd

from .base_preprocessor import DataCleaner, MissingValueHandler, DataNormalizer, DatasetSplitter

logger = logging.getLogger("aegis.ai.preprocessing.zero_trust_fusion")
if not logger.handlers:
    handler = logging.StreamHandler()
    formatter = logging.Formatter("[%(asctime)s] [%(levelname)s] [ZeroTrustFusion] %(message)s")
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)


class ZeroTrustFusionPreprocessor:
    """
    Dedicated Preprocessor for Zero Trust Policy Decision Point (PDP) & Threat Fusion Telemetry (9 Columns).
    Folder Structure Target: /datasets/AEGIS_Zero_Trust_Fusion/ or /datasets/ZeroTrustFusion/.
    """
    def __init__(self, raw_data_dir: Union[str, Path] = "/datasets/AEGIS_Zero_Trust_Fusion", output_dir: Union[str, Path] = "/datasets/processed/AEGIS_Zero_Trust_Fusion"):
        self.raw_data_dir = Path(raw_data_dir)
        self.output_dir = Path(output_dir)
        self.cleaner = DataCleaner(clip_outliers=True, quantile_lower=0.0005, quantile_upper=0.9995)
        self.missing_handler = MissingValueHandler(strategy="median", categorical_strategy="mode")
        self.normalizer = DataNormalizer(method="minmax", log_transform_cols=[])
        self.splitter = DatasetSplitter(train_ratio=0.70, val_ratio=0.15, test_ratio=0.15)

    def load_raw_dataset(self) -> pd.DataFrame:
        if not self.raw_data_dir.exists():
            return pd.DataFrame()
        files = list(self.raw_data_dir.glob("*.csv")) + list(self.raw_data_dir.glob("*.parquet")) + list(self.raw_data_dir.glob("*.json"))
        if not files:
            return pd.DataFrame()

        df_list = []
        for file_path in sorted(files):
            try:
                if file_path.suffix == ".csv":
                    df_chunk = pd.read_csv(file_path, low_memory=False, on_bad_lines="skip")
                elif file_path.suffix == ".parquet":
                    df_chunk = pd.read_parquet(file_path)
                elif file_path.suffix == ".json":
                    df_chunk = pd.read_json(file_path)
                else:
                    continue
                df_list.append(df_chunk)
            except Exception as e:
                logger.error(f"Failed reading {file_path}: {e}")

        return pd.concat(df_list, ignore_index=True) if df_list else pd.DataFrame()

    def engineer_zero_trust_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """Extracts context anomalies across geo, device posture, cloud workloads, network, and files."""
        logger.info("Extracting multi-vector fusion risk scores and posture context from 9-column schema...")
        df_feat = df.copy()

        def get_col(candidates: List[str]) -> pd.Series:
            for c in candidates:
                if c in df_feat.columns:
                    return df_feat[c]
                clean_c = c.lower().replace(" ", "_")
                if clean_c in df_feat.columns:
                    return df_feat[clean_c]
            return pd.Series(index=df_feat.index, dtype=object)

        # 1. Continuous Risk Scores (`Login Risk`, `Malware Score`, `Behavior Score`, `Threat Intelligence`)
        login_r = get_col(["Login Risk", "login_risk"]).astype(float).fillna(0.0)
        mal_s = get_col(["Malware Score", "malware_score"]).astype(float).fillna(0.0)
        beh_s = get_col(["Behavior Score", "behavior_score"]).astype(float).fillna(0.0)
        ti_s = get_col(["Threat Intelligence", "threat_intelligence", "threat_intel"]).astype(float).fillna(0.0)

        df_feat["login_risk"] = np.clip(login_r, 0.0, 1.0)
        df_feat["malware_score"] = np.clip(mal_s, 0.0, 1.0)
        df_feat["behavior_score"] = np.clip(beh_s, 0.0, 1.0)
        df_feat["threat_intelligence"] = np.clip(ti_s, 0.0, 1.0)

        # 2. Location (`Location`: geo context string or travel anomaly)
        loc_s = get_col(["Location", "location", "geo"]).astype(str).str.lower().fillna("clean")
        df_feat["is_impossible_travel_flag"] = loc_s.apply(
            lambda l: 1.0 if any(anom in l for anom in ["impossible_travel", "tor", "proxy", "high_risk_geo", "sanctioned"]) else 0.0
        )

        # 3. Device (`Device`: endpoint posture string)
        dev_s = get_col(["Device", "device", "endpoint_posture"]).astype(str).str.lower().fillna("managed-compliant")
        df_feat["device_posture_risk"] = dev_s.apply(
            lambda d: 1.0 if any(bad in d for bad in ["unmanaged", "spoofed", "jailbroken", "compromised", "unknown", "antidetect"]) else (0.4 if "byod" in d else 0.0)
        )

        # 4. Cloud (`Cloud`: cloud workload or IAM role context)
        cloud_s = get_col(["Cloud", "cloud", "workload"]).astype(str).str.lower().fillna("isolated-vpc")
        df_feat["cloud_workload_exposure"] = cloud_s.apply(
            lambda c: 1.0 if any(exp in c for exp in ["public-bucket", "root-iam", "prod-k8s-exposed", "unencrypted-s3", "admin-console"]) else (0.3 if "prod" in c else 0.0)
        )

        # 5. Network (`Network`: transport encryption and segment trust)
        net_s = get_col(["Network", "network", "segment"]).astype(str).str.lower().fillna("corp-ztna")
        df_feat["network_trust_penalty"] = net_s.apply(
            lambda n: 1.0 if any(untrusted in n for untrusted in ["tor-exit", "public-wifi", "unencrypted", "external", "guest"]) else 0.0
        )

        # 6. Files (`Files`: data access or exfiltration telemetry)
        files_s = get_col(["Files", "files", "data_access"]).astype(str).str.lower().fillna("clean")
        df_feat["file_exfiltration_severity"] = files_s.apply(
            lambda f: 1.0 if any(ex in f for ex in ["mass-copy", "ransom-encrypt", "sensitive-ip-access", "exfiltrated", "bulk-download"]) else 0.0
        )

        # 7. Context Anomaly Aggregate
        df_feat["context_anomaly_aggregate"] = np.clip(
            df_feat["is_impossible_travel_flag"] * 0.25 +
            df_feat["device_posture_risk"] * 0.25 +
            df_feat["cloud_workload_exposure"] * 0.20 +
            df_feat["network_trust_penalty"] * 0.15 +
            df_feat["file_exfiltration_severity"] * 0.15,
            0.0, 1.0
        )

        # 8. Master Zero Trust Composite Threat Index
        df_feat["composite_threat_index"] = np.clip(
            df_feat["malware_score"] * 0.25 +
            df_feat["threat_intelligence"] * 0.20 +
            df_feat["behavior_score"] * 0.20 +
            df_feat["login_risk"] * 0.15 +
            df_feat["context_anomaly_aggregate"] * 0.20,
            0.0, 1.0
        )

        return df_feat

    def engineer_aegis_16d_features(self, df: pd.DataFrame) -> pd.DataFrame:
        logger.info("Synthesizing AEGIS 16-D Feature Vector matrix from Zero Trust Fusion attributes...")
        df_16d = pd.DataFrame(index=df.index)

        risk_idx = df.get("composite_threat_index", pd.Series(0.0, index=df.index)).astype(float)
        login_r = df.get("login_risk", pd.Series(0.0, index=df.index)).astype(float)
        mal_s = df.get("malware_score", pd.Series(0.0, index=df.index)).astype(float)
        beh_s = df.get("behavior_score", pd.Series(0.0, index=df.index)).astype(float)
        ti_s = df.get("threat_intelligence", pd.Series(0.0, index=df.index)).astype(float)
        loc_anom = df.get("is_impossible_travel_flag", pd.Series(0.0, index=df.index)).astype(float)
        dev_risk = df.get("device_posture_risk", pd.Series(0.0, index=df.index)).astype(float)
        cloud_exp = df.get("cloud_workload_exposure", pd.Series(0.0, index=df.index)).astype(float)
        net_pen = df.get("network_trust_penalty", pd.Series(0.0, index=df.index)).astype(float)
        file_sev = df.get("file_exfiltration_severity", pd.Series(0.0, index=df.index)).astype(float)

        df_16d["cpu_utilization"] = np.clip((beh_s + login_r) / 2.0, 0.0, 1.0)
        df_16d["memory_utilization"] = mal_s
        df_16d["process_spawn_rate"] = file_sev
        df_16d["socket_creation_rate"] = net_pen
        df_16d["failed_login_velocity"] = login_r
        df_16d["file_entropy_score"] = np.clip((mal_s + file_sev) / 2.0, 0.0, 1.0)
        df_16d["network_bytes_in"] = cloud_exp
        df_16d["network_bytes_out"] = file_sev
        df_16d["dns_query_frequency"] = ti_s
        df_16d["privilege_escalation_flag"] = np.clip(login_r + cloud_exp, 0.0, 1.0)
        df_16d["unsigned_binary_exec"] = mal_s
        df_16d["registry_mutation_rate"] = dev_risk
        df_16d["failed_api_auth_rate"] = np.clip((login_r + loc_anom) / 2.0, 0.0, 1.0)
        
        if "label" in df.columns or "Label" in df.columns:
            label_s = df.get("Label", df.get("label", pd.Series("BENIGN_ZERO_TRUST_ACCESS", index=df.index))).astype(str).str.upper().str.strip()
            is_threat = ((label_s != "BENIGN") & (label_s != "BENIGN_ZERO_TRUST_ACCESS") & (label_s != "NORMAL") & (label_s != "0")).astype(float)
        else:
            is_threat = ((risk_idx >= 0.55) | (mal_s >= 0.8) | (file_sev == 1.0)).astype(float)
            label_s = is_threat.apply(
                lambda x: "AUTOMATED_SOAR_ISOLATION" if x == 1.0 and (mal_s >= 0.8 or file_sev == 1.0) else (
                    "ZERO_TRUST_QUARANTINE_ENFORCED" if x == 1.0 and risk_idx >= 0.65 else (
                        "DYNAMIC_MFA_STEPUP_REQUIRED" if x == 1.0 else "BENIGN_ZERO_TRUST_ACCESS"
                    )
                )
            )

        df_16d["yara_match_severity"] = np.clip((mal_s + ti_s) / 2.0, 0.0, 1.0)
        df_16d["mitre_ttp_weight"] = np.clip(risk_idx * 1.1, 0.0, 1.0)
        df_16d["offline_buffer_backlog"] = 0.0
        df_16d["label"] = label_s.apply(lambda x: "BENIGN_ZERO_TRUST_ACCESS" if x in ["BENIGN", "NORMAL", "0"] else x)
        return df_16d

    def execute_pipeline(self, df_input: Optional[pd.DataFrame] = None) -> Dict[str, Any]:
        logger.info("=== STARTING ZERO TRUST MULTI-VECTOR FUSION PREPROCESSING PIPELINE ===")
        df = df_input if df_input is not None else self.load_raw_dataset()
        if df.empty:
            logger.info("No files found on disk in /datasets/AEGIS_Zero_Trust_Fusion. Initializing baseline demonstration table...")
            df = pd.DataFrame([
                {"Login Risk": 0.05, "Malware Score": 0.0, "Behavior Score": 0.1, "Threat Intelligence": 0.0, "Location": "US-West (HQ)", "Device": "Managed-Compliant-MacBook", "Cloud": "Isolated-VPC-Internal", "Network": "Corp-ZTNA-Encrypted", "Files": "Normal-Read-Docs", "Label": "BENIGN_ZERO_TRUST_ACCESS"},
                {"Login Risk": 0.45, "Malware Score": 0.1, "Behavior Score": 0.6, "Threat Intelligence": 0.3, "Location": "Impossible_Travel_IP (UK -> JP in 10m)", "Device": "Unmanaged-BYOD-Windows", "Cloud": "AWS-EC2-Prod", "Network": "Public-Wifi-Unencrypted", "Files": "Sensitive-IP-Access", "Label": "DYNAMIC_MFA_STEPUP_REQUIRED"},
                {"Login Risk": 0.90, "Malware Score": 0.95, "Behavior Score": 0.88, "Threat Intelligence": 0.92, "Location": "Sanctioned_Tor_Exit_Node", "Device": "Compromised-AntiDetect-VM", "Cloud": "Root-IAM-Console", "Network": "External-Tor-Proxy", "Files": "Mass-Copy-Ransom-Encrypt", "Label": "AUTOMATED_SOAR_ISOLATION"}
            ])

        df_clean = self.cleaner.clean_dataset(df)
        df_feat = self.engineer_zero_trust_features(df_clean)
        num_cols = [c for c in df_feat.columns if c not in ["label", "location", "device", "cloud", "network", "files"] and pd.api.types.is_numeric_dtype(df_feat[c])]
        df_imputed = self.missing_handler.fit_transform(df_feat, continuous_cols=num_cols, categorical_cols=["location", "device", "cloud", "network", "files"])
        df_16d = self.engineer_aegis_16d_features(df_imputed)
        vec_cols = [c for c in df_16d.columns if c != "label"]
        df_normalized = self.normalizer.fit_transform(df_16d, continuous_cols=vec_cols)
        split_report = self.splitter.split_and_save(
            df=df_normalized, target_col="label", output_dir=self.output_dir, dataset_name="AEGIS_Zero_Trust_Fusion"
        )
        logger.info("=== ZERO TRUST MULTI-VECTOR FUSION PREPROCESSING PIPELINE COMPLETED SUCCESSFULLY ===")
        return split_report
