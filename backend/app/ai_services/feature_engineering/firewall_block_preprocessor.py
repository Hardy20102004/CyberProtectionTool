"""
AEGIS AI — Firewall Edge Block & IPS/IDS Telemetry Preprocessor Engine
Processes the 6-column Firewall Edge Block schema:
[`Blocked IP`, `Port`, `Rule`, `Protocol`, `Action`, `Timestamp`].

Performs sensitive administrative port scan detection (`is_sensitive_port_flag`), protocol distribution normalization,
action severity weighting (`action_severity_score`), IPS/IDS rule pattern categorization (`rule_severity_weight`),
formulation of the `firewall_edge_threat_index`, mapping to the AEGIS 16-Dimensional Feature Vector matrix
(`vector_16d`), and stratified dataset splitting (`70% Train / 15% Validation / 15% Test`).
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

logger = logging.getLogger("aegis.ai.preprocessing.firewall_block")
if not logger.handlers:
    handler = logging.StreamHandler()
    formatter = logging.Formatter("[%(asctime)s] [%(levelname)s] [FirewallBlock] %(message)s")
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)


class FirewallBlockPreprocessor:
    """
    Dedicated Preprocessor for Firewall & IPS Edge Block Telemetry (6 Columns).
    Folder Structure Target: /datasets/AEGIS_Firewall_Blocks/ or /datasets/FirewallBlocks/.
    """
    def __init__(self, raw_data_dir: Union[str, Path] = "/datasets/AEGIS_Firewall_Blocks", output_dir: Union[str, Path] = "/datasets/processed/AEGIS_Firewall_Blocks"):
        self.raw_data_dir = Path(raw_data_dir)
        self.output_dir = Path(output_dir)
        self.cleaner = DataCleaner(clip_outliers=True, quantile_lower=0.0005, quantile_upper=0.9995)
        self.missing_handler = MissingValueHandler(strategy="median", categorical_strategy="mode")
        self.normalizer = DataNormalizer(method="minmax", log_transform_cols=["port"])
        self.splitter = DatasetSplitter(train_ratio=0.70, val_ratio=0.15, test_ratio=0.15)

        self.sensitive_ports = {22, 23, 53, 80, 443, 445, 1433, 3306, 3389, 5432, 5900, 8080}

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

    def engineer_firewall_block_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """Extracts port sensitivity, action severity weights, and protocol risk indicators."""
        logger.info("Extracting port scanning and edge rule severity vectors from 6-column schema...")
        df_feat = df.copy()

        def get_col(candidates: List[str]) -> pd.Series:
            for c in candidates:
                if c in df_feat.columns:
                    return df_feat[c]
                clean_c = c.lower().replace(" ", "_")
                if clean_c in df_feat.columns:
                    return df_feat[clean_c]
            return pd.Series(index=df_feat.index, dtype=object)

        # 1. Port (`Port`: target destination port or source port)
        port_s = get_col(["Port", "port", "dst_port"]).astype(float).fillna(80.0)
        df_feat["port"] = np.clip(port_s, 0.0, 65535.0)
        df_feat["is_sensitive_port_flag"] = df_feat["port"].apply(lambda p: 1.0 if int(p) in self.sensitive_ports else 0.0)
        df_feat["is_high_ephemeral_port"] = (df_feat["port"] >= 49152.0).astype(float)

        # 2. Protocol (`Protocol`: TCP, UDP, ICMP, GRE)
        proto_s = get_col(["Protocol", "protocol", "proto"]).astype(str).str.upper().fillna("TCP")
        df_feat["is_tcp_proto"] = (proto_s == "TCP").astype(float)
        df_feat["is_udp_proto"] = (proto_s == "UDP").astype(float)
        df_feat["is_icmp_proto"] = (proto_s == "ICMP").astype(float)

        # 3. Action (`Action`: DROP, REJECT, ALLOW, ALERT)
        act_s = get_col(["Action", "action"]).astype(str).str.upper().fillna("DROP")
        df_feat["action_severity_score"] = act_s.apply(
            lambda a: 1.0 if ("DROP" in a or "REJECT" in a or "BLOCK" in a) else (0.6 if "ALERT" in a else 0.0)
        )

        # 4. Rule (`Rule`: IPS/IDS rule ID or name, e.g. 'ET SCAN SSH Brute Force')
        rule_s = get_col(["Rule", "rule", "rule_id"]).astype(str).str.upper().fillna("GENERAL_FIREWALL_RULE")
        df_feat["rule_severity_weight"] = rule_s.apply(
            lambda r: 1.0 if any(crit in r for crit in ["EXPLOIT", "MALWARE", "SCAN", "DOS", "SQLI", "BRUTE"]) else (0.5 if r != "GENERAL_FIREWALL_RULE" else 0.2)
        )

        # 5. Blocked IP (`Blocked IP`: source IP)
        ip_s = get_col(["Blocked IP", "blocked_ip", "ip", "src_ip"]).astype(str).fillna("0.0.0.0")
        df_feat["ip_clean"] = ip_s

        # 6. Composite Firewall Edge Threat Index
        df_feat["firewall_edge_threat_index"] = np.clip(
            df_feat["action_severity_score"] * 0.40 +
            df_feat["rule_severity_weight"] * 0.35 +
            df_feat["is_sensitive_port_flag"] * 0.25,
            0.0, 1.0
        )

        return df_feat

    def engineer_aegis_16d_features(self, df: pd.DataFrame) -> pd.DataFrame:
        logger.info("Synthesizing AEGIS 16-D Feature Vector matrix from Firewall Block attributes...")
        df_16d = pd.DataFrame(index=df.index)

        risk_idx = df.get("firewall_edge_threat_index", pd.Series(0.0, index=df.index)).astype(float)
        act_sev = df.get("action_severity_score", pd.Series(0.0, index=df.index)).astype(float)
        rule_sev = df.get("rule_severity_weight", pd.Series(0.0, index=df.index)).astype(float)
        sens_port = df.get("is_sensitive_port_flag", pd.Series(0.0, index=df.index)).astype(float)
        tcp_flag = df.get("is_tcp_proto", pd.Series(1.0, index=df.index)).astype(float)

        df_16d["cpu_utilization"] = np.clip(rule_sev, 0.0, 1.0)
        df_16d["memory_utilization"] = np.clip(act_sev, 0.0, 1.0)
        df_16d["process_spawn_rate"] = sens_port
        df_16d["socket_creation_rate"] = tcp_flag
        df_16d["failed_login_velocity"] = np.clip(sens_port * act_sev, 0.0, 1.0)
        df_16d["file_entropy_score"] = rule_sev
        df_16d["network_bytes_in"] = np.clip(df.get("port", pd.Series(80.0, index=df.index)).astype(float) / 65535.0, 0.0, 1.0)
        df_16d["network_bytes_out"] = act_sev
        df_16d["dns_query_frequency"] = df.get("is_udp_proto", pd.Series(0.0, index=df.index)).astype(float)
        df_16d["privilege_escalation_flag"] = np.clip(sens_port * rule_sev, 0.0, 1.0)
        df_16d["unsigned_binary_exec"] = act_sev
        df_16d["registry_mutation_rate"] = rule_sev
        df_16d["failed_api_auth_rate"] = np.clip((act_sev + rule_sev) / 2.0, 0.0, 1.0)
        
        if "label" in df.columns or "Label" in df.columns:
            label_s = df.get("Label", df.get("label", pd.Series("EDGE_BLOCKED_TRAFFIC", index=df.index))).astype(str).str.upper().str.strip()
            is_threat = ((label_s != "BENIGN") & (label_s != "BENIGN_TRAFFIC") & (label_s != "NORMAL") & (label_s != "0")).astype(float)
        else:
            is_threat = ((act_sev >= 0.8) | (rule_sev >= 0.8)).astype(float)
            label_s = is_threat.apply(lambda x: "EDGE_BLOCKED_EXPLOIT_Attempt" if x == 1.0 else "BENIGN_TRAFFIC")

        df_16d["yara_match_severity"] = is_threat * 0.90
        df_16d["mitre_ttp_weight"] = is_threat * 0.95
        df_16d["offline_buffer_backlog"] = 0.0
        df_16d["label"] = label_s.apply(lambda x: "BENIGN_TRAFFIC" if x in ["BENIGN", "NORMAL", "0"] else x)
        return df_16d

    def execute_pipeline(self, df_input: Optional[pd.DataFrame] = None) -> Dict[str, Any]:
        logger.info("=== STARTING FIREWALL EDGE BLOCK PREPROCESSING PIPELINE ===")
        df = df_input if df_input is not None else self.load_raw_dataset()
        if df.empty:
            logger.info("No files found on disk in /datasets/AEGIS_Firewall_Blocks. Initializing baseline demonstration table...")
            df = pd.DataFrame([
                {"Blocked IP": "203.0.113.88", "Port": 22, "Rule": "ET SCAN SSH Brute Force Attempt", "Protocol": "TCP", "Action": "DROP", "Timestamp": "2026-07-20 10:05:00", "Label": "EDGE_BLOCKED_EXPLOIT_Attempt"},
                {"Blocked IP": "198.51.100.42", "Port": 445, "Rule": "ET EXPLOIT SMB EternalBlue Attempt", "Protocol": "TCP", "Action": "REJECT", "Timestamp": "2026-07-20 11:12:15", "Label": "EDGE_BLOCKED_EXPLOIT_Attempt"},
                {"Blocked IP": "10.0.1.15", "Port": 443, "Rule": "GENERAL_FIREWALL_RULE", "Protocol": "TCP", "Action": "ALLOW", "Timestamp": "2026-07-20 12:00:00", "Label": "BENIGN_TRAFFIC"}
            ])

        df_clean = self.cleaner.clean_dataset(df)
        df_feat = self.engineer_firewall_block_features(df_clean)
        num_cols = [c for c in df_feat.columns if c not in ["label", "ip_clean"] and pd.api.types.is_numeric_dtype(df_feat[c])]
        df_imputed = self.missing_handler.fit_transform(df_feat, continuous_cols=num_cols, categorical_cols=["ip_clean"])
        df_16d = self.engineer_aegis_16d_features(df_imputed)
        vec_cols = [c for c in df_16d.columns if c != "label"]
        df_normalized = self.normalizer.fit_transform(df_16d, continuous_cols=vec_cols)
        split_report = self.splitter.split_and_save(
            df=df_normalized, target_col="label", output_dir=self.output_dir, dataset_name="AEGIS_Firewall_Blocks"
        )
        logger.info("=== FIREWALL EDGE BLOCK PREPROCESSING PIPELINE COMPLETED SUCCESSFULLY ===")
        return split_report
