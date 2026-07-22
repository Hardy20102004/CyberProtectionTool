"""
AEGIS AI — CICIDS2017 Dataset Preprocessor & Feature Engineering Engine
Handles network flow statistics, handles infinity/NaN flow rates (`Flow Bytes/s`, `Flow Duration == 0`),
normalizes packet timing metrics, maps attack labels (`BENIGN`, `DoS Hulk`, `PortScan`, `Bot`, `Infiltration`),
and extracts the AEGIS 16-Dimensional feature vector matrix alongside multi-class tensor labels.
"""

import os
import logging
from pathlib import Path
from typing import Dict, List, Any, Optional

import numpy as np
import pandas as pd

from .base_preprocessor import DataCleaner, MissingValueHandler, DataNormalizer, DatasetSplitter

logger = logging.getLogger("aegis.ai.preprocessing.cicids2017")
if not logger.handlers:
    handler = logging.StreamHandler()
    formatter = logging.Formatter("[%(asctime)s] [%(levelname)s] [CICIDS2017] %(message)s")
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)


class CICIDS2017Preprocessor:
    """
    Dedicated Preprocessor for the CICIDS2017 Network Intrusion & DoS/DDoS Dataset.
    Folder Structure Target: /datasets/CICIDS2017/ (containing CSV flow exports).
    """
    def __init__(self, raw_data_dir: Union[str, Path] = "/datasets/CICIDS2017", output_dir: Union[str, Path] = "/datasets/processed/CICIDS2017"):
        self.raw_data_dir = Path(raw_data_dir)
        self.output_dir = Path(output_dir)
        self.cleaner = DataCleaner(clip_outliers=True, quantile_lower=0.0005, quantile_upper=0.9995)
        self.missing_handler = MissingValueHandler(strategy="median", categorical_strategy="mode")
        self.normalizer = DataNormalizer(method="minmax", log_transform_cols=["flow_duration", "total_fwd_packets", "total_backward_packets", "flow_bytes_s", "flow_packets_s"])
        self.splitter = DatasetSplitter(train_ratio=0.70, val_ratio=0.15, test_ratio=0.15)

    def load_raw_dataset(self) -> pd.DataFrame:
        """Discovers and concatenates all CSV files inside /datasets/CICIDS2017/."""
        if not self.raw_data_dir.exists():
            logger.warning(f"Raw directory '{self.raw_data_dir}' does not exist on disk yet. Check volume mounts.")
            return pd.DataFrame()

        csv_files = list(self.raw_data_dir.glob("*.csv"))
        if not csv_files:
            logger.warning(f"No CSV files found inside {self.raw_data_dir}")
            return pd.DataFrame()

        logger.info(f"Discovered {len(csv_files)} CSV files in {self.raw_data_dir}. Concatenating...")
        df_list = []
        for file_path in sorted(csv_files):
            try:
                # Read with low_memory=False to prevent mixed-type chunk warnings
                df_chunk = pd.read_csv(file_path, low_memory=False, encoding="utf-8", on_bad_lines="skip")
                df_list.append(df_chunk)
                logger.debug(f"Loaded {file_path.name}: {len(df_chunk)} rows.")
            except Exception as e:
                logger.error(f"Failed reading {file_path}: {e}")

        if not df_list:
            return pd.DataFrame()

        full_df = pd.concat(df_list, ignore_index=True)
        logger.info(f"Concatenated raw CICIDS2017 shape: {full_df.shape}")
        return full_df

    def engineer_aegis_16d_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Maps standard CICIDS2017 flow metrics into the standardized AEGIS 16-Dimensional Feature Vector:
        [cpu_utilization, memory_utilization, process_spawn_rate, socket_creation_rate,
         failed_login_velocity, file_entropy_score, network_bytes_in, network_bytes_out,
         dns_query_frequency, privilege_escalation, unsigned_binary_exec, registry_mutation_rate,
         failed_api_auth_rate, yara_match_severity, mitre_ttp_weight, offline_buffer_backlog]
        """
        logger.info("Synthesizing AEGIS 16-D Feature Vector matrix from network flow attributes...")
        df_16d = pd.DataFrame(index=df.index)

        # 0 & 1: cpu/memory proxies based on flow duration and packet intensity
        flow_dur = df.get("flow_duration", pd.Series(0.0, index=df.index)).astype(float)
        total_fwd = df.get("total_fwd_packets", pd.Series(0.0, index=df.index)).astype(float)
        total_bwd = df.get("total_backward_packets", pd.Series(0.0, index=df.index)).astype(float)

        df_16d["cpu_utilization"] = np.clip((flow_dur / 1e6) * 0.15 + (total_fwd + total_bwd) * 0.005, 0.0, 100.0) / 100.0
        df_16d["memory_utilization"] = np.clip((total_fwd * 128 + total_bwd * 128) / (1024 * 1024) * 10.0, 0.0, 100.0) / 100.0

        # 2 & 3: process spawn rate & socket creation rate proxies from flow packets per second
        flow_pkts_s = df.get("flow_packets_s", pd.Series(0.0, index=df.index)).astype(float)
        df_16d["process_spawn_rate"] = np.clip(flow_pkts_s / 500.0, 0.0, 1.0)
        df_16d["socket_creation_rate"] = np.clip(flow_pkts_s / 250.0, 0.0, 1.0)

        # 4 & 5: failed login velocity & file entropy score from syn/rst flags
        syn_flag = df.get("syn_flag_count", pd.Series(0.0, index=df.index)).astype(float)
        rst_flag = df.get("rst_flag_count", pd.Series(0.0, index=df.index)).astype(float)
        df_16d["failed_login_velocity"] = np.clip((syn_flag + rst_flag) * 0.2, 0.0, 1.0)
        
        pkt_len_var = df.get("packet_length_variance", pd.Series(0.0, index=df.index)).astype(float)
        df_16d["file_entropy_score"] = np.clip(np.log1p(pkt_len_var) / 15.0, 0.0, 1.0)

        # 6 & 7: network_bytes_in & network_bytes_out (Log-transformed minmax)
        fwd_bytes = df.get("total_length_of_fwd_packets", pd.Series(0.0, index=df.index)).astype(float)
        bwd_bytes = df.get("total_length_of_bwd_packets", pd.Series(0.0, index=df.index)).astype(float)
        df_16d["network_bytes_in"] = np.clip(np.log10(np.maximum(fwd_bytes, 0.0) + 1.0) / 7.0, 0.0, 1.0)
        df_16d["network_bytes_out"] = np.clip(np.log10(np.maximum(bwd_bytes, 0.0) + 1.0) / 7.0, 0.0, 1.0)

        # 8 & 9: dns_query_frequency & privilege escalation flag
        dest_port = df.get("destination_port", pd.Series(0.0, index=df.index)).astype(float)
        df_16d["dns_query_frequency"] = ((dest_port == 53) | (dest_port == 5353)).astype(float)
        df_16d["privilege_escalation_flag"] = (df.get("urg_flag_count", pd.Series(0.0, index=df.index)).astype(float) > 0).astype(float)

        # 10 & 11: unsigned binary & registry mutation rate proxies from flow active/idle characteristics
        active_mean = df.get("active_mean", pd.Series(0.0, index=df.index)).astype(float)
        df_16d["unsigned_binary_exec"] = (df.get("psh_flag_count", pd.Series(0.0, index=df.index)).astype(float) > 0).astype(float)
        df_16d["registry_mutation_rate"] = np.clip(active_mean / 1e6, 0.0, 1.0)

        # 12 & 13: failed api auth rate & yara match severity proxies
        fin_flag = df.get("fin_flag_count", pd.Series(0.0, index=df.index)).astype(float)
        df_16d["failed_api_auth_rate"] = np.clip(fin_flag * 0.25, 0.0, 1.0)
        
        # Attack severity mapping for YARA and MITRE weights
        label_col = df.get("label", pd.Series("BENIGN", index=df.index)).astype(str).str.upper()
        is_attack = (label_col != "BENIGN").astype(float)
        df_16d["yara_match_severity"] = is_attack * 0.85
        df_16d["mitre_ttp_weight"] = is_attack * 0.90
        df_16d["offline_buffer_backlog"] = pd.Series(0.0, index=df.index)

        # Preserve label
        df_16d["label"] = label_col
        return df_16d

    def execute_pipeline(self, df_input: Optional[pd.DataFrame] = None) -> Dict[str, Any]:
        """Runs the complete cleaning, normalization, imputation, feature engineering, and splitting workflow."""
        logger.info("=== STARTING CICIDS2017 PREPROCESSING PIPELINE ===")
        df = df_input if df_input is not None else self.load_raw_dataset()
        if df.empty:
            logger.warning("No data available to process for CICIDS2017. Skipping pipeline.")
            return {"status": "SKIPPED", "reason": "No input files found in /datasets/CICIDS2017"}

        # Step 1: Clean column names and drop duplicates
        df_clean = self.cleaner.clean_dataset(df)

        # Step 2: Handle specific CICIDS anomalies (Infinity in Flow Bytes/s due to Flow Duration == 0)
        if "flow_duration" in df_clean.columns:
            df_clean["flow_duration"] = df_clean["flow_duration"].replace(0, 1) # prevent div by zero
        if "flow_bytes_s" in df_clean.columns:
            df_clean["flow_bytes_s"] = df_clean["flow_bytes_s"].replace([np.inf, -np.inf], np.nan)
        if "flow_packets_s" in df_clean.columns:
            df_clean["flow_packets_s"] = df_clean["flow_packets_s"].replace([np.inf, -np.inf], np.nan)

        # Step 3: Identify numeric continuous columns
        continuous_cols = [c for c in df_clean.columns if c != "label" and pd.api.types.is_numeric_dtype(df_clean[c])]
        categorical_cols = [c for c in df_clean.columns if c != "label" and not pd.api.types.is_numeric_dtype(df_clean[c])]

        # Step 4: Missing value imputation
        df_imputed = self.missing_handler.fit_transform(df_clean, continuous_cols=continuous_cols, categorical_cols=categorical_cols)

        # Step 5: Engineer AEGIS 16-D Feature Vector
        df_16d = self.engineer_aegis_16d_features(df_imputed)

        # Step 6: Normalize continuous features
        vec_cols = [c for c in df_16d.columns if c != "label"]
        df_normalized = self.normalizer.fit_transform(df_16d, continuous_cols=vec_cols)

        # Step 7: Stratified Split into Train (70%), Val (15%), Test (15%)
        split_report = self.splitter.split_and_save(
            df=df_normalized, target_col="label", output_dir=self.output_dir, dataset_name="CICIDS2017"
        )
        logger.info("=== CICIDS2017 PREPROCESSING PIPELINE COMPLETED SUCCESSFULLY ===")
        return split_report
