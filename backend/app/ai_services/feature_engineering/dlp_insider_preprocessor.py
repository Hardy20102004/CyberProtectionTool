"""
AEGIS AI — Endpoint DLP & Insider Threat Dataset Preprocessor Engine
Processes the 7-column Endpoint Data Loss Prevention (DLP) & Insider Threat schema:
[`USB Usage`, `Printing`, `Downloads`, `Email`, `File Copy`, `Login Time`, `Sensitive File Access`].

Performs temporal extraction (`login_time_hour`, `is_after_hours`), physical/digital exfiltration risk scoring
(`usb_exfiltration_velocity`, `print_hoarding_score`, `composite_exfiltration_risk`), logarithmic scaling of data volume
(`Downloads`, `File Copy`), mapping to the AEGIS 16-Dimensional Feature Vector matrix (`vector_16d`),
and stratified dataset splitting (`70% Train / 15% Validation / 15% Test`).
"""

import os
import math
import logging
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Any, Optional, Union, Tuple

import numpy as np
import pandas as pd

from .base_preprocessor import DataCleaner, MissingValueHandler, DataNormalizer, DatasetSplitter

logger = logging.getLogger("aegis.ai.preprocessing.dlp_insider")
if not logger.handlers:
    handler = logging.StreamHandler()
    formatter = logging.Formatter("[%(asctime)s] [%(levelname)s] [DLP-Insider] %(message)s")
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)


class DLPInsiderPreprocessor:
    """
    Dedicated Preprocessor for Endpoint DLP, Insider Threat & Exfiltration Telemetry (7 Columns).
    Folder Structure Target: /datasets/AEGIS_DLP/ or /datasets/Insider/ (containing CSV/Parquet DLP logs).
    """
    def __init__(self, raw_data_dir: Union[str, Path] = "/datasets/AEGIS_DLP", output_dir: Union[str, Path] = "/datasets/processed/AEGIS_DLP"):
        self.raw_data_dir = Path(raw_data_dir)
        self.output_dir = Path(output_dir)
        self.cleaner = DataCleaner(clip_outliers=True, quantile_lower=0.0005, quantile_upper=0.9995)
        self.missing_handler = MissingValueHandler(strategy="median", categorical_strategy="mode")
        self.normalizer = DataNormalizer(method="minmax", log_transform_cols=["downloads", "file_copy", "email", "usb_usage", "printing"])
        self.splitter = DatasetSplitter(train_ratio=0.70, val_ratio=0.15, test_ratio=0.15)

    def load_raw_dataset(self) -> pd.DataFrame:
        """Discovers and loads 7-column DLP & Insider records from /datasets/AEGIS_DLP/."""
        if not self.raw_data_dir.exists():
            logger.warning(f"Raw directory '{self.raw_data_dir}' does not exist on disk yet.")
            return pd.DataFrame()

        files = list(self.raw_data_dir.glob("*.csv")) + list(self.raw_data_dir.glob("*.parquet")) + list(self.raw_data_dir.glob("*.json"))
        if not files:
            logger.warning(f"No CSV, Parquet, or JSON files found inside {self.raw_data_dir}")
            return pd.DataFrame()

        logger.info(f"Discovered {len(files)} DLP & Insider files. Loading...")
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
                logger.debug(f"Loaded {file_path.name}: {len(df_chunk)} rows.")
            except Exception as e:
                logger.error(f"Failed reading {file_path}: {e}")

        if not df_list:
            return pd.DataFrame()

        full_df = pd.concat(df_list, ignore_index=True)
        logger.info(f"Concatenated raw DLP & Insider shape: {full_df.shape}")
        return full_df

    def engineer_dlp_and_insider_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Processes the exact 7 columns into domain-specific exfiltration indicators:
        `login_time_hour`, `is_after_hours`, `usb_exfiltration_velocity`, `print_hoarding_score`,
        `sensitive_access_flag`, and `composite_exfiltration_risk`.
        """
        logger.info("Extracting physical/digital exfiltration vectors from 7-column DLP schema...")
        df_feat = df.copy()

        def get_col(candidates: List[str]) -> pd.Series:
            for c in candidates:
                if c in df_feat.columns:
                    return df_feat[c]
                clean_c = c.lower().replace(" ", "_")
                if clean_c in df_feat.columns:
                    return df_feat[clean_c]
            return pd.Series(index=df_feat.index, dtype=object)

        # 1. Temporal features from `Login Time`
        login_time_s = get_col(["Login Time", "login_time", "timestamp"])
        if not login_time_s.empty:
            try:
                parsed_times = pd.to_datetime(login_time_s, errors="coerce", utc=True)
                df_feat["login_time_hour"] = parsed_times.dt.hour.fillna(12.0).astype(float)
                df_feat["is_after_hours"] = ((df_feat["login_time_hour"] >= 22.0) | (df_feat["login_time_hour"] <= 6.0)).astype(float)
            except Exception as e:
                logger.warning(f"Failed parsing Login Time timestamp ({e}). Defaulting to standard hours.")
                df_feat["login_time_hour"] = 12.0
                df_feat["is_after_hours"] = 0.0
        else:
            df_feat["login_time_hour"] = 12.0
            df_feat["is_after_hours"] = 0.0

        # 2. USB Usage (Physical Exfiltration via mass storage / MTP devices)
        usb_s = get_col(["USB Usage", "usb_usage", "usb"]).astype(float).fillna(0.0)
        df_feat["usb_usage"] = np.maximum(usb_s, 0.0)
        df_feat["usb_exfiltration_velocity"] = np.clip(np.log1p(df_feat["usb_usage"]) / 8.0, 0.0, 1.0)

        # 3. Printing activity (Physical hoarding of hardcopy sensitive files)
        print_s = get_col(["Printing", "printing", "print_jobs"]).astype(float).fillna(0.0)
        df_feat["printing"] = np.maximum(print_s, 0.0)
        df_feat["print_hoarding_score"] = np.clip(np.log1p(df_feat["printing"]) / 6.0, 0.0, 1.0)

        # 4. Downloads & File Copy (Digital transfer / bulk internal staging)
        dl_s = get_col(["Downloads", "downloads"]).astype(float).fillna(0.0)
        df_feat["downloads"] = np.maximum(dl_s, 0.0)
        df_feat["download_velocity_log"] = np.log10(df_feat["downloads"] + 1.0)

        copy_s = get_col(["File Copy", "file_copy", "copy_volume"]).astype(float).fillna(0.0)
        df_feat["file_copy"] = np.maximum(copy_s, 0.0)
        df_feat["file_copy_velocity_log"] = np.log10(df_feat["file_copy"] + 1.0)

        # 5. Email (Exfiltration or attachment sending across external/personal email channels)
        email_s = get_col(["Email", "email", "email_volume"]).astype(float).fillna(0.0)
        df_feat["email"] = np.maximum(email_s, 0.0)
        df_feat["email_exfiltration_log"] = np.log10(df_feat["email"] + 1.0)

        # 6. Sensitive File Access (Accessing classified, secret, financial, or confidential IP repositories)
        sens_s = get_col(["Sensitive File Access", "sensitive_file_access", "sensitive_access"])
        if not sens_s.empty:
            if pd.api.types.is_numeric_dtype(sens_s):
                df_feat["sensitive_access_flag"] = (sens_s.astype(float) > 0).astype(float)
            else:
                sens_clean = sens_s.astype(str).str.lower().str.strip()
                df_feat["sensitive_access_flag"] = ((sens_clean == "true") | (sens_clean == "1") | (sens_clean == "yes") | (sens_clean == "high")).astype(float)
        else:
            df_feat["sensitive_access_flag"] = 0.0

        # 7. Composite Exfiltration Risk Index
        df_feat["composite_exfiltration_risk"] = np.clip(
            df_feat["usb_exfiltration_velocity"] * 0.35 +
            df_feat["sensitive_access_flag"] * 0.30 +
            df_feat["is_after_hours"] * 0.20 +
            np.clip(df_feat["file_copy_velocity_log"] / 6.0, 0.0, 1.0) * 0.15,
            0.0, 1.0
        )

        return df_feat

    def engineer_aegis_16d_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Maps the 7-column DLP & Insider Threat attributes into the standardized AEGIS 16-D Feature Vector:
        [cpu_utilization, memory_utilization, process_spawn_rate, socket_creation_rate,
         failed_login_velocity, file_entropy_score, network_bytes_in, network_bytes_out,
         dns_query_frequency, privilege_escalation, unsigned_binary_exec, registry_mutation_rate,
         failed_api_auth_rate, yara_match_severity, mitre_ttp_weight, offline_buffer_backlog]
        """
        logger.info("Synthesizing AEGIS 16-D Feature Vector matrix from DLP & Insider Threat attributes...")
        df_16d = pd.DataFrame(index=df.index)

        # 0 & 1: cpu/memory utilization proxies based on file copy and printing intensity
        copy_log = df.get("file_copy_velocity_log", pd.Series(0.0, index=df.index)).astype(float)
        print_score = df.get("print_hoarding_score", pd.Series(0.0, index=df.index)).astype(float)
        df_16d["cpu_utilization"] = np.clip(copy_log / 6.0, 0.0, 1.0)
        df_16d["memory_utilization"] = print_score

        # 2 & 3: process spawn & socket creation proxies from downloads and email activity
        dl_log = df.get("download_velocity_log", pd.Series(0.0, index=df.index)).astype(float)
        email_log = df.get("email_exfiltration_log", pd.Series(0.0, index=df.index)).astype(float)
        df_16d["process_spawn_rate"] = np.clip(dl_log / 6.0, 0.0, 1.0)
        df_16d["socket_creation_rate"] = np.clip(email_log / 5.0, 0.0, 1.0)

        # 4 & 5: failed login velocity (here 0 or after hours) & file entropy score (representing sensitive access + after hours)
        after_hrs = df.get("is_after_hours", pd.Series(0.0, index=df.index)).astype(float)
        sens_flag = df.get("sensitive_access_flag", pd.Series(0.0, index=df.index)).astype(float)
        df_16d["failed_login_velocity"] = after_hrs * 0.5
        df_16d["file_entropy_score"] = np.clip(sens_flag * 0.6 + after_hrs * 0.4, 0.0, 1.0)

        # 6 & 7: network bytes in / out proxies from downloads vs file copy/usb
        df_16d["network_bytes_in"] = np.clip(dl_log / 6.0, 0.0, 1.0)
        df_16d["network_bytes_out"] = np.clip((df.get("usb_exfiltration_velocity", pd.Series(0.0, index=df.index)).astype(float) + np.clip(email_log / 5.0, 0.0, 1.0)) / 2.0, 0.0, 1.0)

        # 8 & 9: dns query frequency & privilege escalation flag
        df_16d["dns_query_frequency"] = np.clip(email_log / 6.0, 0.0, 1.0)
        df_16d["privilege_escalation_flag"] = sens_flag

        # 10 & 11: unsigned binary exec (here USB mass storage usage) & registry mutation rate
        usb_vel = df.get("usb_exfiltration_velocity", pd.Series(0.0, index=df.index)).astype(float)
        df_16d["unsigned_binary_exec"] = (usb_vel > 0.1).astype(float)
        df_16d["registry_mutation_rate"] = np.clip(copy_log / 7.0, 0.0, 1.0)

        # 12 & 13: failed api auth rate & yara match severity proxies
        df_16d["failed_api_auth_rate"] = after_hrs * sens_flag
        
        # Label handling
        if "label" in df.columns or "Label" in df.columns:
            label_s = df.get("Label", df.get("label", pd.Series("BENIGN_ACTIVITY", index=df.index))).astype(str).str.upper().str.strip()
            is_threat = ((label_s != "BENIGN") & (label_s != "BENIGN_ACTIVITY") & (label_s != "NORMAL") & (label_s != "0")).astype(float)
        else:
            # Heuristic classification for unlabeled DLP logs: High composite exfil risk or USB + Sensitive after hours
            comp_risk = df.get("composite_exfiltration_risk", pd.Series(0.0, index=df.index)).astype(float)
            is_threat = ((comp_risk >= 0.60) | ((usb_vel > 0.2) & (sens_flag == 1.0) & (after_hrs == 1.0))).astype(float)
            label_s = is_threat.apply(lambda x: "INSIDER_EXFILTRATION" if x == 1.0 else "BENIGN_ACTIVITY")

        df_16d["yara_match_severity"] = is_threat * 0.85
        df_16d["mitre_ttp_weight"] = is_threat * 0.95
        df_16d["offline_buffer_backlog"] = 0.0

        # Preserve class label
        df_16d["label"] = label_s.apply(lambda x: "BENIGN_ACTIVITY" if x in ["BENIGN", "NORMAL", "0"] else x)
        return df_16d

    def execute_pipeline(self, df_input: Optional[pd.DataFrame] = None) -> Dict[str, Any]:
        """Runs the complete 7-column DLP/Insider cleaning, temporal extraction, normalization, and splitting."""
        logger.info("=== STARTING DLP & INSIDER THREAT PREPROCESSING PIPELINE ===")
        df = df_input if df_input is not None else self.load_raw_dataset()
        if df.empty:
            logger.warning("No data available for DLP & Insider Threat dataset. Skipping pipeline.")
            return {"status": "SKIPPED", "reason": "No input files found in /datasets/AEGIS_DLP"}

        # Step 1: Clean column headers and drop duplicates
        df_clean = self.cleaner.clean_dataset(df)

        # Step 2: Extract domain features across the 7 columns
        df_feat = self.engineer_dlp_and_insider_features(df_clean)

        # Step 3: Identify numeric continuous columns
        num_cols = [c for c in df_feat.columns if c not in ["label", "login_time"] and pd.api.types.is_numeric_dtype(df_feat[c])]

        # Step 4: Missing value imputation
        df_imputed = self.missing_handler.fit_transform(df_feat, continuous_cols=num_cols, categorical_cols=[])

        # Step 5: Engineer AEGIS 16-D Feature Vector
        df_16d = self.engineer_aegis_16d_features(df_imputed)

        # Step 6: Normalize continuous features
        vec_cols = [c for c in df_16d.columns if c != "label"]
        df_normalized = self.normalizer.fit_transform(df_16d, continuous_cols=vec_cols)

        # Step 7: Stratified Split
        split_report = self.splitter.split_and_save(
            df=df_normalized, target_col="label", output_dir=self.output_dir, dataset_name="AEGIS_DLP_Insider"
        )
        logger.info("=== DLP & INSIDER THREAT PREPROCESSING PIPELINE COMPLETED SUCCESSFULLY ===")
        return split_report
