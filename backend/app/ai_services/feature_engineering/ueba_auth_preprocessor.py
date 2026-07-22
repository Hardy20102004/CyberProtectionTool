"""
AEGIS AI — UEBA, Authentication & Fraud Dataset Preprocessor Engine
Processes the 13-column Enterprise Authentication & User Behavior Analytics (UEBA) telemetry schema:
[`Login Time`, `Country`, `City`, `Browser`, `Operating System`, `Device ID`, `IP Address`,
 `Session Length`, `Failed Logins`, `VPN`, `Proxy`, `Tor`, `Label`].

Performs temporal feature extraction (`login_time_hour`, `is_after_hours`), anonymizer risk scoring (`VPN`, `Proxy`, `Tor`),
location & device anomaly evaluation, continuous normalization (`Session Length`, `Failed Logins`),
categorical encoding (`Browser`, `Operating System`), mapping to the AEGIS 16-Dimensional Feature Vector matrix,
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

logger = logging.getLogger("aegis.ai.preprocessing.ueba_auth")
if not logger.handlers:
    handler = logging.StreamHandler()
    formatter = logging.Formatter("[%(asctime)s] [%(levelname)s] [UEBA-Auth] %(message)s")
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)


class UEBAAuthPreprocessor:
    """
    Dedicated Preprocessor for Enterprise UEBA & Fraud Authentication Telemetry (13 Columns).
    Folder Structure Target: /datasets/AEGIS_UEBA/ or /datasets/Auth/ (containing CSV/Parquet login logs).
    """
    def __init__(self, raw_data_dir: Union[str, Path] = "/datasets/AEGIS_UEBA", output_dir: Union[str, Path] = "/datasets/processed/AEGIS_UEBA"):
        self.raw_data_dir = Path(raw_data_dir)
        self.output_dir = Path(output_dir)
        self.cleaner = DataCleaner(clip_outliers=True, quantile_lower=0.0005, quantile_upper=0.9995)
        self.missing_handler = MissingValueHandler(strategy="median", categorical_strategy="mode")
        self.normalizer = DataNormalizer(method="minmax", log_transform_cols=["session_length"])
        self.splitter = DatasetSplitter(train_ratio=0.70, val_ratio=0.15, test_ratio=0.15)
        
        # High risk indicators and browser taxonomies
        self.high_risk_countries = {"RU", "KP", "IR", "CN", "BY", "SY", "VE", "RUSSIA", "NORTH KOREA", "IRAN", "CHINA"}
        self.suspicious_browsers = {"headless", "selenium", "puppeteer", "curl", "python-requests", "torbrowser", "phantomjs", "unknown"}

    def load_raw_dataset(self) -> pd.DataFrame:
        """Discovers and loads 13-column authentication records from /datasets/AEGIS_UEBA/."""
        if not self.raw_data_dir.exists():
            logger.warning(f"Raw directory '{self.raw_data_dir}' does not exist on disk yet.")
            return pd.DataFrame()

        files = list(self.raw_data_dir.glob("*.csv")) + list(self.raw_data_dir.glob("*.parquet")) + list(self.raw_data_dir.glob("*.json"))
        if not files:
            logger.warning(f"No CSV, Parquet, or JSON files found inside {self.raw_data_dir}")
            return pd.DataFrame()

        logger.info(f"Discovered {len(files)} UEBA Authentication files. Loading...")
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
        logger.info(f"Concatenated raw UEBA Authentication shape: {full_df.shape}")
        return full_df

    def engineer_auth_and_fraud_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Processes the exact 13 columns into domain-specific fraud indicators and temporal features:
        `login_time_hour`, `is_after_hours`, `geo_risk_score`, `anonymizer_risk_score`,
        `is_suspicious_browser`, `failed_login_velocity`, and `session_length_log`.
        """
        logger.info("Extracting temporal, geolocation, anonymizer, and behavior features from 13-column schema...")
        df_feat = df.copy()

        # Ensure sanitized column names exist
        def get_col(candidates: List[str]) -> pd.Series:
            for c in candidates:
                if c in df_feat.columns:
                    return df_feat[c]
                # Check sanitized lower case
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
                # After hours between 22:00 and 06:00
                df_feat["is_after_hours"] = ((df_feat["login_time_hour"] >= 22.0) | (df_feat["login_time_hour"] <= 6.0)).astype(float)
            except Exception as e:
                logger.warning(f"Failed parsing Login Time timestamp ({e}). Defaulting to standard working hours.")
                df_feat["login_time_hour"] = 12.0
                df_feat["is_after_hours"] = 0.0
        else:
            df_feat["login_time_hour"] = 12.0
            df_feat["is_after_hours"] = 0.0

        # 2. Geolocation Risk from `Country` & `City`
        country_s = get_col(["Country", "country"]).astype(str).str.strip().str.upper()
        df_feat["geo_risk_score"] = country_s.apply(lambda c: 1.0 if c in self.high_risk_countries else (0.3 if c == "UNKNOWN" else 0.0))

        # 3. Anonymizer Risk from `VPN`, `Proxy`, `Tor`
        def to_bool_num(s: pd.Series) -> pd.Series:
            if s.empty:
                return pd.Series(0.0, index=df_feat.index)
            s_clean = s.astype(str).str.lower().str.strip()
            return ((s_clean == "true") | (s_clean == "1") | (s_clean == "yes") | (s_clean == "y")).astype(float)

        vpn_val = to_bool_num(get_col(["VPN", "vpn"]))
        proxy_val = to_bool_num(get_col(["Proxy", "proxy"]))
        tor_val = to_bool_num(get_col(["Tor", "tor"]))

        df_feat["vpn_flag"] = vpn_val
        df_feat["proxy_flag"] = proxy_val
        df_feat["tor_flag"] = tor_val
        # Weighted anonymizer risk (Tor has highest risk weight 1.0, Proxy 0.7, VPN 0.4)
        df_feat["anonymizer_risk_score"] = np.clip(tor_val * 1.0 + proxy_val * 0.7 + vpn_val * 0.4, 0.0, 1.0)

        # 4. Browser & Operating System characteristics
        browser_s = get_col(["Browser", "browser"]).astype(str).str.lower()
        df_feat["is_suspicious_browser"] = browser_s.apply(lambda b: 1.0 if any(sb in b for sb in self.suspicious_browsers) else 0.0)

        os_s = get_col(["Operating System", "operating_system", "os"]).astype(str).str.lower()
        df_feat["is_kali_or_linux_tool"] = os_s.apply(lambda o: 1.0 if ("kali" in o or "parrot" in o or "blackarch" in o) else 0.0)

        # 5. Continuous behavioral metrics (`Session Length` & `Failed Logins`)
        session_len = get_col(["Session Length", "session_length", "duration"]).astype(float).fillna(0.0)
        df_feat["session_length"] = np.maximum(session_len, 0.0)
        df_feat["session_length_log"] = np.log10(df_feat["session_length"] + 1.0)

        failed_logins = get_col(["Failed Logins", "failed_logins", "failed_attempts"]).astype(float).fillna(0.0)
        df_feat["failed_login_velocity"] = np.clip(failed_logins / 10.0, 0.0, 1.0)

        # 6. Device ID frequency / velocity (if batch allows, calculate unique counts)
        device_id_s = get_col(["Device ID", "device_id"]).astype(str)
        if not device_id_s.empty and len(device_id_s) > 1:
            device_counts = device_id_s.value_counts()
            df_feat["device_velocity_score"] = device_id_s.map(lambda d: np.clip(1.0 / (device_counts.get(d, 1) + 1.0), 0.0, 1.0))
        else:
            df_feat["device_velocity_score"] = 0.5

        return df_feat

    def engineer_aegis_16d_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Maps the 13-column UEBA authentication attributes into the standardized AEGIS 16-D Feature Vector:
        [cpu_utilization, memory_utilization, process_spawn_rate, socket_creation_rate,
         failed_login_velocity, file_entropy_score, network_bytes_in, network_bytes_out,
         dns_query_frequency, privilege_escalation, unsigned_binary_exec, registry_mutation_rate,
         failed_api_auth_rate, yara_match_severity, mitre_ttp_weight, offline_buffer_backlog]
        """
        logger.info("Synthesizing AEGIS 16-D Feature Vector matrix from UEBA/Auth attributes...")
        df_16d = pd.DataFrame(index=df.index)

        # 0 & 1: cpu/memory utilization proxies based on session length and browser complexity
        sess_log = df.get("session_length_log", pd.Series(0.0, index=df.index)).astype(float)
        df_16d["cpu_utilization"] = np.clip(sess_log / 5.0, 0.0, 1.0)
        df_16d["memory_utilization"] = df.get("is_suspicious_browser", pd.Series(0.0, index=df.index)).astype(float)

        # 2 & 3: process spawn & socket creation proxies from anonymizer usage (Tor/Proxy hops)
        df_16d["process_spawn_rate"] = df.get("is_kali_or_linux_tool", pd.Series(0.0, index=df.index)).astype(float)
        df_16d["socket_creation_rate"] = df.get("anonymizer_risk_score", pd.Series(0.0, index=df.index)).astype(float)

        # 4 & 5: failed login velocity & file entropy score (here representing geo/time anomaly entropy)
        df_16d["failed_login_velocity"] = df.get("failed_login_velocity", pd.Series(0.0, index=df.index)).astype(float)
        
        after_hrs = df.get("is_after_hours", pd.Series(0.0, index=df.index)).astype(float)
        geo_risk = df.get("geo_risk_score", pd.Series(0.0, index=df.index)).astype(float)
        df_16d["file_entropy_score"] = np.clip((after_hrs * 0.4 + geo_risk * 0.6), 0.0, 1.0)

        # 6 & 7: network bytes in / out proxies from session length density
        df_16d["network_bytes_in"] = np.clip(sess_log / 6.0, 0.0, 1.0)
        df_16d["network_bytes_out"] = np.clip(sess_log / 7.0, 0.0, 1.0)

        # 8 & 9: dns query frequency & privilege escalation flag
        df_16d["dns_query_frequency"] = df.get("proxy_flag", pd.Series(0.0, index=df.index)).astype(float)
        df_16d["privilege_escalation_flag"] = (df.get("failed_login_velocity", pd.Series(0.0, index=df.index)).astype(float) >= 0.5).astype(float)

        # 10 & 11: unsigned binary exec & registry mutation rate proxies
        df_16d["unsigned_binary_exec"] = df.get("tor_flag", pd.Series(0.0, index=df.index)).astype(float)
        df_16d["registry_mutation_rate"] = df.get("device_velocity_score", pd.Series(0.0, index=df.index)).astype(float)

        # 12 & 13: failed api auth rate & yara match severity proxies
        df_16d["failed_api_auth_rate"] = df_16d["failed_login_velocity"]
        
        # Label resolution
        label_s = df.get("Label", df.get("label", pd.Series("BENIGN", index=df.index))).astype(str).str.upper().str.strip()
        is_threat = ((label_s != "BENIGN") & (label_s != "NORMAL") & (label_s != "0") & (label_s != "LEGITIMATE")).astype(float)

        df_16d["yara_match_severity"] = is_threat * 0.80
        df_16d["mitre_ttp_weight"] = is_threat * 0.90
        df_16d["offline_buffer_backlog"] = pd.Series(0.0, index=df.index)

        # Preserve target class label
        df_16d["label"] = label_s.apply(lambda x: "BENIGN_LOGIN" if x in ["BENIGN", "NORMAL", "0", "LEGITIMATE"] else x)
        return df_16d

    def execute_pipeline(self, df_input: Optional[pd.DataFrame] = None) -> Dict[str, Any]:
        """Runs the complete 13-column UEBA/Auth cleaning, temporal extraction, normalization, and splitting."""
        logger.info("=== STARTING UEBA/AUTHENTICATION PREPROCESSING PIPELINE ===")
        df = df_input if df_input is not None else self.load_raw_dataset()
        if df.empty:
            logger.warning("No data available for UEBA/Auth dataset. Skipping pipeline.")
            return {"status": "SKIPPED", "reason": "No input files found in /datasets/AEGIS_UEBA"}

        # Step 1: Clean column headers and drop duplicates
        df_clean = self.cleaner.clean_dataset(df)

        # Step 2: Extract domain features across the 13 columns
        df_feat = self.engineer_auth_and_fraud_features(df_clean)

        # Step 3: Identify numeric continuous columns
        num_cols = [c for c in df_feat.columns if c not in ["label", "country", "city", "browser", "operating_system", "device_id", "ip_address", "login_time"] and pd.api.types.is_numeric_dtype(df_feat[c])]

        # Step 4: Missing value imputation
        df_imputed = self.missing_handler.fit_transform(df_feat, continuous_cols=num_cols, categorical_cols=["browser", "operating_system"])

        # Step 5: Engineer AEGIS 16-D Feature Vector
        df_16d = self.engineer_aegis_16d_features(df_imputed)

        # Step 6: Normalize continuous features
        vec_cols = [c for c in df_16d.columns if c != "label"]
        df_normalized = self.normalizer.fit_transform(df_16d, continuous_cols=vec_cols)

        # Step 7: Stratified Split
        split_report = self.splitter.split_and_save(
            df=df_normalized, target_col="label", output_dir=self.output_dir, dataset_name="AEGIS_UEBA_Auth"
        )
        logger.info("=== UEBA/AUTHENTICATION PREPROCESSING PIPELINE COMPLETED SUCCESSFULLY ===")
        return split_report
