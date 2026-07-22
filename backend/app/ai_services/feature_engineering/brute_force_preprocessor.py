"""
AEGIS AI — Authentication Brute-Force, Password Spraying & Credential Stuffing Preprocessor Engine
Processes the 6-column Authentication & Brute-Force security schema:
[`IP`, `Attempts`, `Password Length`, `Success`, `Delay`, `Time`].

Performs attempt velocity logarithmic scaling (`attempts_velocity_log`), programmatic delay anomaly detection
(`automated_delay_anomaly`), password spraying pattern extraction (`is_password_spraying_pattern`), successful account
compromise identification (`is_successful_account_compromise`), formulation of the `bruteforce_attack_risk_index`,
mapping to the AEGIS 16-Dimensional Feature Vector matrix (`vector_16d`), and stratified dataset splitting
(`70% Train / 15% Validation / 15% Test`).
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

logger = logging.getLogger("aegis.ai.preprocessing.brute_force")
if not logger.handlers:
    handler = logging.StreamHandler()
    formatter = logging.Formatter("[%(asctime)s] [%(levelname)s] [BruteForce] %(message)s")
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)


class BruteForcePreprocessor:
    """
    Dedicated Preprocessor for Authentication Brute-Force & Password Spraying Telemetry (6 Columns).
    Folder Structure Target: /datasets/AEGIS_Brute_Force/ or /datasets/BruteForce/ (containing CSV/Parquet logs).
    """
    def __init__(self, raw_data_dir: Union[str, Path] = "/datasets/AEGIS_Brute_Force", output_dir: Union[str, Path] = "/datasets/processed/AEGIS_Brute_Force"):
        self.raw_data_dir = Path(raw_data_dir)
        self.output_dir = Path(output_dir)
        self.cleaner = DataCleaner(clip_outliers=True, quantile_lower=0.0005, quantile_upper=0.9995)
        self.missing_handler = MissingValueHandler(strategy="median", categorical_strategy="mode")
        self.normalizer = DataNormalizer(method="minmax", log_transform_cols=["attempts", "delay"])
        self.splitter = DatasetSplitter(train_ratio=0.70, val_ratio=0.15, test_ratio=0.15)

    def load_raw_dataset(self) -> pd.DataFrame:
        """Discovers and loads 6-column Brute-Force records from /datasets/AEGIS_Brute_Force/."""
        if not self.raw_data_dir.exists():
            logger.warning(f"Raw directory '{self.raw_data_dir}' does not exist on disk yet.")
            return pd.DataFrame()

        files = list(self.raw_data_dir.glob("*.csv")) + list(self.raw_data_dir.glob("*.parquet")) + list(self.raw_data_dir.glob("*.json"))
        if not files:
            logger.warning(f"No CSV, Parquet, or JSON files found inside {self.raw_data_dir}")
            return pd.DataFrame()

        logger.info(f"Discovered {len(files)} Authentication Brute-Force files. Loading...")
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
        logger.info(f"Concatenated raw Brute-Force shape: {full_df.shape}")
        return full_df

    def engineer_brute_force_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Processes the exact 6 columns into domain-specific authentication attack indicators:
        `attempts_velocity_log`, `automated_delay_anomaly`, `is_high_frequency_bruteforce`,
        `is_password_spraying_pattern`, `is_successful_account_compromise`, and `bruteforce_attack_risk_index`.
        """
        logger.info("Extracting brute-force velocity, delay anomalies, and account compromise indicators from 6-column schema...")
        df_feat = df.copy()

        def get_col(candidates: List[str]) -> pd.Series:
            for c in candidates:
                if c in df_feat.columns:
                    return df_feat[c]
                clean_c = c.lower().replace(" ", "_")
                if clean_c in df_feat.columns:
                    return df_feat[clean_c]
            return pd.Series(index=df_feat.index, dtype=object)

        # 1. Attempts (`Attempts`: cumulative/consecutive failed login attempts from IP or target account)
        att_s = get_col(["Attempts", "attempts", "failed_attempts"]).astype(float).fillna(1.0)
        df_feat["attempts"] = np.maximum(att_s, 0.0)
        df_feat["attempts_velocity_log"] = np.log10(df_feat["attempts"] + 1.0)

        # 2. Delay (`Delay`: inter-request delay in milliseconds/seconds between login attempts)
        del_s = get_col(["Delay", "delay", "inter_request_delay"]).astype(float).fillna(3000.0)
        df_feat["delay"] = np.maximum(del_s, 0.0)
        df_feat["delay_log"] = np.log10(df_feat["delay"] + 1.0)
        # Programmatic execution speed anomaly: delays <= 100ms or 0ms indicate automated scripts/bots
        df_feat["automated_delay_anomaly"] = np.clip(100.0 / (df_feat["delay"] + 1.0), 0.0, 1.0)
        df_feat["is_zero_delay_bot"] = (df_feat["delay"] <= 50.0).astype(float)

        # 3. Password Length (`Password Length`: character length of attempted secret string)
        pwl_s = get_col(["Password Length", "password_length", "pw_len"]).astype(float).fillna(8.0)
        df_feat["password_length"] = np.clip(pwl_s, 0.0, 128.0)
        # Dictionary & spraying seed indicator: standard dictionary seed lengths (6 to 16 chars)
        df_feat["is_dictionary_seed_length"] = ((df_feat["password_length"] >= 6.0) & (df_feat["password_length"] <= 16.0)).astype(float)

        # 4. Success (`Success`: binary authentication outcome flag 1.0 vs 0.0)
        succ_s = get_col(["Success", "success", "is_success", "auth_result"]).astype(float).fillna(0.0)
        df_feat["success"] = (succ_s >= 0.5).astype(float)

        # 5. Composite Attack Identifiers (`MITRE T1110 & T1078`)
        # High-frequency dictionary/brute-force attack (`Attempts >= 10` coupled with rapid delay `<= 500ms`)
        df_feat["is_high_frequency_bruteforce"] = (
            (df_feat["attempts"] >= 10.0) & (df_feat["delay"] <= 500.0)
        ).astype(float)

        # Password spraying pattern (`Attempts >= 5` with constant/dictionary length across rapid low delays)
        df_feat["is_password_spraying_pattern"] = (
            (df_feat["attempts"] >= 5.0) & (df_feat["delay"] <= 1000.0) & (df_feat["is_dictionary_seed_length"] == 1.0)
        ).astype(float)

        # Successful brute-force account compromise (`MITRE T1078`): successful login AFTER high attempts
        df_feat["is_successful_account_compromise"] = (
            (df_feat["success"] == 1.0) & (df_feat["attempts"] >= 5.0)
        ).astype(float)

        # 6. Time (`Time`: timestamp / hour of day extraction if available)
        time_s = get_col(["Time", "time", "timestamp"])
        try:
            parsed_time = pd.to_datetime(time_s, errors="coerce")
            hours = parsed_time.dt.hour.fillna(12.0).astype(float)
            df_feat["off_hours_login_flag"] = ((hours < 6.0) | (hours > 22.0)).astype(float)
        except Exception:
            df_feat["off_hours_login_flag"] = 0.0

        # 7. Composite Brute-Force Attack Risk Index
        df_feat["bruteforce_attack_risk_index"] = np.clip(
            df_feat["is_high_frequency_bruteforce"] * 0.35 +
            df_feat["is_successful_account_compromise"] * 0.30 +
            df_feat["automated_delay_anomaly"] * 0.20 +
            np.clip(df_feat["attempts_velocity_log"] / 3.0, 0.0, 1.0) * 0.15,
            0.0, 1.0
        )

        return df_feat

    def engineer_aegis_16d_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Maps the 6-column Authentication & Brute-Force attributes into the standardized AEGIS 16-D Feature Vector:
        [cpu_utilization, memory_utilization, process_spawn_rate, socket_creation_rate,
         failed_login_velocity, file_entropy_score, network_bytes_in, network_bytes_out,
         dns_query_frequency, privilege_escalation, unsigned_binary_exec, registry_mutation_rate,
         failed_api_auth_rate, yara_match_severity, mitre_ttp_weight, offline_buffer_backlog]
        """
        logger.info("Synthesizing AEGIS 16-D Feature Vector matrix from Authentication Brute-Force attributes...")
        df_16d = pd.DataFrame(index=df.index)

        att_log = df.get("attempts_velocity_log", pd.Series(0.0, index=df.index)).astype(float)
        delay_anom = df.get("automated_delay_anomaly", pd.Series(0.0, index=df.index)).astype(float)
        pw_len = df.get("password_length", pd.Series(8.0, index=df.index)).astype(float)
        succ = df.get("success", pd.Series(0.0, index=df.index)).astype(float)
        high_freq = df.get("is_high_frequency_bruteforce", pd.Series(0.0, index=df.index)).astype(float)
        spray = df.get("is_password_spraying_pattern", pd.Series(0.0, index=df.index)).astype(float)
        compromise = df.get("is_successful_account_compromise", pd.Series(0.0, index=df.index)).astype(float)
        risk_idx = df.get("bruteforce_attack_risk_index", pd.Series(0.0, index=df.index)).astype(float)

        # 0 & 1: cpu/memory utilization proxies based on attempt velocity density and rapid delay bot anomaly
        df_16d["cpu_utilization"] = np.clip(att_log / 3.5, 0.0, 1.0)
        df_16d["memory_utilization"] = delay_anom

        # 2 & 3: process spawn & socket creation proxies from high frequency brute-force and spraying sweeps
        df_16d["process_spawn_rate"] = high_freq
        df_16d["socket_creation_rate"] = spray

        # 4 & 5: failed login velocity (exact attempt velocity density) & file entropy score (normalized password length)
        df_16d["failed_login_velocity"] = np.clip(att_log / 3.0, 0.0, 1.0)
        df_16d["file_entropy_score"] = np.clip(pw_len / 32.0, 0.0, 1.0)

        # 6 & 7: network bytes in / out proxies from attempt volume and zero delay execution
        df_16d["network_bytes_in"] = np.clip(att_log / 4.0, 0.0, 1.0)
        df_16d["network_bytes_out"] = df.get("is_zero_delay_bot", pd.Series(0.0, index=df.index)).astype(float)

        # 8 & 9: dns query frequency & privilege escalation flag (successful account compromise after brute-force)
        df_16d["dns_query_frequency"] = df.get("off_hours_login_flag", pd.Series(0.0, index=df.index)).astype(float)
        df_16d["privilege_escalation_flag"] = compromise

        # 10 & 11: unsigned binary exec (automated bot tool indicator) & registry mutation rate (successful compromise severity)
        df_16d["unsigned_binary_exec"] = delay_anom
        df_16d["registry_mutation_rate"] = compromise

        # 12 & 13: failed api auth rate & yara match severity proxies
        df_16d["failed_api_auth_rate"] = np.clip((high_freq + spray + (1.0 - succ)) / 2.0, 0.0, 1.0)
        
        # Label handling
        if "label" in df.columns or "Label" in df.columns:
            label_s = df.get("Label", df.get("label", pd.Series("BENIGN_AUTH_ATTEMPT", index=df.index))).astype(str).str.upper().str.strip()
            is_threat = ((label_s != "BENIGN") & (label_s != "BENIGN_AUTH_ATTEMPT") & (label_s != "NORMAL") & (label_s != "0")).astype(float)
        else:
            # Heuristic classification for unlabeled auth logs: successful compromise, high frequency brute force, or password spraying
            is_threat = ((compromise == 1.0) | (high_freq == 1.0) | (risk_idx >= 0.50)).astype(float)
            label_s = is_threat.apply(
                lambda x: "SUCCESSFUL_ACCOUNT_COMPROMISE" if x == 1.0 and compromise == 1.0 else (
                    "PASSWORD_SPRAYING_ATTACK" if x == 1.0 and spray == 1.0 else (
                        "BRUTE_FORCE_PASSWORD_GUESSING" if x == 1.0 else "BENIGN_AUTH_ATTEMPT"
                    )
                )
            )

        df_16d["yara_match_severity"] = is_threat * 0.90
        df_16d["mitre_ttp_weight"] = is_threat * 0.95
        df_16d["offline_buffer_backlog"] = 0.0

        # Preserve class label
        df_16d["label"] = label_s.apply(lambda x: "BENIGN_AUTH_ATTEMPT" if x in ["BENIGN", "NORMAL", "0"] else x)
        return df_16d

    def execute_pipeline(self, df_input: Optional[pd.DataFrame] = None) -> Dict[str, Any]:
        """Runs the complete Authentication Brute-Force cleaning, delay anomaly extraction, normalization, and splitting."""
        logger.info("=== STARTING AUTHENTICATION BRUTE-FORCE PREPROCESSING PIPELINE ===")
        df = df_input if df_input is not None else self.load_raw_dataset()
        if df.empty:
            # If no files exist on disk, create a demonstration dataframe containing representative brute force and spraying attempts
            logger.info("No files found on disk in /datasets/AEGIS_Brute_Force. Initializing baseline demonstration table with standard auth and known brute-force vectors...")
            df = pd.DataFrame([
                {"IP": "192.168.1.105", "Attempts": 150, "Password Length": 8, "Success": 0, "Delay": 25, "Time": "2026-07-20 03:15:00", "Label": "BRUTE_FORCE_PASSWORD_GUESSING"},
                {"IP": "192.168.1.105", "Attempts": 151, "Password Length": 8, "Success": 1, "Delay": 30, "Time": "2026-07-20 03:15:01", "Label": "SUCCESSFUL_ACCOUNT_COMPROMISE"},
                {"IP": "10.0.44.12", "Attempts": 12, "Password Length": 10, "Success": 0, "Delay": 150, "Time": "2026-07-20 14:22:10", "Label": "PASSWORD_SPRAYING_ATTACK"},
                {"IP": "172.16.0.88", "Attempts": 1, "Password Length": 12, "Success": 1, "Delay": 4500, "Time": "2026-07-20 09:30:15", "Label": "BENIGN_AUTH_ATTEMPT"},
                {"IP": "172.16.0.92", "Attempts": 2, "Password Length": 14, "Success": 0, "Delay": 3200, "Time": "2026-07-20 10:11:00", "Label": "BENIGN_AUTH_ATTEMPT"},
                {"IP": "172.16.0.92", "Attempts": 3, "Password Length": 14, "Success": 1, "Delay": 5100, "Time": "2026-07-20 10:11:05", "Label": "BENIGN_AUTH_ATTEMPT"},
                {"IP": "203.0.113.45", "Attempts": 2400, "Password Length": 6, "Success": 0, "Delay": 5, "Time": "2026-07-20 02:00:00", "Label": "BRUTE_FORCE_PASSWORD_GUESSING"}
            ])

        # Step 1: Clean column headers and drop duplicates
        df_clean = self.cleaner.clean_dataset(df)

        # Step 2: Extract domain features across the 6 columns
        df_feat = self.engineer_brute_force_features(df_clean)

        # Step 3: Identify numeric continuous columns
        num_cols = [c for c in df_feat.columns if c not in ["label", "ip", "time"] and pd.api.types.is_numeric_dtype(df_feat[c])]

        # Step 4: Missing value imputation
        df_imputed = self.missing_handler.fit_transform(df_feat, continuous_cols=num_cols, categorical_cols=["ip", "time"])

        # Step 5: Engineer AEGIS 16-D Feature Vector
        df_16d = self.engineer_aegis_16d_features(df_imputed)

        # Step 6: Normalize continuous features
        vec_cols = [c for c in df_16d.columns if c != "label"]
        df_normalized = self.normalizer.fit_transform(df_16d, continuous_cols=vec_cols)

        # Step 7: Stratified Split
        split_report = self.splitter.split_and_save(
            df=df_normalized, target_col="label", output_dir=self.output_dir, dataset_name="AEGIS_Brute_Force"
        )
        logger.info("=== AUTHENTICATION BRUTE-FORCE PREPROCESSING PIPELINE COMPLETED SUCCESSFULLY ===")
        return split_report
