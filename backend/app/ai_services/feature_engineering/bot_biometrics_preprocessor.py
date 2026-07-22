"""
AEGIS AI — Behavioral Biometrics, WAF & Bot Detection Dataset Preprocessor Engine
Processes the 7-column Behavioral Biometrics & WAF telemetry schema:
[`Mouse`, `Keyboard`, `Click Timing`, `Page Navigation`, `Request Frequency`, `Headers`, `Cookies`].

Performs human vs. robot biometric differentiation (`mouse_jitter_score`, `keystroke_regularity_index`, `click_timing_anomaly`),
HTTP header & cookie validation (`suspicious_headers_flag`, `cookie_validity_score`), request burst logarithmic scaling
(`request_rate_log`), formulation of the `bot_automation_index`, mapping to the AEGIS 16-Dimensional Feature Vector matrix (`vector_16d`),
and stratified dataset splitting (`70% Train / 15% Validation / 15% Test`).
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

logger = logging.getLogger("aegis.ai.preprocessing.bot_biometrics")
if not logger.handlers:
    handler = logging.StreamHandler()
    formatter = logging.Formatter("[%(asctime)s] [%(levelname)s] [Bot-Biometrics] %(message)s")
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)


class BotBiometricsPreprocessor:
    """
    Dedicated Preprocessor for Behavioral Biometrics, WAF & Bot Detection Telemetry (7 Columns).
    Folder Structure Target: /datasets/AEGIS_Bot_Biometrics/ or /datasets/Bot/ (containing CSV/Parquet logs).
    """
    def __init__(self, raw_data_dir: Union[str, Path] = "/datasets/AEGIS_Bot_Biometrics", output_dir: Union[str, Path] = "/datasets/processed/AEGIS_Bot_Biometrics"):
        self.raw_data_dir = Path(raw_data_dir)
        self.output_dir = Path(output_dir)
        self.cleaner = DataCleaner(clip_outliers=True, quantile_lower=0.0005, quantile_upper=0.9995)
        self.missing_handler = MissingValueHandler(strategy="median", categorical_strategy="mode")
        self.normalizer = DataNormalizer(method="minmax", log_transform_cols=["request_frequency", "page_navigation", "mouse", "keyboard", "click_timing"])
        self.splitter = DatasetSplitter(train_ratio=0.70, val_ratio=0.15, test_ratio=0.15)

        self.suspicious_user_agents = {"curl", "python-requests", "scrapy", "selenium", "puppeteer", "phantomjs", "wget", "go-http-client", "java", "ruby", "axios", "bot", "spider", "crawler"}

    def load_raw_dataset(self) -> pd.DataFrame:
        """Discovers and loads 7-column Bot Biometrics & WAF records from /datasets/AEGIS_Bot_Biometrics/."""
        if not self.raw_data_dir.exists():
            logger.warning(f"Raw directory '{self.raw_data_dir}' does not exist on disk yet.")
            return pd.DataFrame()

        files = list(self.raw_data_dir.glob("*.csv")) + list(self.raw_data_dir.glob("*.parquet")) + list(self.raw_data_dir.glob("*.json"))
        if not files:
            logger.warning(f"No CSV, Parquet, or JSON files found inside {self.raw_data_dir}")
            return pd.DataFrame()

        logger.info(f"Discovered {len(files)} Bot Biometrics & WAF files. Loading...")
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
        logger.info(f"Concatenated raw Bot Biometrics shape: {full_df.shape}")
        return full_df

    def engineer_bot_and_biometric_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Processes the exact 7 columns into domain-specific bot automation and biometric indicators:
        `mouse_jitter_score`, `keystroke_regularity_index`, `click_timing_anomaly`, `navigation_velocity`,
        `request_rate_log`, `suspicious_headers_flag`, `cookie_validity_score`, and `bot_automation_index`.
        """
        logger.info("Extracting human vs robot biometrics and HTTP/WAF anomalies from 7-column schema...")
        df_feat = df.copy()

        def get_col(candidates: List[str]) -> pd.Series:
            for c in candidates:
                if c in df_feat.columns:
                    return df_feat[c]
                clean_c = c.lower().replace(" ", "_")
                if clean_c in df_feat.columns:
                    return df_feat[clean_c]
            return pd.Series(index=df_feat.index, dtype=object)

        # 1. Mouse Biometrics (`Mouse`: movement trajectory variance, jitter, or straight-line distance)
        mouse_s = get_col(["Mouse", "mouse", "mouse_movement"]).astype(float).fillna(0.0)
        df_feat["mouse"] = np.maximum(mouse_s, 0.0)
        # Bots often have 0 mouse movement or perfectly linear trajectory (low score = bot)
        df_feat["is_zero_mouse_movement"] = (df_feat["mouse"] <= 0.01).astype(float)
        df_feat["mouse_jitter_score"] = np.clip(np.log1p(df_feat["mouse"]) / 6.0, 0.0, 1.0)

        # 2. Keyboard Biometrics (`Keyboard`: keystroke flight time / latency or typing speed variance)
        kb_s = get_col(["Keyboard", "keyboard", "keystroke_latency"]).astype(float).fillna(0.0)
        df_feat["keyboard"] = np.maximum(kb_s, 0.0)
        # Bots inject payloads instantaneously (< 5ms latency across long strings)
        df_feat["is_instant_payload_injection"] = (df_feat["keyboard"] <= 5.0).astype(float)
        df_feat["keystroke_regularity_index"] = np.clip(df_feat["keyboard"] / 200.0, 0.0, 1.0)

        # 3. Click Timing (`Click Timing`: dwell time or inter-click intervals in ms)
        click_s = get_col(["Click Timing", "click_timing", "click_dwell_ms"]).astype(float).fillna(0.0)
        df_feat["click_timing"] = np.maximum(click_s, 0.0)
        # Programmatic DOM click events exhibit super-fast dwell (< 15ms or exactly 0ms)
        df_feat["click_timing_anomaly"] = (df_feat["click_timing"] <= 15.0).astype(float)

        # 4. Page Navigation (`Page Navigation`: pages traversed per session or traversal speed)
        nav_s = get_col(["Page Navigation", "page_navigation", "pages_visited"]).astype(float).fillna(0.0)
        df_feat["page_navigation"] = np.maximum(nav_s, 0.0)
        df_feat["navigation_velocity"] = np.clip(np.log1p(df_feat["page_navigation"]) / 5.0, 0.0, 1.0)

        # 5. Request Frequency (`Request Frequency`: HTTP requests per second/minute)
        req_s = get_col(["Request Frequency", "request_frequency", "request_rate"]).astype(float).fillna(0.0)
        df_feat["request_frequency"] = np.maximum(req_s, 0.0)
        df_feat["request_rate_log"] = np.log10(df_feat["request_frequency"] + 1.0)
        # High frequency burst (> 20 req/sec) indicates scraper/DDoS
        df_feat["is_high_request_burst"] = (df_feat["request_frequency"] >= 20.0).astype(float)

        # 6. Headers (`Headers`: User-Agent, Accept-Language, client hints)
        headers_s = get_col(["Headers", "headers", "user_agent"]).astype(str).str.lower()
        df_feat["suspicious_headers_flag"] = headers_s.apply(
            lambda h: 1.0 if (not h or h == "missing" or any(sua in h for sua in self.suspicious_user_agents)) else 0.0
        )
        # Shannon entropy of header string to catch randomized fuzzing strings
        def calc_entropy(s: str) -> float:
            if not s or len(s) < 3:
                return 0.0
            prob = [float(s.count(c)) / len(s) for c in dict.fromkeys(list(s))]
            return -sum([p * math.log(p) / math.log(2.0) for p in prob if p > 0])
        df_feat["header_entropy"] = np.clip(headers_s.apply(calc_entropy) / 6.0, 0.0, 1.0)

        # 7. Cookies (`Cookies`: session cookies, behavioral tokens, or cookie status)
        cookies_s = get_col(["Cookies", "cookies", "session_cookie"]).astype(str).str.lower().str.strip()
        # Bots frequently present zero cookies on stateful endpoints or static forged strings
        df_feat["is_missing_or_invalid_cookie"] = cookies_s.apply(
            lambda c: 1.0 if (not c or c in ["missing", "none", "0", "false", "null", ""] or len(c) < 5) else 0.0
        )
        df_feat["cookie_validity_score"] = 1.0 - df_feat["is_missing_or_invalid_cookie"]

        # 8. Bot Automation Risk Index (Composite Formula)
        df_feat["bot_automation_index"] = np.clip(
            df_feat["is_zero_mouse_movement"] * 0.30 +
            df_feat["is_instant_payload_injection"] * 0.25 +
            np.clip(df_feat["request_rate_log"] / 3.0, 0.0, 1.0) * 0.20 +
            df_feat["suspicious_headers_flag"] * 0.15 +
            df_feat["is_missing_or_invalid_cookie"] * 0.10,
            0.0, 1.0
        )

        return df_feat

    def engineer_aegis_16d_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Maps the 7-column Bot Biometrics & WAF attributes into the standardized AEGIS 16-D Feature Vector:
        [cpu_utilization, memory_utilization, process_spawn_rate, socket_creation_rate,
         failed_login_velocity, file_entropy_score, network_bytes_in, network_bytes_out,
         dns_query_frequency, privilege_escalation, unsigned_binary_exec, registry_mutation_rate,
         failed_api_auth_rate, yara_match_severity, mitre_ttp_weight, offline_buffer_backlog]
        """
        logger.info("Synthesizing AEGIS 16-D Feature Vector matrix from Bot Biometrics & WAF attributes...")
        df_16d = pd.DataFrame(index=df.index)

        req_log = df.get("request_rate_log", pd.Series(0.0, index=df.index)).astype(float)
        bot_idx = df.get("bot_automation_index", pd.Series(0.0, index=df.index)).astype(float)

        # 0 & 1: cpu/memory utilization proxies based on request rate burst and DOM navigation velocity
        df_16d["cpu_utilization"] = np.clip(req_log / 4.0, 0.0, 1.0)
        df_16d["memory_utilization"] = df.get("navigation_velocity", pd.Series(0.0, index=df.index)).astype(float)

        # 2 & 3: process spawn & socket creation proxies from high request burst and missing cookie state
        df_16d["process_spawn_rate"] = df.get("is_high_request_burst", pd.Series(0.0, index=df.index)).astype(float)
        df_16d["socket_creation_rate"] = df.get("is_missing_or_invalid_cookie", pd.Series(0.0, index=df.index)).astype(float)

        # 4 & 5: failed login velocity (here instant payload injection) & file entropy score (header entropy)
        df_16d["failed_login_velocity"] = df.get("is_instant_payload_injection", pd.Series(0.0, index=df.index)).astype(float)
        df_16d["file_entropy_score"] = df.get("header_entropy", pd.Series(0.0, index=df.index)).astype(float)

        # 6 & 7: network bytes in / out proxies from request frequency density and navigation
        df_16d["network_bytes_in"] = np.clip(req_log / 4.0, 0.0, 1.0)
        df_16d["network_bytes_out"] = np.clip(req_log / 5.0, 0.0, 1.0)

        # 8 & 9: dns query frequency & privilege escalation flag
        df_16d["dns_query_frequency"] = df.get("suspicious_headers_flag", pd.Series(0.0, index=df.index)).astype(float)
        df_16d["privilege_escalation_flag"] = (bot_idx >= 0.60).astype(float)

        # 10 & 11: unsigned binary exec (here zero mouse movement / robot automation) & registry mutation rate
        df_16d["unsigned_binary_exec"] = df.get("is_zero_mouse_movement", pd.Series(0.0, index=df.index)).astype(float)
        df_16d["registry_mutation_rate"] = df.get("click_timing_anomaly", pd.Series(0.0, index=df.index)).astype(float)

        # 12 & 13: failed api auth rate & yara match severity proxies
        df_16d["failed_api_auth_rate"] = df_16d["failed_login_velocity"] * df_16d["unsigned_binary_exec"]
        
        # Label handling
        if "label" in df.columns or "Label" in df.columns:
            label_s = df.get("Label", df.get("label", pd.Series("BENIGN_HUMAN", index=df.index))).astype(str).str.upper().str.strip()
            is_threat = ((label_s != "BENIGN") & (label_s != "BENIGN_HUMAN") & (label_s != "NORMAL") & (label_s != "0")).astype(float)
        else:
            # Heuristic classification for unlabeled WAF/biometric logs: high bot automation index
            is_threat = (bot_idx >= 0.55).astype(float)
            label_s = is_threat.apply(lambda x: "AUTOMATED_BOT_SCRAPER" if x == 1.0 else "BENIGN_HUMAN")

        df_16d["yara_match_severity"] = is_threat * 0.85
        df_16d["mitre_ttp_weight"] = is_threat * 0.90
        df_16d["offline_buffer_backlog"] = 0.0

        # Preserve class label
        df_16d["label"] = label_s.apply(lambda x: "BENIGN_HUMAN" if x in ["BENIGN", "NORMAL", "0"] else x)
        return df_16d

    def execute_pipeline(self, df_input: Optional[pd.DataFrame] = None) -> Dict[str, Any]:
        """Runs the complete 7-column Bot Biometrics & WAF cleaning, biometric extraction, normalization, and splitting."""
        logger.info("=== STARTING BOT BIOMETRICS & WAF PREPROCESSING PIPELINE ===")
        df = df_input if df_input is not None else self.load_raw_dataset()
        if df.empty:
            logger.warning("No data available for Bot Biometrics & WAF dataset. Skipping pipeline.")
            return {"status": "SKIPPED", "reason": "No input files found in /datasets/AEGIS_Bot_Biometrics"}

        # Step 1: Clean column headers and drop duplicates
        df_clean = self.cleaner.clean_dataset(df)

        # Step 2: Extract domain features across the 7 columns
        df_feat = self.engineer_bot_and_biometric_features(df_clean)

        # Step 3: Identify numeric continuous columns
        num_cols = [c for c in df_feat.columns if c not in ["label", "headers", "cookies"] and pd.api.types.is_numeric_dtype(df_feat[c])]

        # Step 4: Missing value imputation
        df_imputed = self.missing_handler.fit_transform(df_feat, continuous_cols=num_cols, categorical_cols=["headers", "cookies"])

        # Step 5: Engineer AEGIS 16-D Feature Vector
        df_16d = self.engineer_aegis_16d_features(df_imputed)

        # Step 6: Normalize continuous features
        vec_cols = [c for c in df_16d.columns if c != "label"]
        df_normalized = self.normalizer.fit_transform(df_16d, continuous_cols=vec_cols)

        # Step 7: Stratified Split
        split_report = self.splitter.split_and_save(
            df=df_normalized, target_col="label", output_dir=self.output_dir, dataset_name="AEGIS_Bot_Biometrics"
        )
        logger.info("=== BOT BIOMETRICS & WAF PREPROCESSING PIPELINE COMPLETED SUCCESSFULLY ===")
        return split_report
