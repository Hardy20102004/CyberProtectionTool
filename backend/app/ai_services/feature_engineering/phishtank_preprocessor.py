"""
AEGIS AI — PhishTank Dataset Preprocessor & Feature Engineering Engine
Processes PhishTank verified phishing URL feeds and benign URL baselines.
Extracts lexical URL features (entropy, special characters, IP-in-hostname, sensitive keywords),
normalizes continuous metrics, handles missing verification dates,
and synthesizes the AEGIS 16-D Feature Vector matrix alongside URL binary tensors.
"""

import os
import re
import math
import logging
from pathlib import Path
from typing import Dict, List, Any, Optional, Union
from urllib.parse import urlparse

import numpy as np
import pandas as pd

from .base_preprocessor import DataCleaner, MissingValueHandler, DataNormalizer, DatasetSplitter

logger = logging.getLogger("aegis.ai.preprocessing.phishtank")
if not logger.handlers:
    handler = logging.StreamHandler()
    formatter = logging.Formatter("[%(asctime)s] [%(levelname)s] [PhishTank] %(message)s")
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)


class PhishTankPreprocessor:
    """
    Dedicated Preprocessor for the PhishTank URL Dataset.
    Folder Structure Target: /datasets/PhishTank/ (containing CSV/JSON feed files).
    """
    def __init__(self, raw_data_dir: Union[str, Path] = "/datasets/PhishTank", output_dir: Union[str, Path] = "/datasets/processed/PhishTank"):
        self.raw_data_dir = Path(raw_data_dir)
        self.output_dir = Path(output_dir)
        self.cleaner = DataCleaner(clip_outliers=True, quantile_lower=0.001, quantile_upper=0.999)
        self.missing_handler = MissingValueHandler(strategy="median", categorical_strategy="mode")
        self.normalizer = DataNormalizer(method="minmax", log_transform_cols=["url_length", "path_length", "num_special_chars"])
        self.splitter = DatasetSplitter(train_ratio=0.70, val_ratio=0.15, test_ratio=0.15)
        self.sensitive_keywords = {"login", "signin", "verify", "secure", "bank", "account", "update", "password", "paypal", "appleid", "microsoft", "auth", "confirm"}

    def load_raw_dataset(self) -> pd.DataFrame:
        """Discovers and loads URL records from /datasets/PhishTank/."""
        if not self.raw_data_dir.exists():
            logger.warning(f"Raw directory '{self.raw_data_dir}' does not exist on disk yet.")
            return pd.DataFrame()

        files = list(self.raw_data_dir.glob("*.csv")) + list(self.raw_data_dir.glob("*.json"))
        if not files:
            logger.warning(f"No CSV or JSON files found inside {self.raw_data_dir}")
            return pd.DataFrame()

        logger.info(f"Discovered {len(files)} PhishTank files. Loading...")
        df_list = []
        for file_path in sorted(files):
            try:
                if file_path.suffix == ".csv":
                    df_chunk = pd.read_csv(file_path, low_memory=False, on_bad_lines="skip")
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
        logger.info(f"Concatenated raw PhishTank shape: {full_df.shape}")
        return full_df

    def extract_lexical_url_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """Parses raw URL strings and extracts lexical indicators of phishing."""
        logger.info("Extracting lexical URL features (entropy, IP host, special chars, keywords)...")
        df_lex = df.copy()
        
        url_col = "url" if "url" in df_lex.columns else df_lex.columns[0]
        urls = df_lex[url_col].astype(str)

        def parse_url_metrics(u: str) -> Dict[str, float]:
            try:
                parsed = urlparse(u)
                host = parsed.netloc or ""
                path = parsed.path or ""
            except Exception:
                host, path = "", u

            # Check if host is raw IP address
            is_ip = 1.0 if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", host) else 0.0
            is_https = 1.0 if u.lower().startswith("https://") else 0.0
            
            # Shannon entropy of URL
            prob = [float(u.count(c)) / len(u) for c in dict.fromkeys(list(u))] if u else [0.0]
            entropy = -sum([p * math.log(p) / math.log(2.0) for p in prob if p > 0])

            # Special chars count (@, -, ?, =, %, _, ~)
            spec_chars = sum(u.count(sc) for sc in ["@", "-", "?", "=", "%", "_", "~"])
            subdomains = max(0, host.count(".") - 1)

            # Sensitive keyword hits
            u_lower = u.lower()
            keyword_hits = sum(1 for kw in self.sensitive_keywords if kw in u_lower)

            return {
                "url_length": float(len(u)),
                "hostname_length": float(len(host)),
                "path_length": float(len(path)),
                "num_subdomains": float(subdomains),
                "has_ip_in_url": is_ip,
                "is_https": is_https,
                "num_special_chars": float(spec_chars),
                "url_entropy": entropy,
                "num_sensitive_keywords": float(keyword_hits)
            }

        parsed_metrics = urls.apply(parse_url_metrics).apply(pd.Series)
        df_combined = pd.concat([df_lex, parsed_metrics], axis=1)
        return df_combined

    def engineer_aegis_16d_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Maps URL lexical metrics to the AEGIS 16-Dimensional Feature Vector.
        """
        logger.info("Synthesizing AEGIS 16-D Feature Vector matrix from URL attributes...")
        df_16d = pd.DataFrame(index=df.index)

        url_len = df.get("url_length", pd.Series(0.0, index=df.index)).astype(float)
        host_len = df.get("hostname_length", pd.Series(0.0, index=df.index)).astype(float)
        path_len = df.get("path_length", pd.Series(0.0, index=df.index)).astype(float)

        # 0 & 1: cpu/memory utilization proxies based on URL parsing overhead
        df_16d["cpu_utilization"] = np.clip(url_len / 500.0, 0.0, 1.0)
        df_16d["memory_utilization"] = np.clip((host_len + path_len) / 300.0, 0.0, 1.0)

        # 2 & 3: process spawn & socket creation proxies from redirect / subdomain complexity
        subdomains = df.get("num_subdomains", pd.Series(0.0, index=df.index)).astype(float)
        df_16d["process_spawn_rate"] = np.clip(subdomains / 10.0, 0.0, 1.0)
        df_16d["socket_creation_rate"] = df.get("has_ip_in_url", pd.Series(0.0, index=df.index)).astype(float)

        # 4 & 5: failed login velocity & file entropy score from keyword hits & url entropy
        kw_hits = df.get("num_sensitive_keywords", pd.Series(0.0, index=df.index)).astype(float)
        df_16d["failed_login_velocity"] = np.clip(kw_hits / 5.0, 0.0, 1.0)
        
        entropy = df.get("url_entropy", pd.Series(4.0, index=df.index)).astype(float)
        df_16d["file_entropy_score"] = np.clip(entropy / 6.0, 0.0, 1.0)

        # 6 & 7: network bytes in / out proxies from URL length log
        df_16d["network_bytes_in"] = np.clip(np.log1p(url_len) / 6.0, 0.0, 1.0)
        df_16d["network_bytes_out"] = pd.Series(0.0, index=df.index)

        # 8 & 9: dns query frequency & privilege escalation flag
        spec_chars = df.get("num_special_chars", pd.Series(0.0, index=df.index)).astype(float)
        df_16d["dns_query_frequency"] = np.clip(spec_chars / 20.0, 0.0, 1.0)
        df_16d["privilege_escalation_flag"] = (df.get("is_https", pd.Series(1.0, index=df.index)).astype(float) == 0.0).astype(float)

        # 10 & 11: unsigned binary exec & registry mutation rate proxies
        df_16d["unsigned_binary_exec"] = df.get("has_ip_in_url", pd.Series(0.0, index=df.index)).astype(float)
        df_16d["registry_mutation_rate"] = np.clip(path_len / 200.0, 0.0, 1.0)

        # 12 & 13: failed api auth rate & yara match severity
        df_16d["failed_api_auth_rate"] = np.clip(kw_hits / 4.0, 0.0, 1.0)
        
        # Label handling (verified == yes/true indicates confirmed phishing)
        verified = df.get("verified", pd.Series("yes", index=df.index)).astype(str).str.lower()
        is_phish = ((verified == "yes") | (verified == "true") | (verified == "1")).astype(float)
        
        df_16d["yara_match_severity"] = is_phish * 0.80
        df_16d["mitre_ttp_weight"] = is_phish * 0.85
        df_16d["offline_buffer_backlog"] = pd.Series(0.0, index=df.index)

        # Preserve label
        df_16d["label"] = is_phish.apply(lambda x: "PHISHING_URL" if x == 1.0 else "BENIGN_URL")
        return df_16d

    def execute_pipeline(self, df_input: Optional[pd.DataFrame] = None) -> Dict[str, Any]:
        """Runs URL lexical extraction, cleaning, normalization, imputation, and splitting."""
        logger.info("=== STARTING PHISHTANK PREPROCESSING PIPELINE ===")
        df = df_input if df_input is not None else self.load_raw_dataset()
        if df.empty:
            logger.warning("No data available for PhishTank. Skipping pipeline.")
            return {"status": "SKIPPED", "reason": "No input files found in /datasets/PhishTank"}

        # Step 1: Extract lexical URL metrics
        df_lex = self.extract_lexical_url_features(df)

        # Step 2: Clean column names and drop duplicates
        df_clean = self.cleaner.clean_dataset(df_lex)

        # Step 3: Identify numeric continuous columns
        num_cols = [c for c in df_clean.columns if c != "label" and pd.api.types.is_numeric_dtype(df_clean[c])]

        # Step 4: Missing value imputation
        df_imputed = self.missing_handler.fit_transform(df_clean, continuous_cols=num_cols, categorical_cols=[])

        # Step 5: Engineer AEGIS 16-D Feature Vector
        df_16d = self.engineer_aegis_16d_features(df_imputed)

        # Step 6: Normalize continuous features
        vec_cols = [c for c in df_16d.columns if c != "label"]
        df_normalized = self.normalizer.fit_transform(df_16d, continuous_cols=vec_cols)

        # Step 7: Stratified Split
        split_report = self.splitter.split_and_save(
            df=df_normalized, target_col="label", output_dir=self.output_dir, dataset_name="PhishTank"
        )
        logger.info("=== PHISHTANK PREPROCESSING PIPELINE COMPLETED SUCCESSFULLY ===")
        return split_report
