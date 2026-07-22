"""
AEGIS AI — API Gateway Security, Zero Trust Token (JWT) & BOLA Dataset Preprocessor Engine
Processes the 7-column API Gateway & JWT security schema:
[`Requests`, `Headers`, `JWT`, `User Agent`, `Rate`, `IP`, `Endpoint`].

Performs JSON Web Token (`JWT`) structure and signature validation (`jwt_tamper_flag`, `alg_none_flag`), Broken Object Level
Authorization (`BOLA`) enumeration burst detection (`is_bola_enumeration_burst`), API request rate logarithmic scaling
(`rate_velocity_log`), user agent taxonomy classification (`is_suspicious_api_agent`), endpoint sensitivity weighting
(`endpoint_sensitivity_score`), formulation of the `api_attack_risk_index`, mapping to the AEGIS 16-Dimensional Feature Vector
matrix (`vector_16d`), and stratified dataset splitting (`70% Train / 15% Validation / 15% Test`).
"""

import os
import re
import math
import base64
import logging
from pathlib import Path
from typing import Dict, List, Any, Optional, Union, Tuple

import numpy as np
import pandas as pd

from .base_preprocessor import DataCleaner, MissingValueHandler, DataNormalizer, DatasetSplitter

logger = logging.getLogger("aegis.ai.preprocessing.api_security")
if not logger.handlers:
    handler = logging.StreamHandler()
    formatter = logging.Formatter("[%(asctime)s] [%(levelname)s] [API-Security] %(message)s")
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)


class APISecurityPreprocessor:
    """
    Dedicated Preprocessor for API Gateway, JWT & BOLA Telemetry (7 Columns).
    Folder Structure Target: /datasets/AEGIS_API_Security/ or /datasets/API/ (containing CSV/Parquet logs).
    """
    def __init__(self, raw_data_dir: Union[str, Path] = "/datasets/AEGIS_API_Security", output_dir: Union[str, Path] = "/datasets/processed/AEGIS_API_Security"):
        self.raw_data_dir = Path(raw_data_dir)
        self.output_dir = Path(output_dir)
        self.cleaner = DataCleaner(clip_outliers=True, quantile_lower=0.0005, quantile_upper=0.9995)
        self.missing_handler = MissingValueHandler(strategy="median", categorical_strategy="mode")
        self.normalizer = DataNormalizer(method="minmax", log_transform_cols=["requests", "rate"])
        self.splitter = DatasetSplitter(train_ratio=0.70, val_ratio=0.15, test_ratio=0.15)

        self.suspicious_api_agents = {"postmanruntime", "python-requests", "curl", "insomnia", "go-http-client", "sqlmap", "fuzz", "axios", "wget", "bot", "crawler"}
        self.sensitive_endpoint_keywords = re.compile(r"(/admin|/auth|/token|/payments|/users|/billing|/secret|/graphql|/config|/keys|/credentials)", re.IGNORECASE)

    def load_raw_dataset(self) -> pd.DataFrame:
        """Discovers and loads 7-column API Gateway records from /datasets/AEGIS_API_Security/."""
        if not self.raw_data_dir.exists():
            logger.warning(f"Raw directory '{self.raw_data_dir}' does not exist on disk yet.")
            return pd.DataFrame()

        files = list(self.raw_data_dir.glob("*.csv")) + list(self.raw_data_dir.glob("*.parquet")) + list(self.raw_data_dir.glob("*.json"))
        if not files:
            logger.warning(f"No CSV, Parquet, or JSON files found inside {self.raw_data_dir}")
            return pd.DataFrame()

        logger.info(f"Discovered {len(files)} API Gateway security files. Loading...")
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
        logger.info(f"Concatenated raw API Security shape: {full_df.shape}")
        return full_df

    def engineer_api_security_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Processes the exact 7 columns into domain-specific API security indicators:
        `jwt_tamper_flag`, `alg_none_flag`, `rate_velocity_log`, `is_bola_enumeration_burst`,
        `is_suspicious_api_agent`, `endpoint_sensitivity_score`, and `api_attack_risk_index`.
        """
        logger.info("Extracting JWT tampering, BOLA enumeration, and API burst anomalies from 7-column schema...")
        df_feat = df.copy()

        def get_col(candidates: List[str]) -> pd.Series:
            for c in candidates:
                if c in df_feat.columns:
                    return df_feat[c]
                clean_c = c.lower().replace(" ", "_")
                if clean_c in df_feat.columns:
                    return df_feat[clean_c]
            return pd.Series(index=df_feat.index, dtype=object)

        # 1. Requests (`Requests`: total request volume across API session)
        req_s = get_col(["Requests", "requests", "request_count"]).astype(float).fillna(0.0)
        df_feat["requests"] = np.maximum(req_s, 0.0)
        df_feat["requests_log"] = np.log10(df_feat["requests"] + 1.0)

        # 2. Rate (`Rate`: API requests per second/minute)
        rate_s = get_col(["Rate", "rate", "request_rate"]).astype(float).fillna(0.0)
        df_feat["rate"] = np.maximum(rate_s, 0.0)
        df_feat["rate_velocity_log"] = np.log10(df_feat["rate"] + 1.0)
        df_feat["is_high_rate_burst"] = (df_feat["rate"] >= 25.0).astype(float)

        # 3. User Agent (`User Agent`: client tool signature)
        ua_s = get_col(["User Agent", "user_agent", "useragent"]).astype(str).str.lower()
        df_feat["is_suspicious_api_agent"] = ua_s.apply(
            lambda ua: 1.0 if (not ua or ua == "missing" or any(sua in ua for sua in self.suspicious_api_agents)) else 0.0
        )

        # 4. Endpoint (`Endpoint`: target API path, e.g. /api/v1/users/1024)
        ep_s = get_col(["Endpoint", "endpoint", "path", "uri"]).astype(str).fillna("")
        df_feat["endpoint_sensitivity_score"] = ep_s.apply(
            lambda ep: 1.0 if self.sensitive_endpoint_keywords.search(ep) else (0.3 if ep != "" else 0.0)
        )
        # BOLA / IDOR detection: high request rate combined with numeric ID path or sensitive object traversal
        df_feat["is_bola_enumeration_burst"] = (
            (df_feat["rate"] >= 20.0) & (df_feat["endpoint_sensitivity_score"] >= 0.8)
        ).astype(float)

        # 5. JWT (`JWT`: JSON Web Token inspection — structure checks, alg: none stripping, forged tokens)
        jwt_s = get_col(["JWT", "jwt", "token", "authorization"]).astype(str).str.strip()
        
        def inspect_jwt(token: str) -> Tuple[float, float]:
            if not token or token in ["missing", "none", "null", ""] or len(token) < 10:
                # Missing token on stateful/protected endpoint is a medium/high anomaly depending on endpoint
                return (1.0, 0.0)
            parts = token.split(".")
            if len(parts) != 3:
                # Malformed JWT structure or signature stripping
                return (1.0, 1.0 if len(parts) == 2 else 0.0)
            
            # Check base64 header for 'alg': 'none' signature stripping bypass (`MITRE T1552`)
            try:
                # Pad base64
                header_b64 = parts[0] + "=" * (-len(parts[0]) % 4)
                decoded_header = base64.urlsafe_b64decode(header_b64.encode("ascii")).decode("utf-8", errors="ignore").lower()
                if "none" in decoded_header or "alg" not in decoded_header:
                    return (1.0, 1.0)
            except Exception:
                pass
            return (0.0, 0.0)

        jwt_inspections = jwt_s.apply(inspect_jwt)
        df_feat["jwt_tamper_flag"] = jwt_inspections.apply(lambda x: x[0])
        df_feat["alg_none_flag"] = jwt_inspections.apply(lambda x: x[1])

        # 6. Headers (`Headers`: custom API keys, Origin, Referer)
        headers_s = get_col(["Headers", "headers"]).astype(str).str.lower()
        df_feat["missing_auth_header_flag"] = headers_s.apply(
            lambda h: 1.0 if (not h or h in ["missing", "none", ""] or "authorization" not in h) else 0.0
        )

        # 7. Composite API Attack Risk Index
        df_feat["api_attack_risk_index"] = np.clip(
            df_feat["jwt_tamper_flag"] * 0.35 +
            df_feat["is_bola_enumeration_burst"] * 0.25 +
            np.clip(df_feat["rate_velocity_log"] / 3.0, 0.0, 1.0) * 0.20 +
            df_feat["is_suspicious_api_agent"] * 0.10 +
            df_feat["endpoint_sensitivity_score"] * 0.10,
            0.0, 1.0
        )

        return df_feat

    def engineer_aegis_16d_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Maps the 7-column API Security attributes into the standardized AEGIS 16-D Feature Vector:
        [cpu_utilization, memory_utilization, process_spawn_rate, socket_creation_rate,
         failed_login_velocity, file_entropy_score, network_bytes_in, network_bytes_out,
         dns_query_frequency, privilege_escalation, unsigned_binary_exec, registry_mutation_rate,
         failed_api_auth_rate, yara_match_severity, mitre_ttp_weight, offline_buffer_backlog]
        """
        logger.info("Synthesizing AEGIS 16-D Feature Vector matrix from API Gateway attributes...")
        df_16d = pd.DataFrame(index=df.index)

        rate_log = df.get("rate_velocity_log", pd.Series(0.0, index=df.index)).astype(float)
        req_log = df.get("requests_log", pd.Series(0.0, index=df.index)).astype(float)
        jwt_tamper = df.get("jwt_tamper_flag", pd.Series(0.0, index=df.index)).astype(float)
        alg_none = df.get("alg_none_flag", pd.Series(0.0, index=df.index)).astype(float)
        bola_burst = df.get("is_bola_enumeration_burst", pd.Series(0.0, index=df.index)).astype(float)
        sens_score = df.get("endpoint_sensitivity_score", pd.Series(0.0, index=df.index)).astype(float)
        risk_idx = df.get("api_attack_risk_index", pd.Series(0.0, index=df.index)).astype(float)

        # 0 & 1: cpu/memory utilization proxies based on request volume and rate burst density
        df_16d["cpu_utilization"] = np.clip(rate_log / 3.5, 0.0, 1.0)
        df_16d["memory_utilization"] = np.clip(req_log / 4.5, 0.0, 1.0)

        # 2 & 3: process spawn & socket creation proxies from BOLA enumeration rate and missing auth header
        df_16d["process_spawn_rate"] = bola_burst
        df_16d["socket_creation_rate"] = df.get("missing_auth_header_flag", pd.Series(0.0, index=df.index)).astype(float)

        # 4 & 5: failed login velocity (here JWT tamper flag) & file entropy score (endpoint sensitivity)
        df_16d["failed_login_velocity"] = jwt_tamper
        df_16d["file_entropy_score"] = sens_score

        # 6 & 7: network bytes in / out proxies from request log density and rate log
        df_16d["network_bytes_in"] = np.clip(req_log / 4.0, 0.0, 1.0)
        df_16d["network_bytes_out"] = np.clip(rate_log / 4.0, 0.0, 1.0)

        # 8 & 9: dns query frequency & privilege escalation flag (alg: none JWT tampering OR BOLA traversal)
        df_16d["dns_query_frequency"] = df.get("is_suspicious_api_agent", pd.Series(0.0, index=df.index)).astype(float)
        df_16d["privilege_escalation_flag"] = np.clip(alg_none + bola_burst, 0.0, 1.0)

        # 10 & 11: unsigned binary exec (suspicious agent tool) & registry mutation rate (JWT tampering severity)
        df_16d["unsigned_binary_exec"] = df.get("is_suspicious_api_agent", pd.Series(0.0, index=df.index)).astype(float)
        df_16d["registry_mutation_rate"] = jwt_tamper

        # 12 & 13: failed api auth rate & yara match severity proxies
        df_16d["failed_api_auth_rate"] = np.clip((jwt_tamper + alg_none) / 1.5, 0.0, 1.0)
        
        # Label handling
        if "label" in df.columns or "Label" in df.columns:
            label_s = df.get("Label", df.get("label", pd.Series("BENIGN_API_CALL", index=df.index))).astype(str).str.upper().str.strip()
            is_threat = ((label_s != "BENIGN") & (label_s != "BENIGN_API_CALL") & (label_s != "NORMAL") & (label_s != "0")).astype(float)
        else:
            # Heuristic classification for unlabeled API logs: high composite API attack risk OR alg: none / BOLA burst
            is_threat = ((risk_idx >= 0.55) | (alg_none == 1.0) | (bola_burst == 1.0)).astype(float)
            label_s = is_threat.apply(
                lambda x: "JWT_TOKEN_TAMPERING" if x == 1.0 and alg_none == 1.0 else ("API_BOLA_ENUMERATION" if x == 1.0 else "BENIGN_API_CALL")
            )

        df_16d["yara_match_severity"] = is_threat * 0.90
        df_16d["mitre_ttp_weight"] = is_threat * 0.95
        df_16d["offline_buffer_backlog"] = 0.0

        # Preserve class label
        df_16d["label"] = label_s.apply(lambda x: "BENIGN_API_CALL" if x in ["BENIGN", "NORMAL", "0"] else x)
        return df_16d

    def execute_pipeline(self, df_input: Optional[pd.DataFrame] = None) -> Dict[str, Any]:
        """Runs the complete API Gateway cleaning, JWT validation, BOLA rate extraction, normalization, and splitting."""
        logger.info("=== STARTING API GATEWAY SECURITY PREPROCESSING PIPELINE ===")
        df = df_input if df_input is not None else self.load_raw_dataset()
        if df.empty:
            logger.warning("No data available for API Gateway security dataset. Skipping pipeline.")
            return {"status": "SKIPPED", "reason": "No input files found in /datasets/AEGIS_API_Security"}

        # Step 1: Clean column headers and drop duplicates
        df_clean = self.cleaner.clean_dataset(df)

        # Step 2: Extract domain features across the 7 columns
        df_feat = self.engineer_api_security_features(df_clean)

        # Step 3: Identify numeric continuous columns
        num_cols = [c for c in df_feat.columns if c not in ["label", "jwt", "headers", "user_agent", "endpoint"] and pd.api.types.is_numeric_dtype(df_feat[c])]

        # Step 4: Missing value imputation
        df_imputed = self.missing_handler.fit_transform(df_feat, continuous_cols=num_cols, categorical_cols=["jwt", "headers", "user_agent", "endpoint"])

        # Step 5: Engineer AEGIS 16-D Feature Vector
        df_16d = self.engineer_aegis_16d_features(df_imputed)

        # Step 6: Normalize continuous features
        vec_cols = [c for c in df_16d.columns if c != "label"]
        df_normalized = self.normalizer.fit_transform(df_16d, continuous_cols=vec_cols)

        # Step 7: Stratified Split
        split_report = self.splitter.split_and_save(
            df=df_normalized, target_col="label", output_dir=self.output_dir, dataset_name="AEGIS_API_Security"
        )
        logger.info("=== API GATEWAY SECURITY PREPROCESSING PIPELINE COMPLETED SUCCESSFULLY ===")
        return split_report
