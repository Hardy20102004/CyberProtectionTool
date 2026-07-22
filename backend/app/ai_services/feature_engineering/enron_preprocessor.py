"""
AEGIS AI — Enron Email Corpus Preprocessor & Feature Engineering Engine
Processes Enron corporate email datasets for Insider Threat, Social Engineering, and Phishing analysis.
Cleans RFC 822 email headers and body text (strips HTML, quotes, signatures),
extracts structural and semantic NLP features (word count, uppercase ratio, urgency keyword frequency, attachment flags),
normalizes continuous metrics, and synthesizes the AEGIS 16-D Feature Vector matrix alongside NLP tensors.
"""

import os
import re
import math
import logging
from pathlib import Path
from typing import Dict, List, Any, Optional, Union

import numpy as np
import pandas as pd

from .base_preprocessor import DataCleaner, MissingValueHandler, DataNormalizer, DatasetSplitter

logger = logging.getLogger("aegis.ai.preprocessing.enron")
if not logger.handlers:
    handler = logging.StreamHandler()
    formatter = logging.Formatter("[%(asctime)s] [%(levelname)s] [Enron] %(message)s")
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)


class EnronPreprocessor:
    """
    Dedicated Preprocessor for the Enron Email Corpus Dataset.
    Folder Structure Target: /datasets/Enron/ (containing CSV, JSON, or raw mbox/eml structured exports).
    """
    def __init__(self, raw_data_dir: Union[str, Path] = "/datasets/Enron", output_dir: Union[str, Path] = "/datasets/processed/Enron"):
        self.raw_data_dir = Path(raw_data_dir)
        self.output_dir = Path(output_dir)
        self.cleaner = DataCleaner(clip_outliers=True, quantile_lower=0.001, quantile_upper=0.999)
        self.missing_handler = MissingValueHandler(strategy="median", categorical_strategy="mode")
        self.normalizer = DataNormalizer(method="minmax", log_transform_cols=["body_char_count", "body_word_count"])
        self.splitter = DatasetSplitter(train_ratio=0.70, val_ratio=0.15, test_ratio=0.15)
        self.urgency_keywords = {"urgent", "immediate", "wire", "confidential", "secret", "transfer", "invoice", "payment", "bank", "bonus", "salary", "termination"}
        self.attachment_extensions = {".zip", ".exe", ".doc", ".xls", ".pdf", ".scr", ".pif", "attachment"}

    def load_raw_dataset(self) -> pd.DataFrame:
        """Discovers and loads structured Enron email tables from /datasets/Enron/."""
        if not self.raw_data_dir.exists():
            logger.warning(f"Raw directory '{self.raw_data_dir}' does not exist on disk yet.")
            return pd.DataFrame()

        files = list(self.raw_data_dir.glob("*.csv")) + list(self.raw_data_dir.glob("*.json")) + list(self.raw_data_dir.glob("*.parquet"))
        if not files:
            logger.warning(f"No CSV, JSON, or Parquet files found inside {self.raw_data_dir}")
            return pd.DataFrame()

        logger.info(f"Discovered {len(files)} Enron dataset files. Loading...")
        df_list = []
        for file_path in sorted(files):
            try:
                if file_path.suffix == ".csv":
                    df_chunk = pd.read_csv(file_path, low_memory=False, on_bad_lines="skip")
                elif file_path.suffix == ".json":
                    df_chunk = pd.read_json(file_path)
                elif file_path.suffix == ".parquet":
                    df_chunk = pd.read_parquet(file_path)
                else:
                    continue
                df_list.append(df_chunk)
                logger.debug(f"Loaded {file_path.name}: {len(df_chunk)} rows.")
            except Exception as e:
                logger.error(f"Failed reading {file_path}: {e}")

        if not df_list:
            return pd.DataFrame()

        full_df = pd.concat(df_list, ignore_index=True)
        logger.info(f"Concatenated raw Enron shape: {full_df.shape}")
        return full_df

    def clean_text_and_extract_nlp_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """Cleans raw email content (strips HTML/quotes) and extracts semantic NLP metrics."""
        logger.info("Cleaning text bodies and extracting NLP metrics (word counts, uppercase ratio, urgency hits)...")
        df_nlp = df.copy()

        body_col = "body" if "body" in df_nlp.columns else ("content" if "content" in df_nlp.columns else df_nlp.columns[0])
        subj_col = "subject" if "subject" in df_nlp.columns else None

        bodies = df_nlp[body_col].astype(str)
        subjects = df_nlp[subj_col].astype(str) if subj_col else pd.Series("", index=df_nlp.index)

        def process_email(row: Tuple[str, str]) -> Dict[str, Union[float, str]]:
            raw_body, raw_subj = row
            
            # Strip HTML and quoted reply threads
            clean_b = re.sub(r"<[^>]+>", " ", raw_body)
            clean_b = re.sub(r"-----Original Message-----.*", " ", clean_b, flags=re.DOTALL | re.IGNORECASE)
            clean_b = re.sub(r">.*", " ", clean_b)
            clean_b = re.sub(r"\s+", " ", clean_b).strip()

            char_count = len(clean_b)
            words = clean_b.split()
            word_count = len(words)

            # Uppercase ratio
            alpha_chars = sum(1 for c in clean_b if c.isalpha())
            upper_chars = sum(1 for c in clean_b if c.isupper())
            upper_ratio = float(upper_chars) / float(alpha_chars) if alpha_chars > 0 else 0.0

            # Urgency keywords and attachment indicators
            b_lower = clean_b.lower()
            s_lower = raw_subj.lower()
            combined_text = b_lower + " " + s_lower
            
            urgency_hits = sum(1 for uk in self.urgency_keywords if uk in combined_text)
            has_attach = 1.0 if any(ext in combined_text for ext in self.attachment_extensions) else 0.0

            return {
                "body_char_count": float(char_count),
                "body_word_count": float(word_count),
                "subject_length": float(len(raw_subj)),
                "uppercase_ratio": upper_ratio,
                "num_urgency_keywords": float(urgency_hits),
                "has_attachment_mention": has_attach,
                "cleaned_body_preview": clean_b[:500]
            }

        processed_metrics = pd.Series(zip(bodies, subjects)).apply(process_email).apply(pd.Series)
        df_combined = pd.concat([df_nlp, processed_metrics], axis=1)
        return df_combined

    def engineer_aegis_16d_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Maps Enron email NLP metrics to the AEGIS 16-Dimensional Feature Vector.
        """
        logger.info("Synthesizing AEGIS 16-D Feature Vector matrix from Enron NLP attributes...")
        df_16d = pd.DataFrame(index=df.index)

        char_cnt = df.get("body_char_count", pd.Series(0.0, index=df.index)).astype(float)
        word_cnt = df.get("body_word_count", pd.Series(0.0, index=df.index)).astype(float)
        subj_len = df.get("subject_length", pd.Series(0.0, index=df.index)).astype(float)

        # 0 & 1: cpu/memory utilization proxies based on text parsing volume
        df_16d["cpu_utilization"] = np.clip(word_cnt / 2000.0, 0.0, 1.0)
        df_16d["memory_utilization"] = np.clip(char_cnt / 10000.0, 0.0, 1.0)

        # 2 & 3: process spawn & socket creation proxies from multiple recipient / forwarding chain density
        df_16d["process_spawn_rate"] = np.clip(subj_len / 100.0, 0.0, 1.0)
        df_16d["socket_creation_rate"] = df.get("has_attachment_mention", pd.Series(0.0, index=df.index)).astype(float)

        # 4 & 5: failed login velocity & file entropy score from urgency keyword hits & uppercase shouting
        urgency = df.get("num_urgency_keywords", pd.Series(0.0, index=df.index)).astype(float)
        upper_ratio = df.get("uppercase_ratio", pd.Series(0.0, index=df.index)).astype(float)
        
        df_16d["failed_login_velocity"] = np.clip(urgency / 4.0, 0.0, 1.0)
        df_16d["file_entropy_score"] = np.clip(upper_ratio * 2.0, 0.0, 1.0)

        # 6 & 7: network bytes in / out proxies from log body size
        df_16d["network_bytes_in"] = np.clip(np.log1p(char_cnt) / 10.0, 0.0, 1.0)
        df_16d["network_bytes_out"] = pd.Series(0.0, index=df.index)

        # 8 & 9: dns query frequency & privilege escalation flag
        df_16d["dns_query_frequency"] = pd.Series(0.0, index=df.index)
        df_16d["privilege_escalation_flag"] = (urgency > 2.0).astype(float)

        # 10 & 11: unsigned binary exec & registry mutation rate proxies
        df_16d["unsigned_binary_exec"] = df.get("has_attachment_mention", pd.Series(0.0, index=df.index)).astype(float)
        df_16d["registry_mutation_rate"] = np.clip(upper_ratio, 0.0, 1.0)

        # 12 & 13: failed api auth rate & yara match severity
        df_16d["failed_api_auth_rate"] = np.clip(urgency * 0.25, 0.0, 1.0)
        
        # Determine labels based on known anomalous indicators or existing label column
        if "label" in df.columns:
            label_col = df["label"].astype(str).str.upper()
            is_threat = ((label_col != "BENIGN") & (label_col != "NORMAL") & (label_col != "0")).astype(float)
        else:
            # Heuristic labeling if unsupervised/unlabeled subset: high urgency with attachments
            is_threat = ((urgency >= 2.0) & (df.get("has_attachment_mention", pd.Series(0, index=df.index)) == 1.0)).astype(float)

        df_16d["yara_match_severity"] = is_threat * 0.75
        df_16d["mitre_ttp_weight"] = is_threat * 0.80
        df_16d["offline_buffer_backlog"] = pd.Series(0.0, index=df.index)

        df_16d["label"] = is_threat.apply(lambda x: "INSIDER_THREAT_EMAIL" if x == 1.0 else "BENIGN_CORPORATE_EMAIL")
        return df_16d

    def execute_pipeline(self, df_input: Optional[pd.DataFrame] = None) -> Dict[str, Any]:
        """Runs email text cleaning, NLP extraction, normalization, imputation, and splitting."""
        logger.info("=== STARTING ENRON PREPROCESSING PIPELINE ===")
        df = df_input if df_input is not None else self.load_raw_dataset()
        if df.empty:
            logger.warning("No data available for Enron. Skipping pipeline.")
            return {"status": "SKIPPED", "reason": "No input files found in /datasets/Enron"}

        # Step 1: Clean text and extract NLP metrics
        df_nlp = self.clean_text_and_extract_nlp_features(df)

        # Step 2: Clean column names and drop duplicates
        df_clean = self.cleaner.clean_dataset(df_nlp)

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
            df=df_normalized, target_col="label", output_dir=self.output_dir, dataset_name="Enron"
        )
        logger.info("=== ENRON PREPROCESSING PIPELINE COMPLETED SUCCESSFULLY ===")
        return split_report
