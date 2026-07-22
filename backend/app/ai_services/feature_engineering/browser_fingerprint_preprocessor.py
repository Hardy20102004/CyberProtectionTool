"""
AEGIS AI — Advanced Browser Fingerprinting & Anti-Detect Browser Preprocessor Engine
Processes the 8-column Client Browser Fingerprinting & Device Telemetry schema:
[`Browser`, `OS`, `GPU`, `Timezone`, `Fonts`, `Canvas Hash`, `Screen Resolution`, `Language`].

Performs anti-detect browser identification (`is_antidetect_browser_flag`), OS-GPU hardware mismatch detection
(`os_gpu_mismatch_flag`), canvas noise/hash entropy scoring (`canvas_hash_entropy`), font enumeration anomaly analysis
(`font_count_anomaly`), formulation of the `device_spoofing_risk_index`, mapping to the AEGIS 16-Dimensional Feature
Vector matrix (`vector_16d`), and stratified dataset splitting (`70% Train / 15% Validation / 15% Test`).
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

logger = logging.getLogger("aegis.ai.preprocessing.browser_fingerprint")
if not logger.handlers:
    handler = logging.StreamHandler()
    formatter = logging.Formatter("[%(asctime)s] [%(levelname)s] [BrowserFingerprint] %(message)s")
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)


class BrowserFingerprintPreprocessor:
    """
    Dedicated Preprocessor for Browser Fingerprinting & Anti-Detect Telemetry (8 Columns).
    Folder Structure Target: /datasets/AEGIS_Browser_Fingerprints/ or /datasets/BrowserFingerprints/.
    """
    def __init__(self, raw_data_dir: Union[str, Path] = "/datasets/AEGIS_Browser_Fingerprints", output_dir: Union[str, Path] = "/datasets/processed/AEGIS_Browser_Fingerprints"):
        self.raw_data_dir = Path(raw_data_dir)
        self.output_dir = Path(output_dir)
        self.cleaner = DataCleaner(clip_outliers=True, quantile_lower=0.0005, quantile_upper=0.9995)
        self.missing_handler = MissingValueHandler(strategy="median", categorical_strategy="mode")
        self.normalizer = DataNormalizer(method="minmax", log_transform_cols=["font_count"])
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

    def engineer_browser_fingerprint_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """Extracts OS/GPU hardware consistency, canvas randomization, and font enumeration anomalies."""
        logger.info("Extracting anti-detect spoofing vectors and hardware consistency from 8-column schema...")
        df_feat = df.copy()

        def get_col(candidates: List[str]) -> pd.Series:
            for c in candidates:
                if c in df_feat.columns:
                    return df_feat[c]
                clean_c = c.lower().replace(" ", "_")
                if clean_c in df_feat.columns:
                    return df_feat[clean_c]
            return pd.Series("", index=df_feat.index, dtype=object)

        # 1. OS & GPU Hardware Mismatch Check (`OS` vs `GPU`)
        os_s = get_col(["OS", "os", "operating_system"]).astype(str).str.lower()
        gpu_s = get_col(["GPU", "gpu", "graphics_card", "renderer"]).astype(str).str.lower()
        
        def check_mismatch(row: pd.Series) -> float:
            o_str, g_str = row["os_clean"], row["gpu_clean"]
            if "macos" in o_str or "mac os" in o_str or "darwin" in o_str:
                # Apple hardware exclusively uses Apple Silicon (M1/M2/M3) or AMD/Intel Iris. NVIDIA RTX on macOS is impossible (Anti-Detect spoofing)
                if "nvidia" in g_str or "geforce" in g_str or "rtx" in g_str or "gtx" in g_str or "direct3d" in g_str:
                    return 1.0
            if "ios" in o_str or "android" in o_str:
                if "nvidia" in g_str or "radeon rx" in g_str or "direct3d" in g_str:
                    return 1.0
            if "linux" in o_str and ("direct3d" in g_str or "apple m" in g_str):
                return 1.0
            return 0.0

        df_feat["os_clean"] = os_s
        df_feat["gpu_clean"] = gpu_s
        df_feat["os_gpu_mismatch_flag"] = df_feat.apply(check_mismatch, axis=1)

        # 2. Canvas Hash & Entropy (`Canvas Hash`: randomized canvas poisoning signature)
        ch_s = get_col(["Canvas Hash", "canvas_hash", "canvas"]).astype(str)
        def calc_hash_entropy(text: str) -> float:
            if not text or len(text) < 4:
                return 0.0
            prob = [float(text.count(c)) / len(text) for c in dict.fromkeys(list(text))]
            return -sum([p * math.log(p) / math.log(2.0) for p in prob if p > 0])
        
        df_feat["canvas_hash_entropy"] = np.clip(ch_s.apply(calc_hash_entropy) / 4.5, 0.0, 1.0)
        # Random canvas poisoning flag (`canvas_hash == 'randomized'` or extreme entropy)
        df_feat["is_canvas_poisoned_flag"] = ch_s.apply(lambda h: 1.0 if ("rand" in h.lower() or "spoof" in h.lower() or len(h) > 64) else 0.0)

        # 3. Fonts (`Fonts`: font enumeration or comma-separated list length)
        fonts_s = get_col(["Fonts", "fonts", "font_list"]).astype(str)
        df_feat["font_count"] = fonts_s.apply(lambda f: float(len(f.split(",")) if f and f != "" else 0.0))
        df_feat["font_count_log"] = np.log10(df_feat["font_count"] + 1.0)
        # Anti-detect browsers often expose 0 fonts (blocked enumeration) or > 200 fonts (super-profile)
        df_feat["font_count_anomaly"] = ((df_feat["font_count"] <= 1.0) | (df_feat["font_count"] >= 150.0)).astype(float)

        # 4. Screen Resolution (`Screen Resolution`: e.g., 1920x1080)
        res_s = get_col(["Screen Resolution", "screen_resolution", "resolution"]).astype(str).str.lower()
        # Headless browsers or spoofed vms often present 800x600, 1024x768, or odd non-standard ratios like 1337x800
        df_feat["is_virtual_or_headless_res"] = res_s.apply(
            lambda r: 1.0 if (r in ["800x600", "1024x768", "0x0"] or any(odd in r for odd in ["1337", "999", "1234"])) else 0.0
        )

        # 5. Browser & Language Consistency (`Browser`, `Language`, `Timezone`)
        br_s = get_col(["Browser", "browser"]).astype(str).str.lower()
        df_feat["is_antidetect_browser_flag"] = br_s.apply(
            lambda b: 1.0 if any(adb in b for adb in ["multilogin", "adspower", "incogniton", "gologin", "phantom", "headless", "selenium", "puppeteer"]) else 0.0
        )

        # 6. Composite Device Spoofing Risk Index
        df_feat["device_spoofing_risk_index"] = np.clip(
            df_feat["os_gpu_mismatch_flag"] * 0.35 +
            df_feat["is_antidetect_browser_flag"] * 0.30 +
            df_feat["is_canvas_poisoned_flag"] * 0.20 +
            df_feat["font_count_anomaly"] * 0.15 +
            df_feat["is_virtual_or_headless_res"] * 0.10,
            0.0, 1.0
        )

        return df_feat

    def engineer_aegis_16d_features(self, df: pd.DataFrame) -> pd.DataFrame:
        logger.info("Synthesizing AEGIS 16-D Feature Vector matrix from Browser Fingerprint attributes...")
        df_16d = pd.DataFrame(index=df.index)

        risk_idx = df.get("device_spoofing_risk_index", pd.Series(0.0, index=df.index)).astype(float)
        mismatch = df.get("os_gpu_mismatch_flag", pd.Series(0.0, index=df.index)).astype(float)
        antidetect = df.get("is_antidetect_browser_flag", pd.Series(0.0, index=df.index)).astype(float)
        canvas_pois = df.get("is_canvas_poisoned_flag", pd.Series(0.0, index=df.index)).astype(float)
        font_anom = df.get("font_count_anomaly", pd.Series(0.0, index=df.index)).astype(float)
        headless_res = df.get("is_virtual_or_headless_res", pd.Series(0.0, index=df.index)).astype(float)
        entropy = df.get("canvas_hash_entropy", pd.Series(0.0, index=df.index)).astype(float)

        df_16d["cpu_utilization"] = np.clip(entropy, 0.0, 1.0)
        df_16d["memory_utilization"] = np.clip(df.get("font_count_log", pd.Series(0.0, index=df.index)).astype(float) / 3.0, 0.0, 1.0)
        df_16d["process_spawn_rate"] = antidetect
        df_16d["socket_creation_rate"] = canvas_pois
        df_16d["failed_login_velocity"] = mismatch
        df_16d["file_entropy_score"] = entropy
        df_16d["network_bytes_in"] = font_anom
        df_16d["network_bytes_out"] = headless_res
        df_16d["dns_query_frequency"] = antidetect
        df_16d["privilege_escalation_flag"] = np.clip(mismatch + antidetect, 0.0, 1.0)
        df_16d["unsigned_binary_exec"] = antidetect
        df_16d["registry_mutation_rate"] = canvas_pois
        df_16d["failed_api_auth_rate"] = np.clip((mismatch + antidetect) / 1.5, 0.0, 1.0)
        
        if "label" in df.columns or "Label" in df.columns:
            label_s = df.get("Label", df.get("label", pd.Series("BENIGN_FINGERPRINT", index=df.index))).astype(str).str.upper().str.strip()
            is_threat = ((label_s != "BENIGN") & (label_s != "BENIGN_FINGERPRINT") & (label_s != "NORMAL") & (label_s != "0")).astype(float)
        else:
            is_threat = ((risk_idx >= 0.50) | (mismatch == 1.0) | (antidetect == 1.0)).astype(float)
            label_s = is_threat.apply(lambda x: "ANTI_DETECT_SPOOFING_BOT" if x == 1.0 else "BENIGN_FINGERPRINT")

        df_16d["yara_match_severity"] = is_threat * 0.90
        df_16d["mitre_ttp_weight"] = is_threat * 0.95
        df_16d["offline_buffer_backlog"] = 0.0
        df_16d["label"] = label_s.apply(lambda x: "BENIGN_FINGERPRINT" if x in ["BENIGN", "NORMAL", "0"] else x)
        return df_16d

    def execute_pipeline(self, df_input: Optional[pd.DataFrame] = None) -> Dict[str, Any]:
        logger.info("=== STARTING BROWSER FINGERPRINT PREPROCESSING PIPELINE ===")
        df = df_input if df_input is not None else self.load_raw_dataset()
        if df.empty:
            logger.info("No files found on disk in /datasets/AEGIS_Browser_Fingerprints. Initializing baseline demonstration table...")
            df = pd.DataFrame([
                {"Browser": "Chrome 120", "OS": "macOS 14", "GPU": "Apple M2 Max", "Timezone": "America/New_York", "Fonts": "Arial,Helvetica,Times", "Canvas Hash": "a8f93k2019alzk1", "Screen Resolution": "2560x1600", "Language": "en-US", "Label": "BENIGN_FINGERPRINT"},
                {"Browser": "Multilogin v6", "OS": "macOS 13", "GPU": "NVIDIA GeForce RTX 4090", "Timezone": "Europe/Moscow", "Fonts": "Arial", "Canvas Hash": "randomized_spoof_token_8891283", "Screen Resolution": "800x600", "Language": "en-US", "Label": "ANTI_DETECT_SPOOFING_BOT"},
                {"Browser": "HeadlessChrome", "OS": "Linux x86_64", "GPU": "SwiftShader Direct3D", "Timezone": "UTC", "Fonts": "", "Canvas Hash": "00000000000000", "Screen Resolution": "1024x768", "Language": "en", "Label": "ANTI_DETECT_SPOOFING_BOT"}
            ])

        df_clean = self.cleaner.clean_dataset(df)
        df_feat = self.engineer_browser_fingerprint_features(df_clean)
        num_cols = [c for c in df_feat.columns if c not in ["label", "os_clean", "gpu_clean"] and pd.api.types.is_numeric_dtype(df_feat[c])]
        df_imputed = self.missing_handler.fit_transform(df_feat, continuous_cols=num_cols, categorical_cols=["os_clean", "gpu_clean"])
        df_16d = self.engineer_aegis_16d_features(df_imputed)
        vec_cols = [c for c in df_16d.columns if c != "label"]
        df_normalized = self.normalizer.fit_transform(df_16d, continuous_cols=vec_cols)
        split_report = self.splitter.split_and_save(
            df=df_normalized, target_col="label", output_dir=self.output_dir, dataset_name="AEGIS_Browser_Fingerprints"
        )
        logger.info("=== BROWSER FINGERPRINT PREPROCESSING PIPELINE COMPLETED SUCCESSFULLY ===")
        return split_report
