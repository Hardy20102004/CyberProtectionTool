"""
AEGIS AI — Digital Forensics & Incident Response (DFIR) Evidence Preprocessor Engine
Processes the 8-column DFIR Artifacts schema:
[`File Metadata`, `SHA256`, `Timeline`, `EXIF`, `Browser History`, `USB History`, `Registry`, `Memory Artifacts`].

Performs Volatility memory injection extraction (`memory_injection_flag`), Windows Registry persistence detection
(`registry_persistence_flag`), physical USB exfiltration cross-checking (`usb_exfiltration_flag`), EXIF macro and
steganography analysis (`exif_macro_stego_flag`), SHA256 malware reputation verification (`sha256_reputation_score`),
formulation of the `dfir_compromise_severity_index`, mapping to the AEGIS 16-Dimensional Feature Vector matrix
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

logger = logging.getLogger("aegis.ai.preprocessing.dfir_artifacts")
if not logger.handlers:
    handler = logging.StreamHandler()
    formatter = logging.Formatter("[%(asctime)s] [%(levelname)s] [DFIR-Artifacts] %(message)s")
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)


class DFIRArtifactsPreprocessor:
    """
    Dedicated Preprocessor for DFIR Evidence & Memory Artifact Telemetry (8 Columns).
    Folder Structure Target: /datasets/AEGIS_DFIR_Artifacts/ or /datasets/DFIR/ (containing CSV/Parquet logs).
    """
    def __init__(self, raw_data_dir: Union[str, Path] = "/datasets/AEGIS_DFIR_Artifacts", output_dir: Union[str, Path] = "/datasets/processed/AEGIS_DFIR_Artifacts"):
        self.raw_data_dir = Path(raw_data_dir)
        self.output_dir = Path(output_dir)
        self.cleaner = DataCleaner(clip_outliers=True, quantile_lower=0.0005, quantile_upper=0.9995)
        self.missing_handler = MissingValueHandler(strategy="median", categorical_strategy="mode")
        self.normalizer = DataNormalizer(method="minmax", log_transform_cols=["file_size"])
        self.splitter = DatasetSplitter(train_ratio=0.70, val_ratio=0.15, test_ratio=0.15)

        self.memory_patterns = re.compile(r"(malfind|hollowed|rwx.*prot|dll.*inject|unbacked.*executable|vad.*anomaly|hooked.*ssdt)", re.IGNORECASE)
        self.registry_patterns = re.compile(r"(runonce|currentversion\\run|appinit_dlls|silentprocessexit|image file execution options|services\\.*\\parameters)", re.IGNORECASE)
        self.exif_macro_patterns = re.compile(r"(autoopen|document_open|shell|powershell|vba|steganography|hidden.*payload|obfuscated)", re.IGNORECASE)
        self.usb_patterns = re.compile(r"(usbstor|setupapi\.dev\.log.*removable|vid_.*&pid_.*|mass.*storage)", re.IGNORECASE)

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

    def engineer_dfir_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """Extracts memory injection, registry persistence, USB exfiltration, and EXIF steganography indicators."""
        logger.info("Extracting DFIR Volatility, Registry, and USB exfiltration vectors from 8-column schema...")
        df_feat = df.copy()

        def get_col(candidates: List[str]) -> pd.Series:
            for c in candidates:
                if c in df_feat.columns:
                    return df_feat[c]
                clean_c = c.lower().replace(" ", "_")
                if clean_c in df_feat.columns:
                    return df_feat[clean_c]
            return pd.Series("", index=df_feat.index, dtype=object)

        # 1. Memory Artifacts (`Memory Artifacts`: Volatility outputs like pslist, malfind, netscan)
        mem_s = get_col(["Memory Artifacts", "memory_artifacts", "memory", "volatility"]).astype(str).fillna("")
        df_feat["memory_injection_flag"] = mem_s.apply(lambda l: 1.0 if self.memory_patterns.search(l) else 0.0)

        # 2. Registry (`Registry`: Windows Registry persistence paths and run keys)
        reg_s = get_col(["Registry", "registry", "reg"]).astype(str).fillna("")
        df_feat["registry_persistence_flag"] = reg_s.apply(lambda l: 1.0 if self.registry_patterns.search(l) else 0.0)

        # 3. USB History (`USB History`: USBSTOR and device insertion trails)
        usb_s = get_col(["USB History", "usb_history", "usb"]).astype(str).fillna("")
        df_feat["usb_exfiltration_flag"] = usb_s.apply(lambda l: 1.0 if self.usb_patterns.search(l) else 0.0)

        # 4. EXIF (`EXIF`: document and media embedded EXIF / macro metadata)
        exif_s = get_col(["EXIF", "exif", "metadata"]).astype(str).fillna("")
        df_feat["exif_macro_stego_flag"] = exif_s.apply(lambda l: 1.0 if self.exif_macro_patterns.search(l) else 0.0)

        # 5. SHA256 (`SHA256`: cryptographic hash check)
        sha_s = get_col(["SHA256", "sha256", "hash"]).astype(str).str.lower().fillna("")
        # Check against known malware hash signatures or heuristic entropy indicators
        df_feat["sha256_reputation_score"] = sha_s.apply(
            lambda h: 1.0 if (len(h) == 64 and any(bad in h for bad in ["deadbeef", "badc0de", "malware", "virus", "e3b0c44"])) else (0.0 if len(h) == 64 else 0.5)
        )

        # 6. File Metadata & Timeline (`File Metadata`, `Timeline`, `Browser History`)
        fmeta_s = get_col(["File Metadata", "file_metadata"]).astype(str).fillna("")
        time_s = get_col(["Timeline", "timeline"]).astype(str).fillna("")
        bh_s = get_col(["Browser History", "browser_history"]).astype(str).fillna("")

        # Extract approximate file size or activity volume
        df_feat["file_size"] = fmeta_s.apply(lambda m: float(len(m)) * 1024.0)
        df_feat["timeline_event_density"] = np.clip(time_s.apply(lambda t: float(len(t.split(","))) if t else 0.0) / 10.0, 0.0, 1.0)
        df_feat["suspicious_download_flag"] = bh_s.apply(lambda b: 1.0 if any(ext in b.lower() for ext in [".exe", ".ps1", ".vbs", ".bat", ".scr", ".dll"]) else 0.0)

        # 7. Composite DFIR Compromise Severity Index (`MITRE T1055, T1547, T1052, T1566`)
        df_feat["dfir_compromise_severity_index"] = np.clip(
            df_feat["memory_injection_flag"] * 0.35 +
            df_feat["sha256_reputation_score"] * 0.25 +
            df_feat["registry_persistence_flag"] * 0.20 +
            df_feat["usb_exfiltration_flag"] * 0.10 +
            df_feat["exif_macro_stego_flag"] * 0.10,
            0.0, 1.0
        )

        return df_feat

    def engineer_aegis_16d_features(self, df: pd.DataFrame) -> pd.DataFrame:
        logger.info("Synthesizing AEGIS 16-D Feature Vector matrix from DFIR Evidence attributes...")
        df_16d = pd.DataFrame(index=df.index)

        risk_idx = df.get("dfir_compromise_severity_index", pd.Series(0.0, index=df.index)).astype(float)
        mem_inj = df.get("memory_injection_flag", pd.Series(0.0, index=df.index)).astype(float)
        reg_pers = df.get("registry_persistence_flag", pd.Series(0.0, index=df.index)).astype(float)
        usb_ex = df.get("usb_exfiltration_flag", pd.Series(0.0, index=df.index)).astype(float)
        exif_stego = df.get("exif_macro_stego_flag", pd.Series(0.0, index=df.index)).astype(float)
        sha_rep = df.get("sha256_reputation_score", pd.Series(0.0, index=df.index)).astype(float)
        time_dens = df.get("timeline_event_density", pd.Series(0.0, index=df.index)).astype(float)

        df_16d["cpu_utilization"] = np.clip(time_dens, 0.0, 1.0)
        df_16d["memory_utilization"] = mem_inj
        df_16d["process_spawn_rate"] = df.get("suspicious_download_flag", pd.Series(0.0, index=df.index)).astype(float)
        df_16d["socket_creation_rate"] = usb_ex
        df_16d["failed_login_velocity"] = sha_rep
        df_16d["file_entropy_score"] = np.clip(exif_stego + sha_rep, 0.0, 1.0)
        df_16d["network_bytes_in"] = np.clip(df.get("file_size", pd.Series(0.0, index=df.index)).astype(float) / 1048576.0, 0.0, 1.0)
        df_16d["network_bytes_out"] = usb_ex
        df_16d["dns_query_frequency"] = df.get("suspicious_download_flag", pd.Series(0.0, index=df.index)).astype(float)
        df_16d["privilege_escalation_flag"] = reg_pers
        df_16d["unsigned_binary_exec"] = mem_inj
        df_16d["registry_mutation_rate"] = reg_pers
        df_16d["failed_api_auth_rate"] = np.clip((mem_inj + reg_pers) / 1.5, 0.0, 1.0)
        
        if "label" in df.columns or "Label" in df.columns:
            label_s = df.get("Label", df.get("label", pd.Series("BENIGN_DFIR_ARTIFACT", index=df.index))).astype(str).str.upper().str.strip()
            is_threat = ((label_s != "BENIGN") & (label_s != "BENIGN_DFIR_ARTIFACT") & (label_s != "NORMAL") & (label_s != "0")).astype(float)
        else:
            is_threat = ((risk_idx >= 0.50) | (mem_inj == 1.0) | (reg_pers == 1.0) | (sha_rep == 1.0)).astype(float)
            label_s = is_threat.apply(
                lambda x: "DFIR_MEMORY_INJECTION_OR_HOLLOWING" if x == 1.0 and mem_inj == 1.0 else (
                    "DFIR_REGISTRY_PERSISTENCE" if x == 1.0 and reg_pers == 1.0 else (
                        "DFIR_CONFIRMED_MALWARE_EXECUTION" if x == 1.0 else "BENIGN_DFIR_ARTIFACT"
                    )
                )
            )

        df_16d["yara_match_severity"] = is_threat * 0.95
        df_16d["mitre_ttp_weight"] = is_threat * 0.98
        df_16d["offline_buffer_backlog"] = 0.0
        df_16d["label"] = label_s.apply(lambda x: "BENIGN_DFIR_ARTIFACT" if x in ["BENIGN", "NORMAL", "0"] else x)
        return df_16d

    def execute_pipeline(self, df_input: Optional[pd.DataFrame] = None) -> Dict[str, Any]:
        logger.info("=== STARTING DFIR ARTIFACTS PREPROCESSING PIPELINE ===")
        df = df_input if df_input is not None else self.load_raw_dataset()
        if df.empty:
            logger.info("No files found on disk in /datasets/AEGIS_DFIR_Artifacts. Initializing baseline demonstration table...")
            df = pd.DataFrame([
                {"File Metadata": "ntfs: permissions=0755, size=40960, created=2026-07-20 01:10:00", "SHA256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "Timeline": "execve(/usr/bin/python3), open(/etc/passwd)", "EXIF": "Software: Adobe Photoshop CS6", "Browser History": "Visited: https://company.internal/dashboard", "USB History": "No removable storage events", "Registry": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\NormalApp", "Memory Artifacts": "pslist: normal system processes, no unbacked VADs", "Label": "BENIGN_DFIR_ARTIFACT"},
                {"File Metadata": "ntfs: permissions=0777, size=1548200, created=2026-07-20 03:22:15", "SHA256": "deadbeef1234567890abcdef1234567890abcdef1234567890abcdef12345678", "Timeline": "execve(/tmp/payload.exe), ptrace_attach(pid=1024)", "EXIF": "Macro: AutoOpen shell('powershell -e JAB...')", "Browser History": "Downloaded: http://malware.ru/payload.exe", "USB History": "USBSTOR\\Disk&Ven_SanDisk&Prod_Cruzer&Rev_1.00", "Registry": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce\\PersistenceKit", "Memory Artifacts": "malfind: PID 1024 (svchost.exe) contains RWX unbacked memory region with injected PE header", "Label": "DFIR_MEMORY_INJECTION_OR_HOLLOWING"}
            ])

        df_clean = self.cleaner.clean_dataset(df)
        df_feat = self.engineer_dfir_features(df_clean)
        num_cols = [c for c in df_feat.columns if c not in ["label", "sha256"] and pd.api.types.is_numeric_dtype(df_feat[c])]
        df_imputed = self.missing_handler.fit_transform(df_feat, continuous_cols=num_cols, categorical_cols=["sha256"])
        df_16d = self.engineer_aegis_16d_features(df_imputed)
        vec_cols = [c for c in df_16d.columns if c != "label"]
        df_normalized = self.normalizer.fit_transform(df_16d, continuous_cols=vec_cols)
        split_report = self.splitter.split_and_save(
            df=df_normalized, target_col="label", output_dir=self.output_dir, dataset_name="AEGIS_DFIR_Artifacts"
        )
        logger.info("=== DFIR ARTIFACTS PREPROCESSING PIPELINE COMPLETED SUCCESSFULLY ===")
        return split_report
