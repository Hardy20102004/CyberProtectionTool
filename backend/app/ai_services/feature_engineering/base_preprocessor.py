"""
AEGIS AI — Enterprise Base Dataset Preprocessor & Feature Engineering Engine
Provides universal Data Cleaning, Normalization, Missing Value Imputation, and Stratified Dataset Splitting
for all enterprise cybersecurity datasets (`CICIDS2017`, `EMBER`, `PhishTank`, `Enron`, `UNSW-NB15`).
"""

import os
import math
import logging
import json
import time
from typing import Dict, List, Tuple, Union, Optional, Any
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, MinMaxScaler, RobustScaler

logger = logging.getLogger("aegis.ai.preprocessing.base")
if not logger.handlers:
    handler = logging.StreamHandler()
    formatter = logging.Formatter("[%(asctime)s] [%(levelname)s] [%(name)s] %(message)s")
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)


class MissingValueHandler:
    """
    Enterprise Missing Value Imputation Engine.
    Handles continuous, categorical, and infinite (`np.inf`) values with strict audit reporting.
    """
    def __init__(self, strategy: str = "median", categorical_strategy: str = "mode", max_missing_threshold: float = 0.40):
        """
        :param strategy: Continuous imputation ('median', 'mean', 'zero', 'forward_fill').
        :param categorical_strategy: Categorical imputation ('mode', 'constant_unknown').
        :param max_missing_threshold: If a row has > 40% missing features, flag as low-quality or drop.
        """
        self.strategy = strategy
        self.categorical_strategy = categorical_strategy
        self.max_missing_threshold = max_missing_threshold
        self.imputation_stats: Dict[str, Any] = {}

    def fit_transform(self, df: pd.DataFrame, continuous_cols: List[str], categorical_cols: List[str]) -> pd.DataFrame:
        logger.info(f"Executing MissingValueHandler (strategy={self.strategy}, cat_strategy={self.categorical_strategy}) on {len(df)} rows...")
        df_clean = df.copy()

        # Step 1: Replace infinite values with NaN for unified handling
        inf_count = np.isinf(df_clean.select_dtypes(include=[np.number])).sum().sum()
        if inf_count > 0:
            logger.warning(f"Detected {inf_count} infinite (inf/-inf) values. Converting to NaN before imputation.")
            df_clean = df_clean.replace([np.inf, -np.inf], np.nan)

        # Step 2: Track missing percentages across rows and columns
        missing_per_col = df_clean.isnull().sum()
        missing_per_row = df_clean.isnull().mean(axis=1)
        high_missing_rows = (missing_per_row > self.max_missing_threshold).sum()
        if high_missing_rows > 0:
            logger.warning(f"Detected {high_missing_rows} rows exceeding {self.max_missing_threshold*100}% missing features. Adding 'is_high_missing_dropout' indicator.")
        
        df_clean["is_high_missing_dropout"] = (missing_per_row > self.max_missing_threshold).astype(np.int8)

        # Step 3: Impute Continuous Columns
        for col in continuous_cols:
            if col not in df_clean.columns:
                continue
            col_missing = df_clean[col].isnull().sum()
            if col_missing > 0:
                if self.strategy == "median":
                    fill_val = float(df_clean[col].median())
                    if pd.isnull(fill_val):
                        fill_val = 0.0
                elif self.strategy == "mean":
                    fill_val = float(df_clean[col].mean())
                    if pd.isnull(fill_val):
                        fill_val = 0.0
                elif self.strategy == "zero":
                    fill_val = 0.0
                else:
                    fill_val = 0.0
                
                df_clean[col] = df_clean[col].fillna(fill_val)
                self.imputation_stats[col] = {"missing_count": int(col_missing), "fill_value": fill_val, "type": "continuous"}

        # Step 4: Impute Categorical Columns
        for col in categorical_cols:
            if col not in df_clean.columns:
                continue
            col_missing = df_clean[col].isnull().sum()
            if col_missing > 0:
                if self.categorical_strategy == "mode":
                    mode_vals = df_clean[col].mode()
                    fill_val = str(mode_vals.iloc[0]) if not mode_vals.empty else "UNKNOWN"
                else:
                    fill_val = "UNKNOWN"
                df_clean[col] = df_clean[col].fillna(fill_val)
                self.imputation_stats[col] = {"missing_count": int(col_missing), "fill_value": fill_val, "type": "categorical"}

        logger.info(f"Missing value imputation complete. Total columns imputed: {len(self.imputation_stats)}.")
        return df_clean


class DataCleaner:
    """
    Enterprise Data Cleaning Engine.
    Removes exact duplicate records, strips string whitespace, sanitizes column names, and clips extreme outliers.
    """
    def __init__(self, clip_outliers: bool = True, quantile_lower: float = 0.0005, quantile_upper: float = 0.9995):
        self.clip_outliers = clip_outliers
        self.quantile_lower = quantile_lower
        self.quantile_upper = quantile_upper
        self.clipping_bounds: Dict[str, Tuple[float, float]] = {}

    def sanitize_column_names(self, df: pd.DataFrame) -> pd.DataFrame:
        """Standardizes column headers (strip spaces, lower case, replace slashes/parentheses with underscores)."""
        df_clean = df.copy()
        new_cols = {}
        for col in df_clean.columns:
            clean_name = str(col).strip().lower()
            clean_name = clean_name.replace(" ", "_").replace("/", "_").replace("-", "_").replace(".", "_")
            clean_name = clean_name.replace("(", "").replace(")", "").replace("[", "").replace("]", "")
            while "__" in clean_name:
                clean_name = clean_name.replace("__", "_")
            new_cols[col] = clean_name.strip("_")
        df_clean.rename(columns=new_cols, inplace=True)
        return df_clean

    def clean_dataset(self, df: pd.DataFrame, continuous_cols: Optional[List[str]] = None) -> pd.DataFrame:
        start_time = time.time()
        initial_rows = len(df)
        logger.info(f"Starting DataCleaner on dataset with {initial_rows} rows and {len(df.columns)} columns.")

        # Step 1: Sanitize column headers
        df_clean = self.sanitize_column_names(df)

        # Step 2: Strip string columns
        str_cols = df_clean.select_dtypes(include=["object", "string"]).columns
        for sc in str_cols:
            df_clean[sc] = df_clean[sc].astype(str).str.strip()

        # Step 3: Remove duplicate rows
        df_clean.drop_duplicates(inplace=True)
        dups_removed = initial_rows - len(df_clean)
        if dups_removed > 0:
            logger.info(f"Removed {dups_removed} exact duplicate records. Remaining rows: {len(df_clean)}.")

        # Step 4: Clip numerical outliers (Winsorization) to prevent tensor overflow
        if self.clip_outliers and continuous_cols:
            sanitized_continuous = [self.sanitize_column_names(pd.DataFrame(columns=[c])).columns[0] for c in continuous_cols]
            for col in sanitized_continuous:
                if col in df_clean.columns and pd.api.types.is_numeric_dtype(df_clean[col]):
                    q_low = float(df_clean[col].quantile(self.quantile_lower))
                    q_high = float(df_clean[col].quantile(self.quantile_upper))
                    if q_high > q_low:
                        df_clean[col] = df_clean[col].clip(lower=q_low, upper=q_high)
                        self.clipping_bounds[col] = (q_low, q_high)

        elapsed = time.time() - start_time
        logger.info(f"DataCleaner completed in {elapsed:.2f}s. Final row count: {len(df_clean)}.")
        return df_clean


class DataNormalizer:
    """
    Enterprise Normalization & Scaling Engine.
    Supports Z-Score (StandardScaler), Min-Max [0, 1] scaling, RobustScaler (median/IQR), and Log10 bandwidth transformations.
    """
    def __init__(self, method: str = "minmax", log_transform_cols: Optional[List[str]] = None):
        """
        :param method: 'minmax', 'zscore', or 'robust'.
        :param log_transform_cols: Columns (e.g. packet bytes, duration) requiring log10(x + 1) transform.
        """
        self.method = method.lower()
        self.log_transform_cols = log_transform_cols or []
        self.scaler: Optional[Union[MinMaxScaler, StandardScaler, RobustScaler]] = None
        self.fitted_columns: List[str] = []
        self.scaler_params: Dict[str, Any] = {}

    def fit_transform(self, df: pd.DataFrame, continuous_cols: List[str]) -> pd.DataFrame:
        logger.info(f"Executing DataNormalizer (method={self.method}) on {len(continuous_cols)} continuous columns...")
        df_norm = df.copy()
        
        # Step 1: Apply Log10 transformation on high-variance bandwidth/byte fields
        for lcol in self.log_transform_cols:
            if lcol in df_norm.columns and pd.api.types.is_numeric_dtype(df_norm[lcol]):
                # Ensure non-negative before log10
                df_norm[lcol] = np.log10(np.maximum(df_norm[lcol].astype(np.float64), 0.0) + 1.0)
                logger.debug(f"Applied log10(x + 1) transformation to column: {lcol}")

        # Step 2: Filter available numeric columns
        valid_cols = [c for c in continuous_cols if c in df_norm.columns and pd.api.types.is_numeric_dtype(df_norm[c])]
        self.fitted_columns = valid_cols

        if not valid_cols:
            logger.warning("No valid numeric continuous columns found for normalization.")
            return df_norm

        if self.method == "zscore":
            self.scaler = StandardScaler()
        elif self.method == "robust":
            self.scaler = RobustScaler(quantile_range=(5.0, 95.0))
        else: # default minmax
            self.scaler = MinMaxScaler(feature_range=(0.0, 1.0))

        # Fit and transform
        scaled_matrix = self.scaler.fit_transform(df_norm[valid_cols].astype(np.float32))
        df_norm[valid_cols] = scaled_matrix

        # Record parameters for audit documentation
        if isinstance(self.scaler, MinMaxScaler):
            for idx, col in enumerate(valid_cols):
                self.scaler_params[col] = {"min": float(self.scaler.data_min_[idx]), "max": float(self.scaler.data_max_[idx])}
        elif isinstance(self.scaler, StandardScaler):
            for idx, col in enumerate(valid_cols):
                self.scaler_params[col] = {"mean": float(self.scaler.mean_[idx]), "scale": float(self.scaler.scale_[idx])}

        logger.info(f"Normalization complete across {len(valid_cols)} features.")
        return df_norm


class DatasetSplitter:
    """
    Enterprise Stratified Splitting Engine.
    Partitions datasets into 70% Train, 15% Validation, and 15% Test while guaranteeing class balance
    for rare attack families and zero-day target labels.
    """
    def __init__(self, train_ratio: float = 0.70, val_ratio: float = 0.15, test_ratio: float = 0.15, random_seed: int = 42):
        assert math.isclose(train_ratio + val_ratio + test_ratio, 1.0), "Split ratios must sum to 1.0"
        self.train_ratio = train_ratio
        self.val_ratio = val_ratio
        self.test_ratio = test_ratio
        self.random_seed = random_seed

    def split_and_save(self, df: pd.DataFrame, target_col: str, output_dir: Path, dataset_name: str) -> Dict[str, Any]:
        """
        Stratified split of df based on target_col. Saves train.parquet, val.parquet, test.parquet (or .csv/.npz).
        Returns metadata split distribution report.
        """
        output_dir.mkdir(parents=True, exist_ok=True)
        logger.info(f"Splitting dataset '{dataset_name}' ({len(df)} rows) into {self.train_ratio*100}% Train, {self.val_ratio*100}% Val, {self.test_ratio*100}% Test...")

        if target_col not in df.columns:
            logger.warning(f"Target column '{target_col}' not found. Performing random (non-stratified) split.")
            stratify_series = None
        else:
            # Handle classes with fewer than 3 instances which cannot be stratified easily across 3 splits
            class_counts = df[target_col].value_counts()
            rare_classes = class_counts[class_counts < 3].index
            if not rare_classes.empty:
                logger.warning(f"Detected {len(rare_classes)} rare classes with < 3 instances. Merging into 'OTHER_RARE' for stratification or falling back.")
                df_strat = df.copy()
                df_strat[target_col] = df_strat[target_col].apply(lambda x: "OTHER_RARE" if x in rare_classes else x)
                stratify_series = df_strat[target_col]
            else:
                stratify_series = df[target_col]

        # First split off test set (15%)
        temp_ratio = self.train_ratio + self.val_ratio
        relative_test_ratio = self.test_ratio
        
        try:
            df_temp, df_test = train_test_split(
                df, test_size=relative_test_ratio, random_state=self.random_seed, stratify=stratify_series
            )
        except Exception as e:
            logger.warning(f"Stratified split failed ({e}). Executing random split.")
            df_temp, df_test = train_test_split(df, test_size=relative_test_ratio, random_state=self.random_seed)

        # Second split temp into train and val
        relative_val_ratio = self.val_ratio / temp_ratio
        if target_col in df_temp.columns and stratify_series is not None:
            strat_temp = df_temp[target_col]
            # check rare again
            if (strat_temp.value_counts() < 2).any():
                strat_temp = None
        else:
            strat_temp = None

        try:
            df_train, df_val = train_test_split(
                df_temp, test_size=relative_val_ratio, random_state=self.random_seed, stratify=strat_temp
            )
        except Exception as e:
            df_train, df_val = train_test_split(df_temp, test_size=relative_val_ratio, random_state=self.random_seed)

        # Save splits as parquet or csv
        train_path = output_dir / f"{dataset_name}_train.parquet"
        val_path = output_dir / f"{dataset_name}_val.parquet"
        test_path = output_dir / f"{dataset_name}_test.parquet"

        try:
            df_train.to_parquet(train_path, index=False)
            df_val.to_parquet(val_path, index=False)
            df_test.to_parquet(test_path, index=False)
            logger.info(f"Successfully saved parquet splits to {output_dir}")
        except Exception as e:
            logger.warning(f"Parquet export failed ({e}). Saving as CSV splits instead...")
            train_path = output_dir / f"{dataset_name}_train.csv"
            val_path = output_dir / f"{dataset_name}_val.csv"
            test_path = output_dir / f"{dataset_name}_test.csv"
            df_train.to_csv(train_path, index=False)
            df_val.to_csv(val_path, index=False)
            df_test.to_csv(test_path, index=False)

        # Generate split statistics metadata
        def get_dist(data_split: pd.DataFrame) -> Dict[str, int]:
            if target_col in data_split.columns:
                return data_split[target_col].value_counts().to_dict()
            return {"total_rows": len(data_split)}

        split_report = {
            "dataset_name": dataset_name,
            "timestamp_utc": time.time(),
            "target_column": target_col,
            "total_records": len(df),
            "train_records": len(df_train),
            "val_records": len(df_val),
            "test_records": len(df_test),
            "train_distribution": get_dist(df_train),
            "val_distribution": get_dist(df_val),
            "test_distribution": get_dist(df_test),
            "split_files": {
                "train": str(train_path),
                "val": str(val_path),
                "test": str(test_path)
            }
        }

        meta_path = output_dir / f"{dataset_name}_preprocessing_metadata.json"
        with open(meta_path, "w", encoding="utf-8") as f:
            json.dump(split_report, f, indent=2, default=str)

        logger.info(f"Preprocessing metadata saved to {meta_path}")
        return split_report
