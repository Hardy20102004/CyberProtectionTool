import numpy as np
from sklearn.ensemble import IsolationForest
import math
import logging
import os
import joblib
from app.core.config import settings

logger = logging.getLogger("aegis.ai.scorer")

xgb_available = False
try:
    import xgboost as xgb
    xgb_available = True
except Exception as e:
    logger.warning(f"[AEGIS XGBOOST NOTICE] XGBoost library unavailable ({e}). Using high-speed Isolation Forest & PyTorch Autoencoder ensemble.")

class AnomalyScorer:
    """
    Tier 1 Machine Learning Engine: Feature extraction + Isolation Forest structural deviation
    + XGBoost supervised attack signature classification (or statistical heuristic fallback).
    """
    def __init__(self):
        self.if_model = IsolationForest(n_estimators=100, contamination=0.05, random_state=42)
        if xgb_available:
            self.xgb_model = xgb.XGBClassifier(n_estimators=50, max_depth=4, learning_rate=0.1, random_state=42)
        else:
            self.xgb_model = None
        self.is_trained = False

    def _extract_features(self, event: dict) -> np.ndarray:
        """
        Extracts a 16-dimensional continuous/categorical feature vector from raw telemetry:
        [
          0: severity_level (1-5),
          1: process_name_entropy,
          2: command_line_length,
          3: command_line_entropy,
          4: is_suspicious_process (powershell, bash, procdump, cmd, wscript),
          5: destination_port (0 if none),
          6: is_privileged_port (<1024),
          7: is_external_ip,
          8: has_file_hash (1/0),
          9: has_mitre_technique (1/0),
          10: is_network_event (1/0),
          11: is_process_event (1/0),
          12: is_file_event (1/0),
          13: command_has_encoded_flag (1/0 e.g., -enc, base64),
          14: command_has_download (1/0 e.g., curl, wget, IEX, Net.WebClient),
          15: severity_squared
        ]
        """
        def shannon_entropy(s: str) -> float:
            if not s:
                return 0.0
            prob = [float(s.count(c)) / len(s) for c in dict.fromkeys(list(s))]
            return -sum([p * math.log(p) / math.log(2.0) for p in prob])

        severity = float(event.get("severity_level", 1))
        proc_name = str(event.get("process_name") or "")
        cmd = str(event.get("command_line") or "")
        dest_port = float(event.get("destination_port") or 0)
        dest_ip = str(event.get("destination_ip") or "")
        file_hash = str(event.get("file_hash") or "")
        mitre = str(event.get("mitre_technique") or "")
        evt_type = str(event.get("event_type") or "").upper()

        suspicious_procs = {"powershell", "bash", "procdump", "cmd", "wscript", "cscript", "mimikatz", "netstat", "whoami"}
        is_susp_proc = 1.0 if any(sp in proc_name.lower() for sp in suspicious_procs) else 0.0

        is_priv_port = 1.0 if 0 < dest_port < 1024 else 0.0
        is_ext_ip = 1.0 if dest_ip and not (dest_ip.startswith("10.") or dest_ip.startswith("192.168.") or dest_ip.startswith("172.16.")) else 0.0
        has_hash = 1.0 if file_hash else 0.0
        has_mitre = 1.0 if mitre else 0.0

        is_net = 1.0 if "NETWORK" in evt_type else 0.0
        is_proc = 1.0 if "PROCESS" in evt_type else 0.0
        is_file = 1.0 if "FILE" in evt_type else 0.0

        cmd_lower = cmd.lower()
        has_enc = 1.0 if ("-enc" in cmd_lower or "-encodedcommand" in cmd_lower or "base64" in cmd_lower) else 0.0
        has_dl = 1.0 if ("curl" in cmd_lower or "wget" in cmd_lower or "iex" in cmd_lower or "downloadstring" in cmd_lower) else 0.0

        features = np.array([
            severity,
            shannon_entropy(proc_name),
            len(cmd),
            shannon_entropy(cmd),
            is_susp_proc,
            dest_port,
            is_priv_port,
            is_ext_ip,
            has_hash,
            has_mitre,
            is_net,
            is_proc,
            is_file,
            has_enc,
            has_dl,
            severity ** 2
        ], dtype=np.float32)

        return features

    def train_baseline(self):
        """
        Generates 1,000 synthetic benign baseline events and 200 attack events to initialize both IF & XGBoost.
        """
        np.random.seed(42)
        # Benign features distribution (low severity, benign procs, standard ports)
        benign_X = []
        for _ in range(1000):
            benign_X.append([
                np.random.choice([1.0, 2.0]), # severity
                np.random.uniform(1.5, 3.2),  # proc entropy
                np.random.uniform(10, 80),    # cmd length
                np.random.uniform(2.0, 3.8),  # cmd entropy
                0.0,                          # is suspicious proc
                np.random.choice([80.0, 443.0, 8080.0, 0.0]), # dest port
                0.0,                          # is priv port
                0.0,                          # is ext ip
                np.random.choice([0.0, 1.0]), # has hash
                0.0,                          # has mitre
                np.random.choice([0.0, 1.0]), # is net
                np.random.choice([0.0, 1.0]), # is proc
                np.random.choice([0.0, 1.0]), # is file
                0.0,                          # has enc
                0.0,                          # has dl
                np.random.choice([1.0, 4.0])  # severity squared
            ])
        benign_X = np.array(benign_X, dtype=np.float32)

        # Attack features distribution (high severity, encoded strings, external IPs, MITRE flags)
        attack_X = []
        for _ in range(200):
            attack_X.append([
                np.random.choice([4.0, 5.0]), # severity
                np.random.uniform(3.5, 4.8),  # proc entropy
                np.random.uniform(150, 600),  # cmd length
                np.random.uniform(4.2, 5.5),  # cmd entropy
                1.0,                          # is suspicious proc
                np.random.choice([4444.0, 1337.0, 6666.0, 8888.0]), # dest port
                0.0,                          # is priv port
                1.0,                          # is ext ip
                1.0,                          # has hash
                1.0,                          # has mitre
                1.0,                          # is net
                1.0,                          # is proc
                0.0,                          # is file
                np.random.choice([0.0, 1.0]), # has enc
                1.0,                          # has dl
                np.random.choice([16.0, 25.0])# severity squared
            ])
        attack_X = np.array(attack_X, dtype=np.float32)

        # Train Isolation Forest on purely benign + few outliers
        combined_if_X = np.vstack([benign_X, attack_X[:50]])
        self.if_model.fit(combined_if_X)

        # Train XGBoost classifier (0=benign, 1=attack) if available
        if self.xgb_model is not None:
            xgb_X = np.vstack([benign_X, attack_X])
            xgb_y = np.hstack([np.zeros(len(benign_X)), np.ones(len(attack_X))])
            self.xgb_model.fit(xgb_X, xgb_y)
        self.is_trained = True
        self.save_weights()

    def save_weights(self):
        os.makedirs(settings.AI_MODEL_PATH, exist_ok=True)
        joblib.dump(self.if_model, os.path.join(settings.AI_MODEL_PATH, "if_model.joblib"))
        if self.xgb_model is not None:
            joblib.dump(self.xgb_model, os.path.join(settings.AI_MODEL_PATH, "xgb_model.joblib"))
        logger.info("AnomalyScorer weights saved to disk.")

    def load_weights(self) -> bool:
        if_path = os.path.join(settings.AI_MODEL_PATH, "if_model.joblib")
        xgb_path = os.path.join(settings.AI_MODEL_PATH, "xgb_model.joblib")
        if os.path.exists(if_path):
            self.if_model = joblib.load(if_path)
            if self.xgb_model is not None and os.path.exists(xgb_path):
                self.xgb_model = joblib.load(xgb_path)
            self.is_trained = True
            logger.info("AnomalyScorer weights loaded from disk.")
            return True
        return False

    def score_event(self, event: dict) -> tuple:
        """
        Returns (isolation_forest_anomaly_score [0.0-1.0], xgboost_attack_probability [0.0-1.0], feature_vector).
        """
        if not self.is_trained:
            if not self.load_weights():
                self.train_baseline()

        vec = self._extract_features(event).reshape(1, -1)
        
        # Isolation Forest decision function returns negative values for outliers (-0.5 to 0.5 roughly)
        if_raw = self.if_model.decision_function(vec)[0]
        # Map decision function to anomaly score (lower raw = higher anomaly score)
        if_score = max(0.0, min(1.0, (0.2 - if_raw) / 0.6))

        # XGBoost probability of attack class (class 1) or heuristic estimate
        if self.xgb_model is not None:
            xgb_probs = self.xgb_model.predict_proba(vec)[0]
            xgb_score = float(xgb_probs[1]) if len(xgb_probs) > 1 else 0.0
        else:
            # Statistical fallback: weighted combination of severity squared and suspicious indicators
            xgb_score = max(0.0, min(1.0, float(if_score * 0.7 + (vec[0, 0] / 5.0) * 0.3)))

        return float(if_score), float(xgb_score), vec[0]
