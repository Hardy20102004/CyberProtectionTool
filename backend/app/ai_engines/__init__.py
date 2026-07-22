from app.ai_engines.anomaly_scorer import AnomalyScorer
from app.ai_engines.autoencoder import ZeroDayAutoencoder
from app.ai_engines.nlp_copilot import AiCopilot
import logging

logger = logging.getLogger("aegis.ai")

class AiManager:
    """
    Unified AI & Machine Learning Manager combining Tier 1 IsolationForest/XGBoost,
    Tier 2 PyTorch Zero-Day Autoencoder, and Tier 3 NLP Copilot.
    Generates synthetic training baselines on startup if weights not present.
    """
    def __init__(self):
        self.anomaly_scorer = AnomalyScorer()
        self.autoencoder = ZeroDayAutoencoder()
        self.copilot = AiCopilot()
        self._initialized = False

    def initialize_models(self):
        if not self._initialized:
            logger.info("Initializing baseline AI threat engines (Isolation Forest, XGBoost, PyTorch Autoencoder)...")
            if not self.anomaly_scorer.load_weights():
                self.anomaly_scorer.train_baseline()
            if not self.autoencoder.load_weights():
                self.autoencoder.train_baseline()
            self._initialized = True
            logger.info("All AI Threat Inference Engines ready for zero-day and TTP scoring.")

    def evaluate_telemetry(self, event: dict) -> dict:
        if not self._initialized:
            self.initialize_models()

        # Extract features and get scores from both tiers
        if_score, xgb_score, features = self.anomaly_scorer.score_event(event)
        ae_loss, is_zero_day = self.autoencoder.evaluate_vector(features)

        # Composite anomaly score (weighted average)
        # Autoencoder MSE normalization around 0.10 threshold
        norm_ae_score = min(1.0, ae_loss / 0.15)
        composite_score = round((if_score * 0.35) + (xgb_score * 0.35) + (norm_ae_score * 0.30), 2)

        risk_level = "LOW"
        if composite_score >= 0.88 or is_zero_day:
            risk_level = "CRITICAL"
        elif composite_score >= 0.70:
            risk_level = "HIGH"
        elif composite_score >= 0.50:
            risk_level = "MEDIUM"

        return {
            "composite_score": composite_score,
            "isolation_forest_score": round(if_score, 2),
            "xgboost_probability": round(xgb_score, 2),
            "autoencoder_mse_loss": round(ae_loss, 4),
            "is_zero_day_anomaly": is_zero_day,
            "risk_level": risk_level,
            "features_vector": features.tolist()
        }

ai_manager = AiManager()

def get_ai_manager() -> AiManager:
    if not ai_manager._initialized:
        ai_manager.initialize_models()
    return ai_manager
