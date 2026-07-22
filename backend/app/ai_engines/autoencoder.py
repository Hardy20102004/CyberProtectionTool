import torch
import torch.nn as nn
import torch.optim as optim
import numpy as np
import logging
import os
from app.core.config import settings

logger = logging.getLogger("aegis.ai.autoencoder")

class PyTorchAutoencoderModule(nn.Module):
    def __init__(self, input_dim=16, latent_dim=4):
        super(PyTorchAutoencoderModule, self).__init__()
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, 12),
            nn.ReLU(),
            nn.Linear(12, 8),
            nn.ReLU(),
            nn.Linear(8, latent_dim),
            nn.ReLU()
        )
        self.decoder = nn.Sequential(
            nn.Linear(latent_dim, 8),
            nn.ReLU(),
            nn.Linear(8, 12),
            nn.ReLU(),
            nn.Linear(12, input_dim)
        )

    def forward(self, x):
        encoded = self.encoder(x)
        decoded = self.decoder(encoded)
        return decoded

class ZeroDayAutoencoder:
    """
    Tier 2 Deep Neural Network: Autoencoder trained purely on benign baseline feature distributions.
    When zero-day anomalies or fileless rootkits occur, reconstruction error (MSE) exceeds threshold.
    """
    def __init__(self, input_dim=16, threshold=0.08):
        self.model = PyTorchAutoencoderModule(input_dim=input_dim)
        self.criterion = nn.MSELoss()
        self.threshold = threshold
        self.is_trained = False

    def train_baseline(self):
        """
        Trains the Autoencoder on 2,000 synthetic benign feature vectors.
        """
        torch.manual_seed(42)
        np.random.seed(42)

        # Generate normal operating distributions normalized roughly between 0 and 1
        benign_data = np.random.normal(loc=0.3, scale=0.15, size=(2000, 16)).astype(np.float32)
        benign_data = np.clip(benign_data, 0.0, 1.0)
        tensor_data = torch.tensor(benign_data)

        optimizer = optim.Adam(self.model.parameters(), lr=0.01)
        self.model.train()

        for epoch in range(25):
            optimizer.zero_grad()
            outputs = self.model(tensor_data)
            loss = self.criterion(outputs, tensor_data)
            loss.backward()
            optimizer.step()

        self.model.eval()
        self.is_trained = True
        logger.info("PyTorch Zero-Day Autoencoder trained on benign baseline distribution.")
        self.save_weights()

    def save_weights(self):
        os.makedirs(settings.AI_MODEL_PATH, exist_ok=True)
        torch.save(self.model.state_dict(), os.path.join(settings.AI_MODEL_PATH, "autoencoder.pth"))
        logger.info("ZeroDayAutoencoder weights saved to disk.")

    def load_weights(self) -> bool:
        model_path = os.path.join(settings.AI_MODEL_PATH, "autoencoder.pth")
        if os.path.exists(model_path):
            self.model.load_state_dict(torch.load(model_path))
            self.model.eval()
            self.is_trained = True
            logger.info("ZeroDayAutoencoder weights loaded from disk.")
            return True
        return False

    def evaluate_vector(self, feature_vector: np.ndarray) -> tuple:
        """
        Returns (mse_loss: float, is_zero_day_anomaly: bool).
        """
        if not self.is_trained:
            if not self.load_weights():
                self.train_baseline()

        # Normalize input vector roughly into [0.0, 1.0] range to match autoencoder scales
        norm_vec = np.clip(feature_vector / np.array([5.0, 5.0, 1000.0, 6.0, 1.0, 65535.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 25.0], dtype=np.float32), 0.0, 1.0)
        
        self.model.eval()
        with torch.no_grad():
            tensor_in = torch.tensor(norm_vec, dtype=torch.float32).unsqueeze(0)
            tensor_out = self.model(tensor_in)
            loss = self.criterion(tensor_out, tensor_in).item()

        is_anomaly = loss > self.threshold
        return float(loss), bool(is_anomaly)
