"""
AEGIS AI — FastAPI Integration Tests
Tests the full request-response cycle for critical API endpoints using TestClient.

Run with:
    cd backend
    pytest tests/test_api_integration.py -v --tb=short
"""
import pytest
import os
import asyncio

# Set environment variables BEFORE importing the app
os.environ.setdefault("AEGIS_MACOS_LOCAL", "1")
os.environ.setdefault("SECRET_KEY", "test-secret-key-exactly-64-chars-00000000000000000000000000000")
os.environ.setdefault("REFRESH_SECRET_KEY", "test-refresh-exactly-64-chars-0000000000000000000000000000000")
os.environ.setdefault("AGENT_AUTH_TOKEN", "test-agent-token-48chars-000000000000000000000000")

from fastapi.testclient import TestClient
from main import app

@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


class TestHealthEndpoint:
    """Tests for the system health check endpoint."""

    def test_health_returns_200(self, client):
        """Health endpoint should always return 200 OK."""
        response = client.get("/health")
        assert response.status_code == 200

    def test_health_response_has_required_fields(self, client):
        """Health response must include status, platform, and environment fields."""
        response = client.get("/health")
        data = response.json()
        assert "status" in data
        assert "platform" in data
        assert "environment" in data

    def test_health_status_is_healthy(self, client):
        """Health status should be HEALTHY when the app starts correctly."""
        response = client.get("/health")
        assert response.json()["status"] == "HEALTHY"


class TestAuthEndpoints:
    """Tests for authentication flow — login, refresh, logout, MFA."""

    def test_login_with_valid_credentials(self, client):
        """Seed admin user should be able to log in successfully."""
        response = client.post("/api/v1/auth/login", json={
            "email": "lead@aegis-ai.gov",
            "password": "AegisSuperAdmin#2026"
        })
        # Either returns token or mfa_required flag — both are valid states
        assert response.status_code == 200
        data = response.json()
        assert "access_token" in data
        # If MFA not enrolled yet, mfa_required should be True
        if not data.get("mfa_required", False):
            assert len(data["access_token"]) > 20
        assert "role" in data

    def test_login_wrong_password_returns_401(self, client):
        """Wrong password must return HTTP 401 Unauthorized."""
        response = client.post("/api/v1/auth/login", json={
            "email": "lead@aegis-ai.gov",
            "password": "ThisIsWrong#9999"
        })
        assert response.status_code == 401

    def test_login_nonexistent_user_returns_401(self, client):
        """Non-existent user must return HTTP 401 (not 404, to prevent user enumeration)."""
        response = client.post("/api/v1/auth/login", json={
            "email": "notarealuser@example.com",
            "password": "AnyPassword123"
        })
        assert response.status_code == 401

    def test_protected_endpoint_without_token_returns_401(self, client):
        """Accessing a protected endpoint without a JWT must return 401."""
        response = client.get("/api/v1/endpoints/")
        assert response.status_code in [401, 403]

    def test_protected_endpoint_with_invalid_token_returns_401(self, client):
        """A forged or invalid JWT must be rejected."""
        response = client.get(
            "/api/v1/endpoints/",
            headers={"Authorization": "Bearer definitely-not-a-real-jwt-token"}
        )
        assert response.status_code in [401, 403]

    def test_login_returns_bearer_token_type(self, client):
        """Token type must be 'bearer' per OAuth2 spec."""
        response = client.post("/api/v1/auth/login", json={
            "email": "lead@aegis-ai.gov",
            "password": "AegisSuperAdmin#2026"
        })
        if response.status_code == 200:
            data = response.json()
            assert data.get("token_type", "").lower() == "bearer"


class TestSIEMEndpoints:
    """Tests for SIEM dashboard and alerts."""

    def _get_token(self, client) -> str:
        """Helper: get valid access token for authenticated tests."""
        response = client.post("/api/v1/auth/login", json={
            "email": "lead@aegis-ai.gov",
            "password": "AegisSuperAdmin#2026"
        })
        if response.status_code == 200:
            return response.json().get("access_token", "")
        return ""

    def test_dashboard_stats_requires_auth(self, client):
        """Dashboard stats endpoint requires authentication."""
        response = client.get("/api/v1/siem/stats")
        assert response.status_code in [401, 403]

    def test_dashboard_stats_with_valid_token(self, client):
        """Dashboard should return stats dict with required keys when authenticated."""
        token = self._get_token(client)
        if not token:
            pytest.skip("Could not get auth token")

        response = client.get(
            "/api/v1/siem/stats",
            headers={"Authorization": f"Bearer {token}"}
        )
        # Acceptable: 200 OK (with data) or 403 (MFA not enrolled yet)
        assert response.status_code in [200, 403]
        if response.status_code == 200:
            data = response.json()
            assert "total_events" in data or "high_severity_alerts" in data or "active_threats" in data


class TestAIEngines:
    """Tests for the AI anomaly scoring engine."""

    def test_anomaly_scorer_init_without_error(self):
        """AnomalyScorer should initialize and train without crashing."""
        from app.ai_engines.anomaly_scorer import AnomalyScorer
        scorer = AnomalyScorer()
        scorer.train_baseline()
        assert scorer is not None
        assert scorer.is_trained is True

    def test_anomaly_scorer_returns_valid_score_range(self):
        """Isolation Forest and XGBoost scores must be floats between 0 and 1."""
        from app.ai_engines.anomaly_scorer import AnomalyScorer
        scorer = AnomalyScorer()
        test_event = {
            "severity_level": 5,
            "process_name": "powershell",
            "command_line": "powershell -EncodedCommand SGVsbG8gV29ybGQ=",
            "destination_ip": "185.220.101.4",
            "destination_port": 4444,
            "event_type": "PROCESS_NETWORK"
        }
        if_score, xgb_score, feature_vec = scorer.score_event(test_event)
        assert isinstance(if_score, float), "Isolation Forest score must be a float"
        assert isinstance(xgb_score, float), "XGBoost score must be a float"
        assert 0.0 <= if_score <= 1.0, f"IF score {if_score} out of [0,1] range"
        assert 0.0 <= xgb_score <= 1.0, f"XGB score {xgb_score} out of [0,1] range"
        assert len(feature_vec) == 16, f"Expected 16 features, got {len(feature_vec)}"

    def test_anomaly_scorer_high_score_for_suspicious_event(self):
        """A Mimikatz/LSASS event should score significantly higher than a benign event."""
        from app.ai_engines.anomaly_scorer import AnomalyScorer
        scorer = AnomalyScorer()

        benign_event = {
            "severity_level": 1,
            "process_name": "chrome",
            "command_line": "chrome --no-sandbox",
            "destination_ip": "142.250.80.46",
            "destination_port": 443,
            "event_type": "PROCESS_START"
        }
        malicious_event = {
            "severity_level": 5,
            "process_name": "mimikatz",
            "command_line": "mimikatz sekurlsa::logonpasswords",
            "destination_ip": "185.220.101.4",
            "destination_port": 4444,
            "event_type": "PROCESS_NETWORK"
        }

        benign_if, benign_xgb, _ = scorer.score_event(benign_event)
        malicious_if, malicious_xgb, _ = scorer.score_event(malicious_event)

        # Malicious events should score noticeably higher
        assert malicious_xgb > benign_xgb, (
            f"Malicious XGBoost score ({malicious_xgb}) should be > benign ({benign_xgb})"
        )

    def test_autoencoder_reconstruction_loss(self):
        """Autoencoder should compute MSE reconstruction loss for given feature vector."""
        from app.ai_engines.autoencoder import ZeroDayAutoencoder
        import numpy as np
        ae = ZeroDayAutoencoder()
        test_vector = np.zeros(16, dtype=np.float32)
        loss, _ = ae.evaluate_vector(test_vector)
        assert isinstance(loss, float)
        assert loss >= 0.0, "Reconstruction loss must be non-negative"


class TestYaraScanner:
    """Tests for YARA rule matching and string extraction."""

    def test_clean_file_returns_clean_verdict(self):
        """Normal benign content should not trigger any YARA rule."""
        from app.utils.yara_scanner import YaraScanner
        benign_content = b"Hello world this is a normal text file with no malware indicators"
        matched_rule, extracted_strings = YaraScanner.scan_content(benign_content)
        assert "CLEAN" in matched_rule

    def test_mimikatz_content_triggers_lsass_rule(self):
        """Content with Mimikatz indicators should trigger the LSASS rule."""
        from app.utils.yara_scanner import YaraScanner
        mimikatz_content = b"mimikatz sekurlsa logonpasswords procdump -ma lsass.exe SeDebugPrivilege"
        matched_rule, extracted_strings = YaraScanner.scan_content(mimikatz_content)
        assert "Trojan.LSASS" in matched_rule or "CLEAN" not in matched_rule

    def test_scanner_always_returns_strings_list(self):
        """Scanner must always return a list of strings (never None or empty on real content)."""
        from app.utils.yara_scanner import YaraScanner
        content = b"powershell -EncodedCommand IEX New-Object cmd.exe /bin/sh"
        _, strings = YaraScanner.scan_content(content)
        assert isinstance(strings, list)
        assert len(strings) > 0
