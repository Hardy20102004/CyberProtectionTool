from fastapi.testclient import TestClient
from main import app

client = TestClient(app)

def test_health_check():
    """
    Ensure the health endpoint is returning a 200 OK status.
    """
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}

def test_login_invalid_credentials():
    """
    Ensure the login endpoint rejects invalid credentials.
    """
    response = client.post(
        "/api/v1/auth/login",
        data={"username": "admin", "password": "wrongpassword"}
    )
    # Should return 401 Unauthorized or 403 (from rate limiter/MFA logic)
    assert response.status_code in [401, 403]

def test_metrics_unauthorized():
    """
    Ensure protected endpoints require authentication.
    """
    response = client.get("/api/v1/telemetry/metrics")
    assert response.status_code == 401
