import pytest
import asyncio
from app.core.security import get_password_hash, verify_password, create_access_token, verify_token, generate_mfa_secret, verify_mfa_token

def test_password_hashing_and_verification():
    raw_pass = "SuperSecureEnterprisePassphrase#2026"
    hashed = get_password_hash(raw_pass)
    assert hashed != raw_pass
    assert verify_password(raw_pass, hashed) is True
    assert verify_password("WrongPassword", hashed) is False

def test_jwt_token_creation_and_verification():
    user_id = "123e4567-e89b-12d3-a456-426614174000"
    role = "SOC_Lead"
    access_token = create_access_token(subject=user_id, role=role)
    payload = verify_token(access_token)
    assert payload is not None
    assert payload["sub"] == user_id
    assert payload["role"] == role
    assert payload["type"] == "access"

def test_totp_mfa_secret_and_token():
    secret = generate_mfa_secret()
    assert len(secret) > 10
    # verify_mfa_token should return False on invalid tokens
    assert verify_mfa_token(secret, "000000") is False
