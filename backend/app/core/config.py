from pydantic_settings import BaseSettings, SettingsConfigDict
from typing import Optional, List

class Settings(BaseSettings):
    PROJECT_NAME: str = "AEGIS AI — Enterprise Cyber Defense Platform"
    ENVIRONMENT: str = "development"
    LOG_LEVEL: str = "INFO"
    API_V1_STR: str = "/api/v1"

    # ─── SECURITY & CRYPTOGRAPHY ─────────────────────────────────────────────
    # REQUIRED: Generate with: python3 -c "import secrets; print(secrets.token_hex(32))"
    # DO NOT add a default value here — this must come from your .env file
    SECRET_KEY: str
    REFRESH_SECRET_KEY: str
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    ALGORITHM: str = "HS256"
    MFA_ISSUER: str = "AEGIS_AI_SOC"

    # ─── DATABASE (PostgreSQL / SQLite fallback) ──────────────────────────────
    POSTGRES_SERVER: str = "postgres"
    POSTGRES_USER: str = "aegis_admin"
    POSTGRES_PASSWORD: str = "change-me-in-env-file"   # Non-default enforced via .env
    POSTGRES_DB: str = "aegis_db"
    POSTGRES_PORT: int = 5432
    DATABASE_URL: str = "postgresql+asyncpg://aegis_admin:change-me@postgres:5432/aegis_db"

    # ─── REDIS ───────────────────────────────────────────────────────────────
    REDIS_HOST: str = "redis"
    REDIS_PORT: int = 6379
    REDIS_PASSWORD: Optional[str] = None
    REDIS_URL: str = "redis://redis:6379/0"

    # ─── MINIO OBJECT STORAGE ─────────────────────────────────────────────────
    MINIO_ENDPOINT: str = "minio:9000"
    MINIO_ACCESS_KEY: str = "aegis_minio_admin"
    MINIO_SECRET_KEY: str = "change-me-in-env-file"
    MINIO_BUCKET_FORENSICS: str = "aegis-forensic-artifacts"
    MINIO_SECURE: bool = False

    # ─── AI / MACHINE LEARNING ────────────────────────────────────────────────
    AI_ANOMALY_THRESHOLD: float = 0.80
    AI_CRITICAL_THRESHOLD: float = 0.92
    AI_MODEL_PATH: str = "/app/app/ai_engines/weights"

    # ─── ZERO TRUST AGENT AUTH ────────────────────────────────────────────────
    # REQUIRED: Generate with: python3 -c "import secrets; print(secrets.token_hex(24))"
    ZERO_TRUST_ENFORCE_MTLS: bool = True
    AGENT_AUTH_TOKEN: str

    # ─── CORS ────────────────────────────────────────────────────────────────
    CORS_ALLOWED_ORIGINS: List[str] = ["http://localhost:3000", "http://127.0.0.1:3000"]

    # ─── FORENSICS ───────────────────────────────────────────────────────────
    FORENSICS_STORAGE_PATH: str = "./forensics_storage"

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore"
    )

settings = Settings()
