from pydantic_settings import BaseSettings, SettingsConfigDict
from typing import Optional, List

class Settings(BaseSettings):
    PROJECT_NAME: str = "AEGIS AI — Enterprise Cyber Defense Platform"
    ENVIRONMENT: str = "development"
    LOG_LEVEL: str = "INFO"
    API_V1_STR: str = "/api/v1"

    SECRET_KEY: str = "aegis_super_secret_enterprise_zero_trust_key_2026_x9k2m8q3"
    REFRESH_SECRET_KEY: str = "aegis_refresh_secret_key_rotation_token_2026_w7v5p1"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    ALGORITHM: str = "HS256"
    MFA_ISSUER: str = "AEGIS_AI_SOC"

    POSTGRES_SERVER: str = "postgres"
    POSTGRES_USER: str = "aegis_admin"
    POSTGRES_PASSWORD: str = "aegis_secure_password_2026"
    POSTGRES_DB: str = "aegis_db"
    POSTGRES_PORT: int = 5432
    DATABASE_URL: str = "postgresql+asyncpg://aegis_admin:aegis_secure_password_2026@postgres:5432/aegis_db"

    REDIS_HOST: str = "redis"
    REDIS_PORT: int = 6379
    REDIS_PASSWORD: Optional[str] = "aegis_redis_password_2026"
    REDIS_URL: str = "redis://:aegis_redis_password_2026@redis:6379/0"

    MINIO_ENDPOINT: str = "minio:9000"
    MINIO_ACCESS_KEY: str = "aegis_minio_admin"
    MINIO_SECRET_KEY: str = "aegis_minio_secret_2026"
    MINIO_BUCKET_FORENSICS: str = "aegis-forensic-artifacts"
    MINIO_SECURE: bool = False

    AI_ANOMALY_THRESHOLD: float = 0.80
    AI_CRITICAL_THRESHOLD: float = 0.92
    AI_MODEL_PATH: str = "/app/app/ai_engines/weights"

    ZERO_TRUST_ENFORCE_MTLS: bool = True
    AGENT_AUTH_TOKEN: str = "aegis_agent_master_zero_trust_token_88912"

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore"
    )

settings = Settings()
