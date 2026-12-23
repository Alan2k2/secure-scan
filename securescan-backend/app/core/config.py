from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_env: str = "development"
    app_name: str = "SecureScan"
    api_v1_prefix: str = "/api/v1"

    # Security & sessions
    secret_key: str = "dev-only-change-in-production-64-byte-secret-key"
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 480
    refresh_token_expire_days: int = 7
    cookie_secure: bool = False
    cookie_samesite: str = "lax"
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    # PostgreSQL / SQLite
    database_url: str = "postgresql+asyncpg://securescan:securescan_dev_password@localhost:5432/securescan"
    database_url_sync: str = "postgresql+psycopg://securescan:securescan_dev_password@localhost:5432/securescan"

    # Redis & Celery
    redis_url: str = "redis://localhost:6379/0"
    celery_broker_url: str = "redis://localhost:6379/1"
    celery_result_backend: str = "redis://localhost:6379/2"

    # HashiCorp Vault
    vault_addr: str = "http://localhost:8200"
    vault_token: str = "securescan-dev-root-token"
    vault_mount_point: str = "secret"

    # SMTP & HTTPS Email API Delivery for MFA OTP (Render Free blocks SMTP; use Brevo/Resend HTTPS)
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_from_email: str = "no-reply@securescan.local"
    smtp_use_tls: bool = True
    brevo_api_key: str = ""
    resend_api_key: str = ""

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def smtp_configured(self) -> bool:
        return bool(self.smtp_host and self.smtp_username and self.smtp_password)


@lru_cache
def get_settings() -> Settings:
    return Settings()
