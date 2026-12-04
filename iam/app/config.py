"""Configuration for the IAM sandbox service.

Everything is local. No external services are required.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_name: str = "iam-sandbox"
    environment: str = "sandbox"

    # Database (SQLite file, can be overridden; never production)
    database_url: str = "sqlite:////data/iam.db"

    # RSA signing keys
    keys_dir: str = "/data/keys"
    private_key_pem: str | None = None  # optional PEM override via env
    key_id: str = "iam-sandbox-rsa-1"

    # JWT
    issuer: str = "iam-sandbox"
    audience: str = "ttt"
    access_token_ttl_seconds: int = 900  # 15 minutes default
    refresh_token_ttl_seconds: int = 86400  # 24h
    reset_token_ttl_seconds: int = 3600  # 1h
    activation_token_ttl_seconds: int = 172800  # 48h

    # Email (Mailpit in Docker; no external delivery)
    smtp_host: str = "mailpit"
    smtp_port: int = 1025
    smtp_from: str = "iam-sandbox@example.test"
    smtp_user: str | None = None
    smtp_password: str | None = None
    smtp_tls: bool = False

    # Where links inside emails point
    public_base_url: str = "http://localhost:8001"  # simulated TTT frontend
    activation_path: str = "/activate"
    reset_path: str = "/reset-password"

    # Demo tenant
    ir_tenant_slug: str = "ir"
    ir_tenant_name: str = "IR"

    # Seed credentials (synthetic, local only)
    seed_admin_email: str = "admin@ir.example"
    seed_admin_password: str = "Sandbox-Admin-123!"
    seed_user_email: str = "expert@ir.example"
    seed_user_password: str = "Sandbox-User-123!"
    seed_service_client_id: str = "ttt-api"
    seed_service_client_secret: str = "synthetic-ttt-api-secret"


@lru_cache
def get_settings() -> Settings:
    return Settings()


def keys_path(settings: Settings) -> Path:
    p = Path(settings.keys_dir)
    p.mkdir(parents=True, exist_ok=True)
    return p
