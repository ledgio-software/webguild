"""Cloud settings, read from WEBGUILD_* environment variables or a .env file."""

from __future__ import annotations

from functools import lru_cache

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class CloudSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="WEBGUILD_", env_file=".env", extra="ignore")

    database_url: str = "sqlite+aiosqlite:///./webguild-dev.db"
    base_url: str = "http://localhost:8000"
    # True in production (HTTPS). False only for local development over http://.
    secure_cookies: bool = False
    session_days: int = 30
    auto_create_tables: bool = Field(
        default=True, description="Create tables on start (development). Use migrations in prod."
    )

    # Email. With no SMTP host, emails are printed to the log (development).
    smtp_host: str | None = None
    smtp_port: int = 587
    smtp_username: str | None = None
    smtp_password: SecretStr | None = None
    smtp_from: str = "WebGuild <alerts@localhost>"

    # Worker
    worker_poll_seconds: float = 15.0
    worker_concurrency: int = 10
    uptime_retry_seconds: float = 20.0
    scan_now_cooldown_minutes: int = 5
    # Checked before declaring a site down: if these fail too, our own network is the problem.
    canary_urls: list[str] = Field(
        default_factory=lambda: ["https://www.cloudflare.com/cdn-cgi/trace",
                                 "https://www.google.com/generate_204"]
    )

    # Login protection
    login_max_failures: int = 10
    login_window_minutes: int = 15


@lru_cache
def get_settings() -> CloudSettings:
    return CloudSettings()
