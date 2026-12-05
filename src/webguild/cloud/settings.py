"""Cloud settings, read from WEBGUILD_* environment variables or a .env file."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

from webguild.core.config import ScannerConfig


class CloudSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="WEBGUILD_", env_file=".env", extra="ignore")

    database_url: str = "sqlite+aiosqlite:///./webguild-dev.db"
    base_url: str = "http://localhost:8000"
    # True in production (HTTPS). False only for local development over http://.
    secure_cookies: bool = False
    session_days: int = 30
    # Shown on the legal pages, emails and security.txt.
    company_name: str = "WebGuild"
    support_email: str = "support@example.com"
    # The terms and privacy pages are drafts until a lawyer has reviewed them; while this is
    # true they say so at the top.
    legal_draft: bool = True

    # Encrypts stored secrets (two-factor keys). Required in production: a long random value,
    # e.g. from `python -c "import secrets; print(secrets.token_urlsafe(48))"`. Keep it safe:
    # if it is lost, everyone has to set up two-factor login again.
    secret_key: SecretStr | None = None
    # Run database migrations when the web app or worker starts. Handy in development; in
    # production set it to false and run `webguild-cloud migrate` once per deploy.
    auto_migrate: bool = True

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

    # Public "scan your site" page
    public_scan_concurrency: int = 3     # at once, per worker, apart from customers' scans
    public_scans_per_hour: int = 10      # per visitor IP address
    public_scan_queue_max: int = 50      # waiting scans before we say "busy, try later"
    public_scan_reuse_minutes: int = 10  # same address asked again: show the recent result
    # Checked before declaring a site down: if these fail too, our own network is the problem.
    canary_urls: list[str] = Field(
        default_factory=lambda: ["https://www.cloudflare.com/cdn-cgi/trace",
                                 "https://www.google.com/generate_204"]
    )

    # Never true in production: lets the cloud fetch private addresses (localhost, 10.x, ...),
    # e.g. to monitor a test site on your own machine during development.
    allow_private_addresses: bool = False

    # Folder with the built agent programs (see packaging/): webguild-agent-linux-x86_64,
    # webguild-agent-linux-aarch64 (each with a .sha256 file) and WebGuildAgentSetup.exe.
    # When set, the dashboard offers the installers and /install-agent.sh works.
    agent_downloads: Path | None = None

    def scanner_config(self) -> ScannerConfig:
        return ScannerConfig(public_only=not self.allow_private_addresses)

    # Login protection
    login_max_failures: int = 10
    login_window_minutes: int = 15


@lru_cache
def get_settings() -> CloudSettings:
    return CloudSettings()
