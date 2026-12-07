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

    # WhatsApp alerts (Meta WhatsApp Cloud API). Without a token, WhatsApp messages are
    # printed to the log (development). Both templates must be approved in Meta's WhatsApp
    # Manager first: the alert template takes {{1}} = what happened, {{2}} = link; the code
    # template takes {{1}} = a 6-digit code (an "authentication" template).
    whatsapp_token: SecretStr | None = None
    whatsapp_phone_number_id: str | None = None
    whatsapp_alert_template: str = "webguild_alert"
    whatsapp_code_template: str = "webguild_code"
    whatsapp_language: str = "en"
    whatsapp_daily_limit: int = 50       # messages per account per day (they cost money)

    # Paystack (payments). Without a secret key, the Billing page says payments aren't set
    # up yet. Create two monthly plans in the Paystack dashboard (GHS, same prices as below)
    # and put their codes here; set the webhook URL there to <base_url>/billing/paystack.
    paystack_secret_key: SecretStr | None = None
    paystack_plan_pro: str | None = None       # PLN_...
    paystack_plan_agency: str | None = None
    price_pro_ghs: int = 150                  # per month, in cedis (prepaid uses these too)
    price_agency_ghs: int = 750
    billing_grace_days: int = 7               # after a failed renewal or expired prepaid time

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
    # OSV.dev (free, no key) for known security holes in systems' installed packages.
    # Empty turns the check off.
    osv_api: str = "https://api.osv.dev"
    # CISA's Known Exploited Vulnerabilities catalog (free, no key): holes attackers use now.
    # Packages with one are flagged critical. Empty turns it off.
    kev_feed: str = ("https://www.cisa.gov/sites/default/files/feeds/"
                     "known_exploited_vulnerabilities.json")
    # abuse.ch Feodo Tracker's botnet control servers (free, no key), sent to agents to
    # check their own connections against. Empty turns it off.
    botnet_feed: str = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt"
    # Have I Been Pwned's password ranges (free, no key). Empty switches the check off.
    pwned_passwords_api: str = "https://api.pwnedpasswords.com"
    # Google Web Risk API key (Google Cloud): checks sites against Google's malware and
    # phishing lists. Without it that check is skipped.
    web_risk_key: SecretStr | None = None

    def scanner_config(self) -> ScannerConfig:
        key = self.web_risk_key.get_secret_value() if self.web_risk_key else None
        return ScannerConfig(public_only=not self.allow_private_addresses, web_risk_key=key)

    # Login protection
    login_max_failures: int = 10
    login_window_minutes: int = 15


@lru_cache
def get_settings() -> CloudSettings:
    return CloudSettings()
