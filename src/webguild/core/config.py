"""Configuration: one YAML file, validated by pydantic, with ${ENV_VAR} expansion."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, Field, ValidationError, field_validator

from webguild import __version__

DEFAULT_CONFIG_PATH = Path("webguild.yaml")

# TODO: add a "+https://<our-domain>/scanner" info URL once the domain is chosen.
USER_AGENT = f"WebGuildScanner/{__version__} (website security check)"

_ENV_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


class ConfigError(Exception):
    """The config file is missing, unreadable or invalid."""


class SiteConfig(BaseModel):
    name: str
    url: str
    deep: bool = Field(
        default=False,
        description=(
            "Run deep checks (exposed files, Supabase tables). "
            "Only for sites you own or have written permission to test."
        ),
    )

    # The site's nameservers and mail servers when we last accepted them ({"ns": [...],
    # "mx": [...]}); the dns-changes check reports differences. None: nothing to compare yet.
    expected_dns: dict[str, list[str]] | None = None

    @field_validator("url")
    @classmethod
    def _valid_url(cls, value: str) -> str:
        value = value.strip()
        if "://" not in value:
            value = f"https://{value}"
        parts = urlsplit(value)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError(f"not a valid http(s) URL: {value!r}")
        return value

    @property
    def host(self) -> str:
        return urlsplit(self.url).hostname or ""


class ScannerConfig(BaseModel):
    timeout_seconds: float = 10.0
    slow_seconds: float = 3.0
    ssl_warn_days: int = 21
    concurrency: int = Field(default=10, ge=1, le=100, description="Sites scanned at once")
    per_site_requests: int = Field(default=4, ge=1, le=20, description="Parallel requests per site")
    user_agent: str = USER_AGENT
    # Google Web Risk API key: checks sites against Google's malware and phishing lists.
    web_risk_key: str | None = Field(default=None, repr=False)
    max_body_bytes: int = 2_000_000
    dns_over_https: str | None = Field(
        default="https://cloudflare-dns.com/dns-query",
        description="Fallback when the system DNS server fails. Set to null to disable.",
    )
    public_only: bool = Field(
        default=False,
        description="Only connect to public internet addresses on web ports (the cloud sets "
                    "this; see scanner/guard.py).",
    )


class Config(BaseModel):
    sites: list[SiteConfig] = Field(default_factory=list)
    scanner: ScannerConfig = Field(default_factory=ScannerConfig)

    @field_validator("sites")
    @classmethod
    def _unique_names(cls, sites: list[SiteConfig]) -> list[SiteConfig]:
        seen: set[str] = set()
        for site in sites:
            if site.name in seen:
                raise ValueError(f"duplicate site name: {site.name!r}")
            seen.add(site.name)
        return sites


def _expand_env(value: Any) -> Any:
    if isinstance(value, str):
        return _ENV_PATTERN.sub(lambda m: os.environ.get(m.group(1), ""), value)
    if isinstance(value, list):
        return [_expand_env(v) for v in value]
    if isinstance(value, dict):
        return {k: _expand_env(v) for k, v in value.items()}
    return value


def load_config(path: Path | None = None) -> Config:
    """Load and validate a config file. A missing default file gives an empty config."""
    explicit = path is not None
    path = path or DEFAULT_CONFIG_PATH
    if not path.exists():
        if explicit:
            raise ConfigError(f"config file not found: {path}")
        return Config()
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError(f"{path}: top level must be a mapping")
    try:
        return Config.model_validate(_expand_env(raw))
    except ValidationError as exc:
        raise ConfigError(f"{path} is invalid:\n{exc}") from exc


EXAMPLE_CONFIG = """\
# WebGuild configuration
# Run `webguild scan` to check every site below.

sites:
  - name: my-site
    url: https://example.com
    # deep: true runs exposed-file and Supabase checks.
    # Only turn it on for sites you own or have written permission to test.
    deep: false

scanner:
  timeout_seconds: 10
  slow_seconds: 3
  ssl_warn_days: 21
  concurrency: 10
"""
