"""What the WebGuild Agent sends, and what the cloud answers. Shared by both sides.

Data minimisation is a fixed rule: numbers, names and yes/no answers only. Never file
contents, page bodies, passwords or logs.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict, Field

INTERVAL_SECONDS = 60


def _utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


UtcTime = Annotated[datetime, AfterValidator(_utc)]


class _Model(BaseModel):
    model_config = ConfigDict(extra="ignore")  # newer agents may send more


class Disk(_Model):
    mount: str = Field(max_length=200)
    total_bytes: int = Field(ge=0)
    used_bytes: int = Field(ge=0)
    percent: float = Field(ge=0, le=100)


class Service(_Model):
    name: str = Field(max_length=200)
    running: bool | None  # None: no service or process with this name


class LocalUrl(_Model):
    url: str = Field(max_length=2048)
    ok: bool
    status: int | None = None
    ms: int | None = None
    error: str | None = Field(default=None, max_length=300)


class WindowsInfo(_Model):
    defender_on: bool | None = None           # antivirus and real-time protection on
    signatures_age_days: int | None = None    # how old the virus definitions are
    updates_pending: int | None = None        # important updates not installed
    updates_checked_at: UtcTime | None = None


class Report(_Model):
    agent_version: str = Field(max_length=40)
    hostname: str = Field(max_length=255)
    os: str = Field(max_length=40)            # windows | linux | darwin
    os_version: str = Field(max_length=200)
    boot_time: UtcTime
    cpu_percent: float = Field(ge=0, le=100)
    memory_percent: float = Field(ge=0, le=100)
    disks: list[Disk] = Field(default_factory=list, max_length=50)
    services: list[Service] = Field(default_factory=list, max_length=50)
    local_url: LocalUrl | None = None
    windows: WindowsInfo | None = None


class AgentConfig(_Model):
    """Settings the customer chose in the dashboard. Data only: the cloud can never make
    the agent run a command (a fixed safety rule)."""

    interval_seconds: int = INTERVAL_SECONDS
    services: list[str] = Field(default_factory=list, max_length=50)
    local_url: str | None = None
    disk_percent: int = 90


class EnrollRequest(_Model):
    code: str = Field(max_length=20)
    hostname: str = Field(max_length=255)
    os: str = Field(max_length=40)
    os_version: str = Field(default="", max_length=200)
    agent_version: str = Field(default="", max_length=40)


class EnrollResponse(_Model):
    agent_id: str
    name: str
    token: str
    config: AgentConfig


class ReportAnswer(_Model):
    """The cloud's answer to a report: the latest settings, and the problems the dashboard
    shows for this machine (for the tray icon)."""

    config: AgentConfig = Field(default_factory=AgentConfig)
    problems: list[str] = Field(default_factory=list)
