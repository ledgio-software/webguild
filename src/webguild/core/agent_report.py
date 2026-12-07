"""What the WebGuild Agent sends, and what the cloud answers. Shared by both sides.

Data minimisation is a fixed rule: numbers, names and yes/no answers only. Never file
contents, page bodies, passwords or logs.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict, Field

INTERVAL_SECONDS = 60
DYNAMIC_PORTS = 49152  # Windows hands these out to programs; they change on restart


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


class SshInfo(_Model):
    """The SSH server on this machine, as any SSH client sees it when connecting."""

    software: str = Field(default="", max_length=100)   # e.g. OpenSSH_9.6p1
    pq_kex: bool                                         # offers post-quantum key exchange
    kex: list[str] = Field(default_factory=list, max_length=40)


class Hardening(_Model):
    """Weak logins and switched-off protections (see agent/hardening.py). Yes/no answers
    only; None means unknown or not relevant on this system."""

    ssh_password_login: bool | None = None   # SSH accepts passwords
    ssh_root_login: str | None = Field(default=None, max_length=30)  # PermitRootLogin
    ssh_empty_passwords: bool | None = None
    firewall: str | None = Field(default=None, max_length=30)  # Linux: name, "" for none
    auto_updates: bool | None = None         # automatic security updates on
    firewall_off: list[str] = Field(default_factory=list, max_length=3)  # Windows profiles
    smb1: bool | None = None                 # Windows: SMBv1 file sharing server on
    rdp_enabled: bool | None = None
    rdp_nla: bool | None = None              # Remote Desktop asks for login first (NLA)


class Listener(_Model):
    """A program waiting for connections on a TCP port."""

    port: int = Field(ge=0, le=65535)
    program: str | None = Field(default=None, max_length=100)  # None: not allowed to see
    public: bool  # reachable from the network (not only from this machine)

    @property
    def key(self) -> str:
        """What stays the same across restarts: the port, or for Windows' changing
        high ports the program that owns them."""
        if self.port >= DYNAMIC_PORTS and self.program:
            return f"{self.program.lower()}:dynamic"
        return str(self.port)


class Outbound(_Model):
    """Connections from this machine to a botnet control server or to a port that malware
    uses. Counted per program: the remote address never leaves the machine."""

    reason: str = Field(max_length=20)  # botnet, backdoor, miner, irc, tor
    port: int = Field(ge=0, le=65535)
    program: str | None = Field(default=None, max_length=100)
    count: int = Field(ge=1)


class NetworkInfo(_Model):
    """Signs of the attacks that tools like NetCat, ArpSpoof, Ettercap and packet sniffers
    leave on a machine. Numbers and names only: never traffic, addresses or MACs."""

    listeners: list[Listener] = Field(default_factory=list, max_length=300)
    gateway_changed: bool | None = None  # the router's hardware address changed recently
    gateway_shared: int | None = None    # other addresses claiming the router's address
    sniffing: list[str] = Field(default_factory=list, max_length=20)  # promiscuous cards
    devices: int | None = None      # other devices this machine sees on its local network
    new_devices: int | None = None  # of those, first seen in the last 24 hours
    outbound: list[Outbound] = Field(default_factory=list, max_length=20)
    blocklist: int | None = None    # botnet addresses checked against (None: no list yet)


class FileChanges(_Model):
    """Changes in the watched website folder since the baseline. Paths are relative to it."""

    folder: str = Field(max_length=500)
    files: int = Field(ge=0)                    # files watched now
    baseline: int = 0                           # the dashboard's baseline number it matches
    added: list[str] = Field(default_factory=list, max_length=20)
    changed: list[str] = Field(default_factory=list, max_length=20)
    removed: list[str] = Field(default_factory=list, max_length=20)
    added_count: int = 0
    changed_count: int = 0
    removed_count: int = 0
    scripts_added: list[str] = Field(default_factory=list, max_length=20)  # webshell risk
    error: str | None = Field(default=None, max_length=300)


class Security(_Model):
    """Signs of attacks, worked out on the machine. Counts and names only, never log lines."""

    failed_logins: int | None = None   # last 15 minutes (SSH, or Windows logons); None: no access
    admins: list[str] | None = Field(default=None, max_length=100)  # administrator accounts
    files: FileChanges | None = None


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
    ssh: SshInfo | None = None
    network: NetworkInfo | None = None
    security: Security | None = None
    hardening: Hardening | None = None


class Package(_Model):
    name: str = Field(max_length=200)
    version: str = Field(max_length=200)


class Inventory(_Model):
    """The installed packages, sent at most once a day and only when they change.

    Names and versions only. ecosystem is the OSV.dev name for the operating system's
    package database ("Debian:12", "Ubuntu:24.04:LTS", ...); None when we can't match it.
    """

    os_id: str = Field(default="", max_length=60)
    ecosystem: str | None = Field(default=None, max_length=60)
    packages: list[Package] = Field(default_factory=list, max_length=20_000)


class AgentConfig(_Model):
    """Settings the customer chose in the dashboard. Data only: the cloud can never make
    the agent run a command (a fixed safety rule)."""

    interval_seconds: int = INTERVAL_SECONDS
    services: list[str] = Field(default_factory=list, max_length=50)
    local_url: str | None = None
    disk_percent: int = 90
    watch_folder: str | None = None   # website folder to watch for changed files
    files_baseline: int = 0           # raised by the dashboard to accept the current files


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
