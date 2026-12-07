"""Gather a report: health, disks, watched services, one local address, Windows protection,
and what the local SSH server offers.

Every probe has a time limit and never raises: a probe that fails reports "unknown".
"""

from __future__ import annotations

import json
import logging
import platform
import shutil
import socket
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

import httpx
import psutil

from webguild import __version__
from webguild.core.agent_report import (
    AgentConfig,
    Disk,
    LocalUrl,
    Report,
    Service,
    SshInfo,
    WindowsInfo,
)

if TYPE_CHECKING:
    from webguild.agent.events import EventWatch
    from webguild.agent.hardening import HardeningChecker
    from webguild.agent.netguard import NetGuard

log = logging.getLogger("webguild.agent")

SKIP_FS = {"squashfs", "tmpfs", "devtmpfs", "overlay", "proc", "sysfs", "cgroup", "cgroup2",
           "autofs", "iso9660", "udf", ""}
PROBE_TIMEOUT = 20


def os_name() -> str:
    return platform.system().lower()  # windows | linux | darwin


def os_version() -> str:
    if sys.platform.startswith("linux"):
        try:
            for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
                if line.startswith("PRETTY_NAME="):
                    return line.split("=", 1)[1].strip().strip('"')[:200]
        except OSError:
            pass
    return platform.platform(terse=True)[:200]


def hostname() -> str:
    return socket.gethostname()[:255]


def _run(args: list[str], timeout: float = PROBE_TIMEOUT) -> str | None:
    """Run one of our fixed probe commands; None if it fails. Never a command from the
    cloud: only these hard-coded programs, with service names passed as arguments."""
    try:
        done = subprocess.run(args, capture_output=True, text=True, timeout=timeout,  # noqa: S603
                              check=False, errors="replace")
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout.strip()


# ------------------------------------------------------------------------------ health


def disks() -> list[Disk]:
    found: list[Disk] = []
    seen: set[str] = set()
    try:
        partitions = psutil.disk_partitions(all=False)
    except OSError:
        return found
    for p in partitions:
        if p.fstype.lower() in SKIP_FS or "cdrom" in p.opts or p.mountpoint.startswith("/snap"):
            continue
        if p.device in seen:
            continue
        try:
            usage = psutil.disk_usage(p.mountpoint)
        except OSError:
            continue  # empty card reader, no permission
        seen.add(p.device)
        found.append(Disk(mount=p.mountpoint[:200], total_bytes=usage.total,
                          used_bytes=usage.used, percent=min(usage.percent, 100.0)))
        if len(found) >= 50:
            break
    return found


# ------------------------------------------------------------------------------ services


def _process_running(name: str) -> bool | None:
    wanted = name.lower()
    for proc in psutil.process_iter(["name"]):
        pname = (proc.info.get("name") or "").lower()
        if pname in (wanted, f"{wanted}.exe"):
            return True
    return None


def service_running(name: str) -> bool | None:
    """True running, False stopped, None not found (no service or program by that name)."""
    if sys.platform == "win32":
        try:
            return psutil.win_service_get(name).status() == "running"  # type: ignore[attr-defined]
        except psutil.NoSuchProcess:
            return _process_running(name)
        except (OSError, psutil.Error):
            return None
    if shutil.which("systemctl"):
        state = _run(["systemctl", "is-active", "--", name], timeout=5)
        if state == "active":
            return True
        loaded = _run(["systemctl", "show", "-p", "LoadState", "--value", "--", name],
                      timeout=5)
        if loaded == "loaded":
            return False
    return _process_running(name)


# ------------------------------------------------------------------------------ local URL


def check_local_url(url: str) -> LocalUrl:
    """GET the address from this machine. Only the status and time are reported; the
    page itself is never read beyond the headers."""
    if not url.startswith(("http://", "https://")):
        return LocalUrl(url=url[:2048], ok=False, error="not an http(s) address")
    start = time.monotonic()
    try:
        # Local services often use self-signed certificates; we only report the status.
        with httpx.Client(timeout=10, verify=False, follow_redirects=False,  # noqa: S501
                          headers={"User-Agent": f"WebGuildAgent/{__version__}"}) as client, \
                client.stream("GET", url) as r:
            ms = int((time.monotonic() - start) * 1000)
            return LocalUrl(url=url[:2048], ok=r.status_code < 400, status=r.status_code,
                            ms=ms)
    except httpx.HTTPError as exc:
        return LocalUrl(url=url[:2048], ok=False, error=type(exc).__name__[:300])


# ------------------------------------------------------------------------------ Windows

DEFENDER_PS = ("Get-MpComputerStatus | Select-Object AntivirusEnabled,"
               "RealTimeProtectionEnabled,AntivirusSignatureAge | ConvertTo-Json -Compress")
# Counts important software updates not yet installed (Windows Update Agent, no admin).
UPDATES_PS = ("$s=(New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher();"
              "$r=$s.Search(\"IsInstalled=0 and IsHidden=0 and Type='Software'\");"
              "$r.Updates.Count")


def _powershell(script: str, timeout: float) -> str | None:
    return _run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
                timeout=timeout)


def defender() -> tuple[bool | None, int | None]:
    out = _powershell(DEFENDER_PS, PROBE_TIMEOUT)
    try:
        data = json.loads(out or "")
    except ValueError:
        return None, None
    on = bool(data.get("AntivirusEnabled")) and bool(data.get("RealTimeProtectionEnabled"))
    age = data.get("AntivirusSignatureAge")
    return on, age if isinstance(age, int) and 0 <= age < 65535 else None


def pending_updates() -> int | None:
    out = _powershell(UPDATES_PS, timeout=600)  # searching can take minutes
    return int(out) if out and out.strip().isdigit() else None


class UpdateChecker:
    """Windows Update searches are slow, so they run in the background every 6 hours and
    the latest answer goes into each report."""

    EVERY = 6 * 3600

    def __init__(self) -> None:
        self.count: int | None = None
        self.checked_at: datetime | None = None
        self._last_start = 0.0
        self._busy = False

    def poke(self) -> None:
        if self._busy or (self._last_start and time.monotonic() - self._last_start < self.EVERY):
            return
        self._busy, self._last_start = True, time.monotonic()
        threading.Thread(target=self._run, name="update-check", daemon=True).start()

    def _run(self) -> None:
        try:
            count = pending_updates()
            if count is not None:
                self.count, self.checked_at = count, datetime.now(UTC)
        finally:
            self._busy = False


# ------------------------------------------------------------------------------ SSH

# Post-quantum hybrid key exchange in OpenSSH: sntrup761 since 9.0 (default), ML-KEM since 9.9.
PQ_KEX = ("mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com")


def parse_kexinit(payload: bytes) -> list[str]:
    """The key-exchange names from an SSH_MSG_KEXINIT payload (RFC 4253 7.1)."""
    if not payload or payload[0] != 20 or len(payload) < 21:
        raise ValueError("not a KEXINIT message")
    length = int.from_bytes(payload[17:21], "big")
    names = payload[21:21 + length]
    if len(names) != length:
        raise ValueError("short KEXINIT")
    return [n for n in names.decode("ascii", "replace").split(",") if n][:40]


def ssh_info(host: str = "127.0.0.1", port: int = 22, timeout: float = 3.0) -> SshInfo | None:
    """What the local SSH server offers. None if nothing answers on the port.

    Reads only the server's greeting and its list of algorithms, the first things any
    client sees; it never logs in.
    """
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            data = b""
            while b"\n" not in data or not any(
                    line.startswith(b"SSH-") for line in data.split(b"\n")[:-1]):
                chunk = sock.recv(1024)
                if not chunk or len(data) > 8192:
                    return None
                data += chunk
            lines = data.split(b"\n")
            index = next(i for i, line in enumerate(lines) if line.startswith(b"SSH-"))
            banner = lines[index].rstrip(b"\r").decode("ascii", "replace")
            rest = b"\n".join(lines[index + 1:])
            sock.sendall(f"SSH-2.0-WebGuildAgent_{__version__}\r\n".encode())
            while len(rest) < 5 or len(rest) < 4 + int.from_bytes(rest[:4], "big"):
                if len(rest) > 64_000:
                    return None
                chunk = sock.recv(16_384)
                if not chunk:
                    return None
                rest += chunk
            length, padding = int.from_bytes(rest[:4], "big"), rest[4]
            kex = parse_kexinit(rest[5:4 + length - padding])
    except (OSError, ValueError, StopIteration):
        return None
    software = banner.split("-", 2)[2].split(" ")[0] if banner.count("-") >= 2 else ""
    return SshInfo(software=software[:100], kex=[k[:64] for k in kex],
                   pq_kex=any(k in PQ_KEX for k in kex))


class SshChecker:
    """SSH settings rarely change, so the server is asked once every 6 hours."""

    EVERY = 6 * 3600

    def __init__(self) -> None:
        self.info: SshInfo | None = None
        self._last = 0.0

    def get(self) -> SshInfo | None:
        if not self._last or time.monotonic() - self._last >= self.EVERY:
            self._last = time.monotonic()
            self.info = ssh_info()
        return self.info


# ------------------------------------------------------------------------------ report


def collect(config: AgentConfig, updates: UpdateChecker | None = None,
            cpu_sample: float = 1.0, ssh: SshChecker | None = None,
            net: NetGuard | None = None, events: EventWatch | None = None,
            hardening: HardeningChecker | None = None) -> Report:
    windows = None
    if sys.platform == "win32":
        on, age = defender()
        if updates is not None:
            updates.poke()
        windows = WindowsInfo(defender_on=on, signatures_age_days=age,
                              updates_pending=updates.count if updates else None,
                              updates_checked_at=updates.checked_at if updates else None)
    return Report(
        agent_version=__version__,
        hostname=hostname(),
        os=os_name(),
        os_version=os_version(),
        boot_time=datetime.fromtimestamp(psutil.boot_time(), UTC),
        cpu_percent=min(psutil.cpu_percent(interval=cpu_sample), 100.0),
        memory_percent=psutil.virtual_memory().percent,
        disks=disks(),
        services=[Service(name=n[:200], running=service_running(n))
                  for n in config.services[:50]],
        local_url=check_local_url(config.local_url) if config.local_url else None,
        windows=windows,
        ssh=ssh.get() if ssh else ssh_info(),
        network=net.collect() if net else None,
        security=events.collect(config) if events else None,
        hardening=hardening.get() if hardening else None,
    )
