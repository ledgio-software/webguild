"""The installed software list, so the cloud can match it against known security holes.

Linux package databases only (dpkg, rpm, apk): Windows is covered by the Windows Update
check. Source package names and versions are what the security databases use.
Sent at most once a day, and only when the list changed.
"""

from __future__ import annotations

import hashlib
import shutil
import sys
import time
from pathlib import Path

from webguild.agent.collect import _run
from webguild.core.agent_report import Inventory, Package

EVERY = 6 * 3600          # look at the package list this often
RESEND_AFTER = 24 * 3600  # send even unchanged, so the cloud knows it is current


def parse_os_release(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            out[key.strip()] = value.strip().strip('"').strip("'")
    return out


def ecosystem_for(release: dict[str, str]) -> str | None:
    """The OSV.dev ecosystem for this operating system, or None if OSV doesn't cover it."""
    os_id = release.get("ID", "").lower()
    version = release.get("VERSION_ID", "")
    if not version:
        return None
    if os_id == "debian":
        return f"Debian:{version.split('.')[0]}"
    if os_id == "ubuntu":
        lts = "LTS" in release.get("VERSION", "")
        return f"Ubuntu:{version}" + (":LTS" if lts else "")
    if os_id == "alpine":
        return "Alpine:v" + ".".join(version.split(".")[:2])
    if os_id == "rocky":
        return f"Rocky Linux:{version.split('.')[0]}"
    if os_id == "almalinux":
        return f"AlmaLinux:{version.split('.')[0]}"
    return None


def parse_dpkg(text: str) -> list[Package]:
    """Lines of "source<TAB>source version" (binary name/version when there is no source)."""
    seen: dict[tuple[str, str], Package] = {}
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) >= 2 and parts[0] and parts[1]:
            name = parts[0].split(" ")[0]  # "openssl (3.0.11-1)" style when versions differ
            seen[(name, parts[1])] = Package(name=name[:200], version=parts[1][:200])
    return list(seen.values())


def parse_rpm(text: str) -> list[Package]:
    """Lines of "name<TAB>epoch<TAB>version-release"; epoch "(none)" means 0."""
    out = {}
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) == 3 and parts[0] != "gpg-pubkey":
            epoch = "" if parts[1] in ("(none)", "0", "") else parts[1] + ":"
            out[parts[0]] = Package(name=parts[0][:200], version=(epoch + parts[2])[:200])
    return list(out.values())


def parse_apk(text: str) -> list[Package]:
    """`apk list --installed`: "musl-1.2.4-r2 x86_64 {musl} (MIT) [installed]"."""
    out = {}
    for line in text.splitlines():
        parts = line.split()
        if not parts or "{" not in line:
            continue
        pieces = parts[0].rsplit("-", 2)
        if len(pieces) != 3:
            continue
        origin = line[line.index("{") + 1:line.index("}")] if "}" in line else pieces[0]
        out[origin] = Package(name=origin[:200], version=f"{pieces[1]}-{pieces[2]}"[:200])
    return list(out.values())


def collect_inventory() -> Inventory | None:
    """None on systems without a package database we read (Windows, macOS)."""
    if not sys.platform.startswith("linux"):
        return None
    try:
        release = parse_os_release(Path("/etc/os-release").read_text(encoding="utf-8"))
    except OSError:
        release = {}
    packages: list[Package] = []
    if shutil.which("dpkg-query"):
        out = _run(["dpkg-query", "-W", "-f",
                    "${source:Package}\t${source:Version}\t${db:Status-Abbrev}\n"], timeout=60)
        if out:
            installed = "\n".join(line for line in out.splitlines()
                                  if line.split("\t")[-1].startswith("i"))
            packages = parse_dpkg(installed)
    elif shutil.which("rpm"):
        out = _run(["rpm", "-qa", "--qf", "%{NAME}\t%{EPOCH}\t%{VERSION}-%{RELEASE}\n"],
                   timeout=60)
        packages = parse_rpm(out) if out else []
    elif shutil.which("apk"):
        out = _run(["apk", "list", "--installed"], timeout=60)
        packages = parse_apk(out) if out else []
    if not packages:
        return None
    packages.sort(key=lambda p: (p.name, p.version))
    return Inventory(os_id=release.get("ID", "")[:60], ecosystem=ecosystem_for(release),
                     packages=packages[:20_000])


def fingerprint(inv: Inventory) -> str:
    return hashlib.sha256(inv.model_dump_json().encode()).hexdigest()


class InventorySender:
    """Decides when the package list is worth sending."""

    def __init__(self) -> None:
        self._checked = 0.0
        self._sent_at = 0.0
        self._sent_hash = ""

    def due(self, now: float | None = None) -> Inventory | None:
        """The list to send now, or None."""
        now = time.monotonic() if now is None else now
        if self._checked and now - self._checked < EVERY:
            return None
        self._checked = now
        inv = collect_inventory()
        if inv is None:
            return None
        if fingerprint(inv) == self._sent_hash and now - self._sent_at < RESEND_AFTER:
            return None
        return inv

    def sent(self, inv: Inventory, now: float | None = None) -> None:
        self._sent_hash = fingerprint(inv)
        self._sent_at = time.monotonic() if now is None else now

    def failed(self) -> None:
        """Sending failed: look again next round."""
        self._checked = 0.0
