"""Weak logins and switched-off protections on this machine.

These are how attackers who reach a server get in: SSH that accepts passwords (bots guess
them all day), root logins, no firewall, no automatic security updates; on Windows, a
firewall turned off, the old SMBv1 file sharing (WannaCry, EternalBlue) and Remote Desktop
without its pre-login check (NLA).

Everything here only reads settings files and the registry; nothing is changed and no
password or file content is sent, only yes/no answers. Unknown is None, never a guess.
"""

from __future__ import annotations

import glob
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

from webguild.core.agent_report import Hardening

SSHD_DEFAULTS = {  # OpenSSH's own defaults, for settings the files don't mention
    "passwordauthentication": "yes",
    "permitrootlogin": "prohibit-password",
    "permitemptypasswords": "no",
    "kbdinteractiveauthentication": "yes",
    "usepam": "no",
}


# ------------------------------------------------------------------------------ SSH


def sshd_settings(path: Path, seen: set[Path] | None = None,
                  found: dict[str, str] | None = None) -> dict[str, str]:
    """The global settings in sshd_config and the files it includes, the way sshd reads
    them: the first value given wins, and a Match block ends the global part of a file."""
    found = {} if found is None else found
    seen = set() if seen is None else seen
    if path in seen or len(seen) > 50:
        return found
    seen.add(path)
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return found
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = re.split(r"[\s=]+", line, maxsplit=1)
        key = parts[0].lower()
        value = parts[1].strip().strip('"') if len(parts) > 1 else ""
        if key == "match":
            break
        if key == "include":
            for pattern in value.split():
                full = pattern if pattern.startswith("/") else str(path.parent / pattern)
                for name in sorted(glob.glob(full)):
                    sshd_settings(Path(name), seen, found)
            continue
        if key == "challengeresponseauthentication":  # the old name
            key = "kbdinteractiveauthentication"
        found.setdefault(key, value.lower())
    return found


def ssh_hardening(config: Path = Path("/etc/ssh/sshd_config")) -> dict[str, object]:
    if not config.exists():
        return {}
    s = {**SSHD_DEFAULTS, **sshd_settings(config)}
    # Passwords also get in through keyboard-interactive login when PAM is on.
    passwords = s["passwordauthentication"] == "yes" or (
        s["kbdinteractiveauthentication"] == "yes" and s["usepam"] == "yes")
    root = s["permitrootlogin"]
    if root == "without-password":  # the old name
        root = "prohibit-password"
    return {"ssh_password_login": passwords, "ssh_root_login": root,
            "ssh_empty_passwords": s["permitemptypasswords"] == "yes"}


# ------------------------------------------------------------------------------ Linux


def _active(unit: str) -> bool:
    systemctl = shutil.which("systemctl")
    if not systemctl:
        return False
    try:
        out = subprocess.run([systemctl, "is-active", unit], capture_output=True,  # noqa: S603
                             text=True, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):
        return False
    return out.stdout.strip() == "active"


def linux_firewall(etc: Path = Path("/etc"), active=_active) -> str:
    """The host firewall in use, or "" when none was found."""
    try:
        ufw = (etc / "ufw/ufw.conf").read_text(encoding="utf-8", errors="replace")
        if re.search(r"^\s*ENABLED\s*=\s*yes\b", ufw, re.MULTILINE | re.IGNORECASE):
            return "ufw"
    except OSError:
        pass
    for unit in ("firewalld", "nftables", "netfilter-persistent", "iptables"):
        if active(unit):
            return unit
    return ""


def auto_updates(etc: Path = Path("/etc"), active=_active) -> bool | None:
    """Automatic security updates: unattended-upgrades (Debian, Ubuntu) or dnf-automatic
    (Fedora, RHEL). None on other systems."""
    apt = etc / "apt/apt.conf.d"
    if apt.is_dir():
        enabled = False
        for f in sorted(apt.glob("*")):
            try:
                text = f.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if re.search(r'APT::Periodic::Unattended-Upgrade\s+"(?!0")\d+"', text):
                enabled = True
            elif re.search(r'APT::Periodic::Unattended-Upgrade\s+"0"', text):
                enabled = False  # a later file turned it off
        return enabled and Path("/usr/bin/unattended-upgrade").exists()
    if (etc / "dnf").is_dir():
        return active("dnf-automatic.timer") or active("dnf-automatic-install.timer")
    return None


# ------------------------------------------------------------------------------ Windows

FIREWALL_KEY = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy"
FIREWALL_POLICY = r"SOFTWARE\Policies\Microsoft\WindowsFirewall"
PROFILES = {"Domain": "DomainProfile", "Private": "StandardProfile", "Public": "PublicProfile"}
RDP_KEY = r"SYSTEM\CurrentControlSet\Control\Terminal Server"
RDP_POLICY = r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"


def _reg(path: str, name: str) -> int | None:
    """A DWORD from HKEY_LOCAL_MACHINE, or None."""
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
            value, _kind = winreg.QueryValueEx(key, name)
            return int(value)
    except (OSError, ValueError, ImportError):
        return None


def _reg_exists(path: str) -> bool:
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path):
            return True
    except (OSError, ImportError):
        return False


def windows_hardening(reg=_reg, exists=_reg_exists) -> dict[str, object]:
    off = []
    for label, profile in PROFILES.items():
        policy = reg(f"{FIREWALL_POLICY}\\{profile}", "EnableFirewall")  # group policy wins
        value = policy if policy is not None else reg(f"{FIREWALL_KEY}\\{profile}",
                                                      "EnableFirewall")
        if value == 0:
            off.append(label)
    # SMBv1 server: its driver ("srv") is installed and started, and not switched off.
    srv = r"SYSTEM\CurrentControlSet\Services\srv"
    smb1 = (exists(srv) and reg(srv, "Start") != 4 and reg(
        r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1") != 0)
    deny = reg(RDP_POLICY, "fDenyTSConnections")
    deny = deny if deny is not None else reg(RDP_KEY, "fDenyTSConnections")
    rdp = deny == 0
    nla = reg(RDP_POLICY, "UserAuthentication")
    nla = nla if nla is not None else reg(f"{RDP_KEY}\\WinStations\\RDP-Tcp",
                                          "UserAuthentication")
    return {"firewall_off": off, "smb1": smb1, "rdp_enabled": rdp,
            "rdp_nla": (nla == 1) if rdp else None}


# ------------------------------------------------------------------------------ collect


def hardening() -> Hardening:
    if sys.platform == "win32":
        return Hardening(**windows_hardening())
    if sys.platform.startswith("linux"):
        return Hardening(firewall=linux_firewall(), auto_updates=auto_updates(),
                         **ssh_hardening())
    return Hardening(**ssh_hardening())


class HardeningChecker:
    """Settings rarely change: read them once every 6 hours."""

    EVERY = 6 * 3600

    def __init__(self) -> None:
        self.info: Hardening | None = None
        self._last = 0.0

    def get(self) -> Hardening | None:
        if not self._last or time.monotonic() - self._last >= self.EVERY:
            self._last = time.monotonic()
            try:
                self.info = hardening()
            except Exception:  # never let one odd machine stop the reports
                self.info = None
        return self.info
