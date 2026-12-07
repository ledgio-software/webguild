"""Weak logins and switched-off protections on systems (agent/hardening.py)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select

from tests.cloud.conftest import ClientFactory, sign_up
from tests.cloud.test_systems import CODE_RE, report
from webguild.agent import hardening as hd
from webguild.cloud import agents
from webguild.cloud.db import Database
from webguild.cloud.models import Agent
from webguild.core.agent_report import Hardening

# ------------------------------------------------------------------------------ SSH


def write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def test_sshd_first_value_wins_and_includes_come_in_place(tmp_path: Path) -> None:
    # Ubuntu's layout: the Include comes first, so the drop-in files win.
    write(tmp_path / "sshd_config.d/50-cloud-init.conf", "PasswordAuthentication no\n")
    config = write(tmp_path / "sshd_config", """
Include sshd_config.d/*.conf
# PasswordAuthentication yes
PasswordAuthentication yes
KbdInteractiveAuthentication no
UsePAM yes
PermitRootLogin=without-password

Match User backup
    PasswordAuthentication yes
    PermitEmptyPasswords yes
""")
    assert hd.ssh_hardening(config) == {"ssh_password_login": False,
                                        "ssh_root_login": "prohibit-password",
                                        "ssh_empty_passwords": False}


def test_sshd_defaults_and_pam_passwords(tmp_path: Path) -> None:
    config = write(tmp_path / "sshd_config", "PermitRootLogin yes\n")
    assert hd.ssh_hardening(config)["ssh_password_login"] is True  # OpenSSH's default
    config = write(tmp_path / "sshd_config", "PasswordAuthentication no\nUsePAM yes\n"
                                             "ChallengeResponseAuthentication yes\n")
    assert hd.ssh_hardening(config)["ssh_password_login"] is True  # through PAM
    assert hd.ssh_hardening(tmp_path / "missing") == {}


def test_sshd_include_loops_are_harmless(tmp_path: Path) -> None:
    config = write(tmp_path / "sshd_config", f"Include {tmp_path / 'sshd_config'}\n"
                                             "PermitEmptyPasswords yes\n")
    assert hd.ssh_hardening(config)["ssh_empty_passwords"] is True


# ------------------------------------------------------------------------------ Linux


def test_linux_firewall_and_updates(tmp_path: Path) -> None:
    etc = tmp_path
    assert hd.linux_firewall(etc, active=lambda _u: False) == ""
    assert hd.linux_firewall(etc, active=lambda u: u == "firewalld") == "firewalld"
    write(etc / "ufw/ufw.conf", "# comment\nENABLED=yes\n")
    assert hd.linux_firewall(etc, active=lambda _u: False) == "ufw"

    assert hd.auto_updates(etc, active=lambda _u: False) is None  # neither apt nor dnf
    write(etc / "dnf/dnf.conf", "")
    assert hd.auto_updates(etc, active=lambda u: u == "dnf-automatic.timer") is True
    apt = tmp_path / "debian"
    write(apt / "apt/apt.conf.d/20auto-upgrades",
          'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "0";\n')
    assert hd.auto_updates(apt, active=lambda _u: False) is False


# ------------------------------------------------------------------------------ Windows


def registry(values: dict[tuple[str, str], int], keys: set[str]) -> tuple[Any, Any]:
    """A fake registry: (read a DWORD, does a key exist)."""
    return (lambda path, name: values.get((path, name)), lambda path: path in keys)


def test_windows_settings() -> None:
    fw = hd.FIREWALL_KEY
    reg, exists = registry({
        (fw + r"\DomainProfile", "EnableFirewall"): 1,
        (fw + r"\StandardProfile", "EnableFirewall"): 1,
        (fw + r"\PublicProfile", "EnableFirewall"): 0,
        (hd.RDP_KEY, "fDenyTSConnections"): 0,
        (hd.RDP_KEY + r"\WinStations\RDP-Tcp", "UserAuthentication"): 0,
        (r"SYSTEM\CurrentControlSet\Services\srv", "Start"): 3,
    }, {r"SYSTEM\CurrentControlSet\Services\srv"})
    assert hd.windows_hardening(reg, exists) == {
        "firewall_off": ["Public"], "smb1": True, "rdp_enabled": True, "rdp_nla": False}

    # Group policy wins; SMBv1 switched off; RDP off.
    reg, exists = registry({
        (fw + r"\PublicProfile", "EnableFirewall"): 0,
        (hd.FIREWALL_POLICY + r"\PublicProfile", "EnableFirewall"): 1,
        (r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1"): 0,
        (hd.RDP_KEY, "fDenyTSConnections"): 1,
    }, {r"SYSTEM\CurrentControlSet\Services\srv"})
    assert hd.windows_hardening(reg, exists) == {
        "firewall_off": [], "smb1": False, "rdp_enabled": False, "rdp_nla": None}


def test_checker_never_breaks_reports(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken() -> Hardening:
        raise RuntimeError("odd machine")

    monkeypatch.setattr(hd, "hardening", broken)
    assert hd.HardeningChecker().get() is None


def test_this_machine() -> None:
    """Runs the real collector here (Windows or Linux): it must not fail."""
    info = hd.HardeningChecker().get()
    assert info is None or isinstance(info, Hardening)


# ------------------------------------------------------------------------------ problems


def test_problems() -> None:
    found = agents.hardening_problems(Hardening(
        ssh_password_login=True, ssh_root_login="yes", ssh_empty_passwords=True,
        firewall="", auto_updates=False))
    assert {k: p.severity for k, p in found.items()} == {
        "ssh_empty": "critical", "ssh_root": "high", "ssh_passwords": "medium",
        "firewall": "low", "auto_updates": "low"}
    found = agents.hardening_problems(Hardening(
        ssh_password_login=False, ssh_root_login="yes", firewall="ufw", auto_updates=True))
    assert {k: p.severity for k, p in found.items()} == {"ssh_root": "low"}
    found = agents.hardening_problems(Hardening(
        firewall_off=["Private"], smb1=True, rdp_enabled=True, rdp_nla=False))
    assert {k: p.severity for k, p in found.items()} == {
        "windows_firewall": "medium", "smb1": "high", "rdp_nla": "high"}
    assert "WannaCry" in found["smb1"].text
    assert agents.hardening_problems(Hardening()) == {}  # unknown is never a problem


async def test_shown_on_the_system_page(app_client: ClientFactory, db: Database) -> None:
    client = app_client()
    csrf = await sign_up(client, "ama@example.com")
    code = CODE_RE.search((await client.post(
        "/systems", data={"name": "Box", "csrf_token": csrf})).text).group(1)
    api = app_client()
    token = (await api.post("/v1/agent/enroll", json={
        "code": code, "hostname": "h", "os": "linux"})).json()["token"]
    body = report(hardening=Hardening(ssh_password_login=True, ssh_root_login="yes",
                                      firewall="", auto_updates=True)).model_dump_json()
    r = await api.post("/v1/agent/report", headers={"Authorization": f"Bearer {token}"},
                       content=body)
    assert r.status_code == 200, r.text
    async with db.session() as s:
        agent = (await s.execute(select(Agent))).scalar_one()
    assert {"ssh_root", "ssh_passwords", "firewall"} <= set(agents.problems(agent))
    page = (await client.get(f"/systems/{agent.id}")).text
    assert "Logins and protections" in page and "None found" in page
    assert "Accepted" in page
