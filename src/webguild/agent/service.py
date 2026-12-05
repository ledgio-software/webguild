"""Run the agent at start-up, with as few rights as possible.

Linux: a systemd service as a dedicated "webguild-agent" system user (no shell, no home),
with hardening: read-only system, private /tmp, no privilege escalation, a memory cap.
Windows: a start-up task that runs as the built-in LOCAL SERVICE account (no admin rights,
no network credentials), with no time limit and automatic restarts. The token folder is
readable only by LOCAL SERVICE and administrators.

Exit code 3 means "removed from the dashboard": neither system restarts the agent then.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from xml.sax.saxutils import escape

from webguild.agent.state import status_dir

UNIT_PATH = Path("/etc/systemd/system/webguild-agent.service")
USER = "webguild-agent"
TASK = "WebGuild Agent"
LOCAL_SERVICE_SID = "S-1-5-19"
EVENT_LOG_READERS_SID = "S-1-5-32-573"
REVOKED_EXIT = 3


def agent_command() -> list[str]:
    if getattr(sys, "frozen", False):  # the installed webguild-agent.exe / binary
        return [sys.executable, "run"]
    exe = shutil.which("webguild-agent")
    return [exe, "run"] if exe else [sys.executable, "-m", "webguild.agent", "run"]


def systemd_unit(command: list[str], home: Path) -> str:
    return f"""[Unit]
Description=WebGuild Agent (reports this machine's health to WebGuild)
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
User={USER}
Group={USER}
Environment=WEBGUILD_AGENT_HOME={home}
ExecStart={" ".join(command)}
Restart=on-failure
RestartSec=30
RestartPreventExitStatus={REVOKED_EXIT}
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
ReadWritePaths={home}
MemoryMax=100M

[Install]
WantedBy=multi-user.target
"""


def windows_task_xml(command: list[str], home: Path) -> str:
    """Task Scheduler definition. Unlike `schtasks /Create /SC ONSTART`, it removes the
    default 3-day time limit (which would silently stop the agent) and restarts it."""
    program, args = command[0], " ".join(
        f'"{a}"' if " " in a else a for a in command[1:])
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>WebGuild Agent: reports this machine's health to WebGuild.</Description>
  </RegistrationInfo>
  <Triggers>
    <BootTrigger><Enabled>true</Enabled><Delay>PT30S</Delay></BootTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{LOCAL_SERVICE_SID}</UserId>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <AllowHardTerminate>true</AllowHardTerminate>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
    <RestartOnFailure><Interval>PT1M</Interval><Count>999</Count></RestartOnFailure>
    <Hidden>false</Hidden>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{escape(program)}</Command>
      <Arguments>{escape(args)}</Arguments>
      <WorkingDirectory>{escape(str(home))}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"""


def windows_acl_commands(home: Path, status: Path) -> list[list[str]]:
    """The token folder: LOCAL SERVICE and administrators only. The status folder (no
    secrets, read by the tray icon): everyone may read it."""
    return [
        ["icacls", str(home), "/inheritance:r", "/grant:r",
         "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", f"*{LOCAL_SERVICE_SID}:(OI)(CI)M"],
        ["icacls", str(status), "/inheritance:r", "/grant:r",
         "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", f"*{LOCAL_SERVICE_SID}:(OI)(CI)M",
         "*S-1-5-32-545:(OI)(CI)RX"],
    ]


def _sh(args: list[str], *, check: bool = True) -> int:
    """Run one of the fixed system tools above (never anything from the cloud)."""
    return subprocess.run(args, check=check, capture_output=not check).returncode  # noqa: S603


def install(home: Path) -> str:
    """Install and start. Needs root / administrator. Returns what was done."""
    command = agent_command()
    if sys.platform == "win32":
        status = status_dir()
        status.mkdir(parents=True, exist_ok=True)
        for cmd in windows_acl_commands(home, status):
            _sh(cmd)
        # Read-only access to the Security log, to count failed logons (event 4625).
        # Already a member: the command fails harmlessly.
        _sh(["powershell", "-NoProfile", "-NonInteractive", "-Command",
             f"Add-LocalGroupMember -SID {EVENT_LOG_READERS_SID} -Member {LOCAL_SERVICE_SID}"],
            check=False)
        with tempfile.TemporaryDirectory() as tmp:
            xml = Path(tmp) / "task.xml"
            xml.write_text(windows_task_xml(command, home), encoding="utf-16")
            _sh(["schtasks", "/Create", "/F", "/TN", TASK, "/XML", str(xml)])
        _sh(["schtasks", "/Run", "/TN", TASK])
        return (f"Started '{TASK}' (runs at start-up as LOCAL SERVICE). Check it in Task "
                "Scheduler, or with: webguild-agent status")
    if not shutil.which("systemctl"):
        raise RuntimeError("systemd was not found. Start 'webguild-agent run' at boot "
                           "with your system's service manager.")
    if _sh(["id", "-u", USER], check=False) != 0:
        _sh(["useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", USER])
    if _sh(["getent", "group", "adm"], check=False) == 0:
        # Debian/Ubuntu: read-only access to /var/log/auth.log, to count failed logins.
        _sh(["usermod", "--append", "--groups", "adm", USER], check=False)
    _sh(["chown", "-R", f"{USER}:{USER}", str(home)])
    UNIT_PATH.write_text(systemd_unit(command, home), encoding="utf-8")
    _sh(["systemctl", "daemon-reload"])
    _sh(["systemctl", "enable", "--now", "webguild-agent"])
    _sh(["systemctl", "restart", "webguild-agent"])  # pick up a new token after re-enrolling
    return "Service webguild-agent installed and started (systemctl status webguild-agent)."


def uninstall() -> str:
    if sys.platform == "win32":
        _sh(["schtasks", "/End", "/TN", TASK], check=False)
        _sh(["schtasks", "/Delete", "/F", "/TN", TASK], check=False)
        return f"Scheduled task '{TASK}' removed."
    _sh(["systemctl", "disable", "--now", "webguild-agent"], check=False)
    UNIT_PATH.unlink(missing_ok=True)
    _sh(["systemctl", "daemon-reload"], check=False)
    return "Service webguild-agent removed."
