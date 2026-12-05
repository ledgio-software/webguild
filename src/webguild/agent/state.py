"""Where the agent keeps its token and settings (one small JSON file, readable only by the
account the agent runs as)."""

from __future__ import annotations

import contextlib
import json
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path

from webguild.core.agent_report import AgentConfig

FILE = "state.json"


def home() -> Path:
    if env := os.environ.get("WEBGUILD_AGENT_HOME"):
        return Path(env)
    if sys.platform == "win32":
        return Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "WebGuild" / "Agent"
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return Path("/var/lib/webguild-agent")
    return Path.home() / ".config" / "webguild-agent"


@dataclass
class State:
    server: str
    agent_id: str
    name: str
    token: str
    config: AgentConfig = field(default_factory=AgentConfig)

    def to_json(self) -> dict[str, object]:
        return {"server": self.server, "agent_id": self.agent_id, "name": self.name,
                "token": self.token, "config": self.config.model_dump(mode="json")}


def load(directory: Path | None = None) -> State | None:
    path = (directory or home()) / FILE
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    return State(server=data["server"], agent_id=data["agent_id"], name=data["name"],
                 token=data["token"], config=AgentConfig.model_validate(data.get("config", {})))


def save(state: State, directory: Path | None = None) -> Path:
    """Write atomically, readable only by the owner (on Windows the folder's permissions
    are set by install-service)."""
    directory = directory or home()
    directory.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        directory.chmod(0o700)
    path = directory / FILE
    tmp = directory / (FILE + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(state.to_json(), f, indent=2)
    os.replace(tmp, path)
    return path


def remove(directory: Path | None = None) -> None:
    with contextlib.suppress(FileNotFoundError):
        ((directory or home()) / FILE).unlink()


# ------------------------------------------------------------------------------ status
#
# A second, secret-free file that says how the agent is doing, for the tray icon and
# `webguild-agent status`. On Windows it lives in its own folder that every user may read
# (the token folder is for LOCAL SERVICE and administrators only).

STATUS_FILE = "status.json"


def status_dir() -> Path:
    if env := os.environ.get("WEBGUILD_AGENT_HOME"):
        return Path(env)
    if sys.platform == "win32":
        return Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "WebGuild" / "Status"
    return home()


@dataclass
class Status:
    name: str = ""
    server: str = ""
    agent_id: str = ""
    last_attempt_at: str | None = None   # ISO times
    last_ok_at: str | None = None
    error: str | None = None             # why the last report did not get through
    revoked: bool = False                # removed from the dashboard
    problems: list[str] = field(default_factory=list)

    @property
    def dashboard_url(self) -> str:
        return f"{self.server}/systems/{self.agent_id}" if self.server else ""


def write_status(status: Status, directory: Path | None = None) -> None:
    directory = directory or status_dir()
    try:
        directory.mkdir(parents=True, exist_ok=True)
        tmp = directory / (STATUS_FILE + ".tmp")
        tmp.write_text(json.dumps(status.__dict__, indent=2), encoding="utf-8")
        os.replace(tmp, directory / STATUS_FILE)
    except OSError:
        pass  # the status file is a convenience; never stop reporting over it


def read_status(directory: Path | None = None) -> Status | None:
    try:
        data = json.loads(((directory or status_dir()) / STATUS_FILE).read_text("utf-8"))
    except (OSError, ValueError):
        return None
    known = Status.__dataclass_fields__
    return Status(**{k: v for k, v in data.items() if k in known})
