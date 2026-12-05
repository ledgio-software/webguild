"""Security events, worked out on the machine: password guessing, new administrator
accounts, and changed files in the website folder (webshells, defacement).

Only counts, account names and file paths inside the chosen website folder leave the
machine: never log lines, IP addresses or file contents. Every probe has a time limit and
never raises.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import re
import sys
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

from webguild.agent.collect import _run
from webguild.core.agent_report import AgentConfig, FileChanges, Security

log = logging.getLogger("webguild.agent")

WINDOW = 15 * 60                 # failed logins are counted over this many seconds
ADMINS_EVERY = 15 * 60
FILES_EVERY = 5 * 60
MAX_FILES = 50_000
MAX_READ = 5_000_000             # bytes of new log per check, at most
AUTH_LOGS = ("/var/log/auth.log", "/var/log/secure")
FAILED = re.compile(rb"Failed password|Invalid user|authentication failure|"
                    rb"Connection closed by authenticating user|maximum authentication attempts")
# Server-side script types: a new one in a website folder is how webshells arrive.
SCRIPTS = {".php", ".phtml", ".php5", ".php7", ".phar", ".jsp", ".jspx", ".asp", ".aspx",
           ".ashx", ".asmx", ".cgi", ".pl", ".py", ".sh"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".cache", "cache"}
ADMIN_GROUPS = ("sudo", "wheel", "admin")
ADMIN_SID = "S-1-5-32-544"


# ------------------------------------------------------------------------------ logins


def count_failed(data: bytes) -> int:
    return sum(1 for line in data.splitlines() if FAILED.search(line))


class LoginWatcher:
    """Failed logins over the last 15 minutes. Starts counting from now (not history)."""

    def __init__(self) -> None:
        self.events: deque[tuple[float, int]] = deque()
        self._file: tuple[str, int, int] | None = None   # path, inode, offset
        self._win_last: float | None = None
        self.available = True

    def check(self, now: float | None = None) -> int | None:
        now = time.monotonic() if now is None else now
        if sys.platform == "win32":
            new = self._windows(now)
        elif sys.platform.startswith("linux"):
            new = self._linux()
        else:
            return None
        if new is None:
            return None
        self.events.append((now, new))
        while self.events and self.events[0][0] < now - WINDOW:
            self.events.popleft()
        return sum(n for _, n in self.events)

    def _linux(self) -> int | None:
        path = next((p for p in AUTH_LOGS if os.path.exists(p)), None)
        if path is None:
            return None
        try:
            st = os.stat(path)
            with open(path, "rb") as fh:
                if self._file is None or self._file[0] != path:
                    self._file = (path, st.st_ino, st.st_size)  # start at the end
                    return 0
                _, inode, offset = self._file
                if st.st_ino != inode or st.st_size < offset:
                    offset = 0  # the log was rotated: read the new file from the start
                fh.seek(offset)
                data = fh.read(MAX_READ)
                self._file = (path, st.st_ino, offset + len(data))
        except OSError:
            return None  # no permission (the agent user needs the adm group)
        return count_failed(data)

    def _windows(self, now: float) -> int | None:
        """Event 4625 (failed logon) since the last check, from the Security log."""
        if self._win_last is None:
            self._win_last = now
            return 0
        ms = int(min(now - self._win_last, 3600) * 1000) + 1000
        self._win_last = now
        query = f"*[System[(EventID=4625) and TimeCreated[timediff(@SystemTime) <= {ms}]]]"
        out = _run(["wevtutil", "qe", "Security", f"/q:{query}", "/c:5000", "/f:text"],
                   timeout=30)
        if out is None:
            return None
        if "Access is denied" in out or "access denied" in out.lower():
            return None
        return out.count("Event[")


# ------------------------------------------------------------------------------ admins


def parse_linux_admins(group: str, passwd: str) -> list[str]:
    names: set[str] = set()
    for line in group.splitlines():
        parts = line.split(":")
        if len(parts) >= 4 and parts[0] in ADMIN_GROUPS:
            names.update(n for n in parts[3].split(",") if n)
    for line in passwd.splitlines():
        parts = line.split(":")
        if len(parts) >= 3 and parts[2] == "0":
            names.add(parts[0])
    return sorted(names)


def admins() -> list[str] | None:
    if sys.platform.startswith("linux"):
        try:
            return parse_linux_admins(Path("/etc/group").read_text(encoding="utf-8"),
                                      Path("/etc/passwd").read_text(encoding="utf-8"))
        except OSError:
            return None
    if sys.platform == "win32":
        out = _run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                    f"Get-LocalGroupMember -SID {ADMIN_SID} | ForEach-Object {{ $_.Name }}"],
                   timeout=30)
        if out is None:
            return None
        return sorted({line.strip()[:200] for line in out.splitlines() if line.strip()})[:100]
    return None


# ------------------------------------------------------------------------------ files


def snapshot(folder: Path) -> dict[str, tuple[int, int]]:
    """Relative path -> (size, modified time) for every file, skipping caches."""
    out: dict[str, tuple[int, int]] = {}
    for root, dirs, files in os.walk(folder):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.startswith(".")]
        for name in files:
            path = Path(root) / name
            with contextlib.suppress(OSError):
                st = path.stat()
                out[path.relative_to(folder).as_posix()] = (st.st_size, st.st_mtime_ns)
            if len(out) >= MAX_FILES:
                return out
    return out


def compare(base: dict[str, tuple[int, int]], now: dict[str, tuple[int, int]],
            folder: str, baseline: int) -> FileChanges:
    added = sorted(set(now) - set(base))
    removed = sorted(set(base) - set(now))
    changed = sorted(p for p in set(now) & set(base) if now[p] != base[p])
    scripts = [p for p in added if Path(p).suffix.lower() in SCRIPTS]
    return FileChanges(folder=folder[:500], files=len(now), baseline=baseline,
                       added=added[:20], changed=changed[:20], removed=removed[:20],
                       added_count=len(added), changed_count=len(changed),
                       removed_count=len(removed), scripts_added=scripts[:20])


@dataclass
class FileWatcher:
    """Remembers the website folder's files (in the agent's folder, so restarts keep it)."""

    directory: Path | None = None
    _base: dict[str, tuple[int, int]] | None = None
    _key: tuple[str, int] | None = None
    _last: float = 0.0
    _result: FileChanges | None = field(default=None)

    def _path(self) -> Path | None:
        return self.directory / "files.json" if self.directory else None

    def _load(self, key: tuple[str, int]) -> dict[str, tuple[int, int]] | None:
        path = self._path()
        if path is None:
            return None
        with contextlib.suppress(OSError, ValueError, KeyError, TypeError):
            data = json.loads(path.read_text(encoding="utf-8"))
            if (data["folder"], data["baseline"]) == key:
                return {k: (v[0], v[1]) for k, v in data["files"].items()}
        return None

    def _save(self, key: tuple[str, int], files: dict[str, tuple[int, int]]) -> None:
        path = self._path()
        if path is None:
            return
        with contextlib.suppress(OSError):
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(".tmp")
            tmp.write_text(json.dumps({"folder": key[0], "baseline": key[1], "files": files}),
                           encoding="utf-8")
            tmp.replace(path)

    def check(self, config: AgentConfig, now: float | None = None) -> FileChanges | None:
        if not config.watch_folder:
            self._result = None
            return None
        now = time.monotonic() if now is None else now
        key = (config.watch_folder, config.files_baseline)
        if key == self._key and self._result is not None and now - self._last < FILES_EVERY:
            return self._result
        self._last = now
        folder = Path(config.watch_folder)
        if not folder.is_dir():
            self._result = FileChanges(folder=config.watch_folder[:500], files=0,
                                       baseline=config.files_baseline,
                                       error="The folder doesn't exist or can't be read.")
            return self._result
        current = snapshot(folder)
        if key != self._key:
            self._key = key
            self._base = self._load(key)
            if self._base is None:  # a new folder, or the dashboard accepted the changes
                self._base = current
                self._save(key, current)
        self._result = compare(self._base or {}, current, config.watch_folder,
                               config.files_baseline)
        return self._result


# ------------------------------------------------------------------------------ together


class EventWatch:
    def __init__(self, directory: Path | None = None) -> None:
        self.logins = LoginWatcher()
        self.files = FileWatcher(directory)
        self._admins: list[str] | None = None
        self._admins_at = 0.0

    def collect(self, config: AgentConfig) -> Security:
        now = time.monotonic()
        if not self._admins_at or now - self._admins_at >= ADMINS_EVERY:
            self._admins_at = now
            self._admins = admins()
        return Security(failed_logins=self.logins.check(now), admins=self._admins,
                        files=self.files.check(config, now))
