"""Systems: servers and computers running the WebGuild Agent.

The web app only stores reports (record_report). The worker decides each system's state and
its problems, and sends alerts, so alerts follow one set of rules (worker.run_agents).

Our outage is not their outage: an agent can only report while our web app is up, so a
system is only called offline if our web app was up when its report was due (as for Pulse).
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from webguild.cloud import pulse
from webguild.cloud.models import Agent, ServiceStatus
from webguild.cloud.security import token_hash
from webguild.core.agent_report import INTERVAL_SECONDS, AgentConfig, Report

CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no 0/O or 1/I
CODE_VALID = timedelta(hours=1)
# Two missed reports (plus a little slack) before a system counts as offline.
OFFLINE_AFTER = timedelta(seconds=2 * INTERVAL_SECONDS + 30)
OLD_SIGNATURES_DAYS = 7
DISK_CHOICES = (80, 85, 90, 95)


# ------------------------------------------------------------------------------ enrolment


def new_code() -> str:
    """A one-time code like ABCD-2345, easy to read out and type."""
    raw = "".join(secrets.choice(CODE_ALPHABET) for _ in range(8))
    return f"{raw[:4]}-{raw[4:]}"


def normalise_code(code: str) -> str:
    raw = "".join(c for c in code.upper() if c.isalnum())
    return f"{raw[:4]}-{raw[4:]}"


def set_code(agent: Agent, now: datetime) -> str:
    code = new_code()
    agent.enroll_code_hash = token_hash(code)
    agent.enroll_expires_at = now + CODE_VALID
    return code


def config_for(agent: Agent) -> AgentConfig:
    return AgentConfig(services=list(agent.watch_services or []), local_url=agent.local_url,
                       disk_percent=agent.disk_percent)


# ------------------------------------------------------------------------------ reports


def record_report(agent: Agent, report: Report, now: datetime) -> None:
    """Store the newest report. Caller commits."""
    agent.report = report.model_dump(mode="json")
    agent.hostname = report.hostname
    agent.os = report.os
    agent.os_version = report.os_version
    agent.agent_version = report.agent_version
    agent.last_seen_at = now
    agent.reports += 1
    agent.dirty = True


@dataclass(frozen=True)
class Problem:
    severity: str
    text: str

    def as_json(self) -> dict[str, str]:
        return {"severity": self.severity, "text": self.text}


def problems(agent: Agent) -> dict[str, Problem]:
    """The problems in the latest report, keyed so the same problem keeps its key."""
    if not agent.report:
        return {}
    report = Report.model_validate(agent.report)
    found: dict[str, Problem] = {}
    for d in report.disks:
        if d.percent >= agent.disk_percent:
            found[f"disk:{d.mount}"] = Problem(
                "high", f"Disk {d.mount} is {d.percent:.0f}% full "
                        f"({size(d.total_bytes - d.used_bytes)} free).")
    watched = set(agent.watch_services or [])
    for s in report.services:
        if s.name not in watched:
            continue  # the agent reports what it was told; ignore leftovers
        if s.running is None:
            found[f"service:{s.name}"] = Problem(
                "medium", f"No service or program called {s.name} was found.")
        elif not s.running:
            found[f"service:{s.name}"] = Problem("high", f"{s.name} is not running.")
    if (u := report.local_url) is not None and agent.local_url and not u.ok:
        why = f"answered {u.status}" if u.status else (u.error or "did not answer")
        found["local_url"] = Problem(
            "high", f"{u.url} {why} when checked from the server itself.")
    if (w := report.windows) is not None:
        if w.defender_on is False:
            found["defender"] = Problem(
                "high", "Microsoft Defender antivirus or real-time protection is off.")
        elif w.signatures_age_days is not None and w.signatures_age_days > OLD_SIGNATURES_DAYS:
            found["defender_signatures"] = Problem(
                "medium", f"Defender's virus definitions are {w.signatures_age_days} days "
                          "old.")
        if w.updates_pending:
            found["updates"] = Problem(
                "medium", f"{w.updates_pending} Windows update"
                          f"{'s are' if w.updates_pending != 1 else ' is'} waiting to be "
                          "installed.")
    return found


def boot_time(agent: Agent) -> datetime | None:
    raw = agent.report.get("boot_time") if agent.report else None
    return Report.model_validate(agent.report).boot_time if raw else None


def size(n: int) -> str:
    size = float(n)
    for unit in ("bytes", "KB", "MB", "GB"):
        if size < 1024:
            return f"{size:.0f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


# ------------------------------------------------------------------------------ state


def target_state(agent: Agent, now: datetime, web: ServiceStatus | None) -> str | None:
    """new | online | offline, or None to wait (our own outage may be the cause)."""
    if agent.last_seen_at is None:
        return "new"
    if now - agent.last_seen_at <= OFFLINE_AFTER:
        return "online"
    if web is None or now - web.last_seen > pulse.STALE_AFTER:
        return None  # we are (or were just) down ourselves: hold
    expected = agent.last_seen_at + timedelta(seconds=INTERVAL_SECONDS)
    if web.up_since > expected and now < web.up_since + OFFLINE_AFTER:
        return None  # we were down when its report was due: give it time to reconnect
    return "offline"


def summary(agent: Agent) -> dict[str, Any]:
    """Numbers for the dashboard from the latest report."""
    if not agent.report:
        return {}
    r = Report.model_validate(agent.report)
    return {"report": r, "worst_disk": max((d.percent for d in r.disks), default=None)}
