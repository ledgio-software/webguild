"""Pulse heartbeats: scheduled jobs check in by calling a secret URL.

States: new (never checked in) → up → late (missed its deadline) or failed (reported a
failure) → up again. The web app only records check-ins; the worker decides the state and
sends alerts, so alerts follow one set of rules.

Our outage is not their outage: a check-in can only arrive while our web app is up. The
web app records that it is alive every 30 seconds (ServiceStatus "web"). Before calling a
job late, the worker checks that the web app was up for the whole time the check-in should
have arrived; if not, it waits a full grace period after we came back.
"""

from __future__ import annotations

import secrets
from datetime import datetime, timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from webguild.cloud.models import Delivery, Heartbeat, HeartbeatPing, ServiceStatus

WEB = "web"
WORKER = "worker"
ALIVE_EVERY = timedelta(seconds=30)
STALE_AFTER = timedelta(minutes=2)   # web not seen for this long: assume it is down
KEEP_PINGS = 50
MESSAGE_LIMIT = 1000

PERIODS = {  # label -> seconds
    "5 minutes": 300, "15 minutes": 900, "1 hour": 3600, "6 hours": 21600,
    "1 day": 86400, "1 week": 604800,
}
GRACES = {"5 minutes": 300, "15 minutes": 900, "1 hour": 3600, "6 hours": 21600,
          "1 day": 86400}


def new_token() -> str:
    return secrets.token_urlsafe(16)


def label(seconds: int) -> str:
    for name, value in {**PERIODS, **GRACES}.items():
        if value == seconds:
            return name
    return f"{seconds // 60} minutes"


# ------------------------------------------------------------------------------ check-ins


async def record_ping(
    db: AsyncSession, hb: Heartbeat, kind: str, message: str, now: datetime
) -> None:
    """kind: ok | fail | start. Caller commits."""
    if kind == "start":
        hb.last_start_at = now
    else:
        if hb.last_start_at and now - hb.last_start_at <= timedelta(
                seconds=hb.period_seconds + hb.grace_seconds):
            hb.last_duration_ms = int((now - hb.last_start_at).total_seconds() * 1000)
        else:
            hb.last_duration_ms = None
        hb.last_start_at = None
        hb.last_ping_at = now
        hb.last_ping_kind = kind
        hb.next_due_at = now + timedelta(seconds=hb.period_seconds + hb.grace_seconds)
    hb.pings += 1
    hb.dirty = True
    db.add(HeartbeatPing(org_id=hb.org_id, heartbeat_id=hb.id, at=now, kind=kind,
                         message=message[:MESSAGE_LIMIT]))
    if hb.pings % 10 == 0:  # keep only the newest check-ins
        keep = select(HeartbeatPing.id).where(HeartbeatPing.heartbeat_id == hb.id) \
            .order_by(HeartbeatPing.at.desc()).limit(KEEP_PINGS)
        await db.execute(delete(HeartbeatPing).where(
            HeartbeatPing.heartbeat_id == hb.id, HeartbeatPing.id.not_in(keep)))


# ------------------------------------------------------------------------------ our health


async def mark_alive(db: AsyncSession, name: str, now: datetime) -> None:
    """Record that a part of WebGuild is running. A gap starts a new up_since."""
    row = await db.get(ServiceStatus, name)
    if row is None:
        db.add(ServiceStatus(name=name, up_since=now, last_seen=now))
    else:
        if now - row.last_seen > STALE_AFTER:
            row.up_since = now
        row.last_seen = now
    await db.commit()


# ------------------------------------------------------------------------------ state


def target_state(hb: Heartbeat, now: datetime, web: ServiceStatus | None) -> str | None:
    """The state this heartbeat should be in, or None to wait (we can't be sure yet)."""
    if hb.last_ping_at is None or hb.next_due_at is None:
        return "new"
    if hb.last_ping_kind == "fail":
        return "failed"
    if now < hb.next_due_at:
        return "up"
    # Overdue. Was our web app able to receive the check-in?
    if web is None or now - web.last_seen > STALE_AFTER:
        return None  # we are (or were just) down ourselves: hold
    expected = hb.next_due_at - timedelta(seconds=hb.grace_seconds)
    if web.up_since > expected and now < web.up_since + timedelta(seconds=hb.grace_seconds):
        return None  # we were down when it should have arrived: give it a grace period
    return "late"


# ------------------------------------------------------------------------------ status page

ALERTS_LATE = timedelta(minutes=10)  # a message still waiting this long means alerts are slow


async def our_status(db: AsyncSession, now: datetime, poll_seconds: float) -> list[dict[str, str]]:
    """WebGuild's own health for the public status page: three parts, each "up", "slow" or
    "down". Counts only: nothing about any customer."""

    worker = await db.get(ServiceStatus, WORKER)
    worker_stale = max(STALE_AFTER, timedelta(seconds=poll_seconds * 4))
    stopped = worker is None or now - worker.last_seen > worker_stale
    engine = "down" if stopped else "up"
    waiting = await db.scalar(
        select(func.count()).select_from(Delivery).where(
            Delivery.status == "pending", Delivery.created_at < now - ALERTS_LATE))
    if engine == "down":
        alerts = "down"
    elif waiting:
        alerts = "slow"
    else:
        alerts = "up"
    return [
        {"name": "Dashboard and API", "state": "up",  # this page answered, so it is up
         "detail": "Sign in, reports and agent check-ins."},
        {"name": "Monitoring", "state": engine,
         "detail": "Uptime checks, security scans and system checks."},
        {"name": "Alerts", "state": alerts,
         "detail": "Email, WhatsApp, Slack and webhook messages."},
    ]
