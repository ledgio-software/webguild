"""Alerts: recorded in the database and sent by email to everyone in the organisation."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from email.message import EmailMessage
from typing import Protocol

import aiosmtplib
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from webguild.cloud import channels
from webguild.cloud.models import Agent, Alert, Heartbeat, Organization, Site, User
from webguild.cloud.plans import get_plan
from webguild.cloud.settings import CloudSettings
from webguild.core.models import utcnow

log = logging.getLogger("webguild.alerts")


@dataclass
class Email:
    to: str
    subject: str
    body: str


class Mailer(Protocol):
    async def send(self, email: Email) -> None: ...


class LogMailer:
    """Development: print emails to the log instead of sending them."""

    async def send(self, email: Email) -> None:
        log.warning("EMAIL to=%s subject=%s\n%s", email.to, email.subject, email.body)


@dataclass
class MemoryMailer:
    """Tests: keep emails in a list."""

    outbox: list[Email] = field(default_factory=list)

    async def send(self, email: Email) -> None:
        self.outbox.append(email)


class SmtpMailer:
    def __init__(self, settings: CloudSettings):
        self.s = settings

    async def send(self, email: Email) -> None:
        msg = EmailMessage()
        msg["From"] = self.s.smtp_from
        msg["To"] = email.to
        msg["Subject"] = email.subject
        msg.set_content(email.body)
        implicit_tls = self.s.smtp_port == 465  # 465: TLS from the start; 587: STARTTLS
        await aiosmtplib.send(
            msg,
            hostname=self.s.smtp_host,
            port=self.s.smtp_port,
            use_tls=implicit_tls,
            start_tls=not implicit_tls,
            username=self.s.smtp_username,
            password=self.s.smtp_password.get_secret_value() if self.s.smtp_password else None,
            timeout=20,
        )


def make_mailer(settings: CloudSettings) -> Mailer:
    return SmtpMailer(settings) if settings.smtp_host else LogMailer()


async def raise_alert(
    db: AsyncSession,
    mailer: Mailer,
    settings: CloudSettings,
    *,
    kind: str,
    severity: str,
    subject: str,
    body: str,
    site: Site | None = None,
    heartbeat: Heartbeat | None = None,
    agent: Agent | None = None,
    org_id: str | None = None,
    link: str | None = None,
) -> Alert:
    """Record an alert about a site, heartbeat or system (or, with org_id and link, about
    the whole account) and email it, unless paused."""
    now = utcnow()
    base = settings.base_url.rstrip("/")
    if site is not None:
        org_id, paused, link = site.org_id, site.is_paused(now), f"{base}/sites/{site.id}"
    elif heartbeat is not None:
        org_id, paused = heartbeat.org_id, heartbeat.paused
        link = f"{base}/heartbeats/{heartbeat.id}"
    elif agent is not None:
        org_id, paused, link = agent.org_id, False, f"{base}/systems/{agent.id}"
    elif org_id is not None and link is not None:
        paused, link = False, f"{base}{link}"
    else:
        raise ValueError("an alert needs a site, a heartbeat or a system")
    alert = Alert(org_id=org_id, site_id=site.id if site else None,
                  heartbeat_id=heartbeat.id if heartbeat else None,
                  agent_id=agent.id if agent else None, kind=kind,
                  severity=severity, subject=subject, body=body, suppressed=paused)
    db.add(alert)
    await db.flush()

    if not alert.suppressed:
        recipients = (await db.execute(
            select(User.email).where(User.org_id == org_id,
                                     User.email_verified_at.is_not(None))
        )).scalars().all()  # never email an address nobody has confirmed
        errors = []
        for to in recipients:
            try:
                await mailer.send(Email(to=to, subject=f"[WebGuild] {subject}",
                                        body=f"{body}\n\nOpen in WebGuild: {link}\n"))
            except Exception as exc:  # one bad address must not stop the others
                errors.append(f"{to}: {exc}")
                log.exception("sending alert email to %s failed", to)
        alert.sent_at = utcnow()
        alert.error = "; ".join(errors) or None
        # WhatsApp and webhooks: queued here, sent by the worker with retries.
        org = await db.get(Organization, org_id)
        if org is not None:
            await channels.queue_alert(db, settings, get_plan(org.plan), alert, now)
    await db.commit()
    return alert
