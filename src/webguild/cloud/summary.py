"""Weekly summary email: each site's uptime and security, in a few lines.

Sent once a week per organisation, to team members who confirmed their email and haven't
turned it off on the Account page. Downtime is worked out from the down/up alerts.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from webguild.cloud import decisions
from webguild.cloud.alerts import Email, Mailer
from webguild.cloud.models import Alert, FindingRow, Organization, Site, User
from webguild.cloud.settings import CloudSettings
from webguild.cloud.timefmt import format_duration

log = logging.getLogger("webguild.summary")

WEEK = timedelta(days=7)
SEVERITY_ORDER = ["critical", "high", "medium", "low"]


async def _downtime(
    db: AsyncSession, site: Site, start: datetime, now: datetime
) -> tuple[int, timedelta]:
    """(number of outages, total time down) between start and now."""
    events = (await db.execute(
        select(Alert.kind, Alert.created_at).where(
            Alert.site_id == site.id, Alert.org_id == site.org_id,
            Alert.kind.in_(("down", "up")), Alert.created_at >= start)
        .order_by(Alert.created_at))).all()
    outages, total = 0, timedelta()
    down_at = start if site.down_since and site.down_since < start else None
    for kind, at in events:
        if kind == "down" and down_at is None:
            down_at, outages = at, outages + 1
        elif kind == "up" and down_at is not None:
            total += at - down_at
            down_at = None
    if down_at is not None:  # still down
        total += now - down_at
        if down_at == start:
            outages += 1
    return outages, total


async def _open_problems(db: AsyncSession, site: Site) -> dict[str, int]:
    if not site.last_scan_id:
        return {}
    decided = await decisions.for_site(db, site)
    rows = (await db.execute(select(FindingRow.check_id, FindingRow.title, FindingRow.severity)
                             .where(FindingRow.scan_id == site.last_scan_id,
                                    FindingRow.org_id == site.org_id))).all()
    counts: dict[str, int] = {}
    for check_id, title, sev in rows:
        if (check_id, title) not in decided:
            counts[sev] = counts.get(sev, 0) + 1
    return counts


async def build(
    db: AsyncSession, org: Organization, settings: CloudSettings, now: datetime
) -> str | None:
    """The summary text, or None if the organisation has no sites."""
    sites = (await db.execute(select(Site).where(Site.org_id == org.id)
                              .order_by(Site.name))).scalars().all()
    if not sites:
        return None
    start = now - WEEK
    base = settings.base_url.rstrip("/")
    lines = [f"Your WebGuild summary for {org.name}, "
             f"{start:%d %b} to {now:%d %b %Y}.", ""]
    for site in sites:
        lines.append(f"{site.name} ({site.url})")
        if site.is_up is False:
            lines.append(f"  Uptime: DOWN since {site.down_since:%d %b %H:%M} UTC")
        outages, down_for = await _downtime(db, site, start, now)
        if site.is_up is None:
            lines.append("  Uptime: not checked yet")
        elif outages == 0:
            lines.append("  Uptime: no outages this week")
        else:
            lines.append(f"  Uptime: {outages} outage{'s' if outages != 1 else ''}, "
                         f"down for {format_duration(down_for)} in total")
        problems = await _open_problems(db, site)
        if not site.last_scan_id:
            lines.append("  Security: first scan pending")
        elif not problems:
            lines.append("  Security: no open problems")
        else:
            parts = [f"{problems[s]} {s}" for s in SEVERITY_ORDER if problems.get(s)]
            lines.append(f"  Security: open problems: {', '.join(parts) or 'info only'}")
        if site.last_scan_at:
            lines.append(f"  Last scan: {site.last_scan_at:%d %b %H:%M} UTC")
        lines.append(f"  Details: {base}/sites/{site.id}")
        lines.append("")
    lines.append(f"Stop these summaries on your Account page: {base}/account")
    return "\n".join(lines) + "\n"


async def send_due(
    db: AsyncSession, mailer: Mailer, settings: CloudSettings, now: datetime
) -> int:
    """Send every summary that is due. Returns the number of organisations handled."""
    due = (await db.execute(select(Organization).where(
        func.coalesce(Organization.summary_sent_at, Organization.created_at) <= now - WEEK,
    ).limit(200))).scalars().all()
    for org in due:
        org.summary_sent_at = now  # first, so a mail problem can't cause a resend loop
        await db.commit()
        body = await build(db, org, settings, now)
        if body is None:
            continue
        recipients = (await db.execute(select(User.email).where(
            User.org_id == org.id, User.weekly_summary.is_(True),
            User.email_verified_at.is_not(None)))).scalars().all()
        for to in recipients:
            try:
                await mailer.send(Email(to=to, subject=f"[WebGuild] Weekly summary: {org.name}",
                                        body=body))
            except Exception:
                log.exception("weekly summary to %s failed", to)
    return len(due)
