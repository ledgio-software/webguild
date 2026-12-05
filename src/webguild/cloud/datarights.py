"""Customers' data rights: download everything we hold, and delete it all.

Ghana's Data Protection Act and the GDPR give people the right to a copy of their data and
to have it erased. Both work on the whole organisation, through the tenancy helpers.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

import webguild
from webguild.cloud import audit
from webguild.cloud.models import (
    Alert,
    AuditLog,
    FindingRow,
    Invite,
    Organization,
    Scan,
    Site,
    User,
)
from webguild.cloud.tenancy import owned
from webguild.core.models import utcnow


def _when(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


async def export_org(db: AsyncSession, org: Organization) -> dict[str, Any]:
    """Everything about this organisation, as plain JSON. Never secrets: no password hashes,
    two-factor keys, recovery codes or session tokens."""
    users = (await db.execute(owned(User, org.id).order_by(User.created_at))).scalars().all()
    sites = (await db.execute(owned(Site, org.id).order_by(Site.name))).scalars().all()
    scans = (await db.execute(owned(Scan, org.id).order_by(Scan.started_at))).scalars().all()
    findings = (await db.execute(owned(FindingRow, org.id))).scalars().all()
    alerts = (await db.execute(owned(Alert, org.id).order_by(Alert.created_at))).scalars().all()
    invites = (await db.execute(owned(Invite, org.id))).scalars().all()

    by_scan: dict[str, list[dict[str, Any]]] = {}
    for f in findings:
        by_scan.setdefault(f.scan_id, []).append({
            "check_id": f.check_id, "severity": f.severity, "title": f.title,
            "detail": f.detail, "why": f.why, "fix": f.fix, "evidence": f.evidence,
        })

    return {
        "format": "webguild-export/1",
        "exported_at": utcnow().isoformat(),
        "webguild_version": webguild.__version__,
        "organization": {"id": org.id, "name": org.name, "plan": org.plan,
                         "created_at": _when(org.created_at)},
        "users": [{
            "email": u.email, "name": u.name, "role": u.role,
            "created_at": _when(u.created_at), "last_login_at": _when(u.last_login_at),
            "email_confirmed_at": _when(u.email_verified_at),
            "two_factor_enabled": u.totp_enabled_at is not None,
        } for u in users],
        "pending_invites": [{"email": i.email, "invited_by": i.invited_by,
                             "created_at": _when(i.created_at)} for i in invites],
        "sites": [{
            "id": s.id, "name": s.name, "url": s.url, "created_at": _when(s.created_at),
            "ownership_verified_at": _when(s.verified_at),
            "ownership_verified_by": s.verify_method,
            "is_up": s.is_up, "down_since": _when(s.down_since),
            "last_uptime_check_at": _when(s.last_uptime_at),
            "last_uptime_error": s.last_uptime_error,
            "last_response_ms": s.last_response_ms,
            "alerts_paused_until": _when(s.paused_until),
        } for s in sites],
        "scans": [{
            "id": sc.id, "site_id": sc.site_id, "status": sc.status, "deep": sc.deep,
            "started_at": _when(sc.started_at), "finished_at": _when(sc.finished_at),
            "worst": sc.worst, "counts": sc.counts, "error": sc.error,
            "checks": sc.checks, "findings": by_scan.get(sc.id, []),
        } for sc in scans],
        "alerts": [{
            "site_id": a.site_id, "kind": a.kind, "severity": a.severity,
            "subject": a.subject, "body": a.body, "created_at": _when(a.created_at),
            "sent_at": _when(a.sent_at), "suppressed": a.suppressed,
        } for a in alerts],
    }


async def delete_org(db: AsyncSession, org: Organization) -> list[str]:
    """Delete the organisation and everything in it. Returns the users' emails (to send a
    goodbye email). Commits.

    The database removes users, sessions, sites, scans, findings, alerts and invites with it
    (ON DELETE CASCADE). The staff audit log is kept, as it records what *we* did, but names
    and emails are removed from it.
    """
    emails = list((await db.execute(
        select(User.email).where(User.org_id == org.id))).scalars())
    await db.execute(update(AuditLog).where(AuditLog.org_id == org.id).values(detail={}))
    audit.record(db, "customer", "account_deleted", org_id=org.id)
    await db.execute(delete(Organization).where(Organization.id == org.id))
    await db.commit()
    return emails
