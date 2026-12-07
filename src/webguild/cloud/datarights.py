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
    Agent,
    Alert,
    ApiKey,
    AuditLog,
    Channel,
    FindingRow,
    Heartbeat,
    HeartbeatPing,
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
    chans = (await db.execute(owned(Channel, org.id))).scalars().all()
    systems = (await db.execute(owned(Agent, org.id).order_by(Agent.name))).scalars().all()
    beats = (await db.execute(owned(Heartbeat, org.id).order_by(Heartbeat.name))).scalars().all()
    keys = (await db.execute(owned(ApiKey, org.id).order_by(ApiKey.created_at))).scalars().all()
    pings = (await db.execute(
        owned(HeartbeatPing, org.id).order_by(HeartbeatPing.at))).scalars().all()
    by_beat: dict[str, list[dict[str, Any]]] = {}
    for p in pings:
        by_beat.setdefault(p.heartbeat_id, []).append(
            {"at": _when(p.at), "kind": p.kind, "message": p.message})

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
        "alert_channels": [{  # no full addresses or secrets
            "kind": c.kind, "name": c.name, "address": c.target_hint,
            "min_severity": c.min_severity, "enabled": c.enabled,
            "confirmed_at": _when(c.verified_at), "created_at": _when(c.created_at),
        } for c in chans],
        "systems": [{  # no tokens or enrolment codes
            "id": a.id, "name": a.name, "created_at": _when(a.created_at),
            "enrolled_at": _when(a.enrolled_at), "hostname": a.hostname, "os": a.os,
            "os_version": a.os_version, "agent_version": a.agent_version,
            "last_report_at": _when(a.last_seen_at), "state": a.state,
            "watch_services": a.watch_services, "local_url": a.local_url,
            "disk_percent": a.disk_percent, "problems": a.issues, "latest_report": a.report,
            "known_ports": a.known_ports, "installed_packages": a.inventory,
            "security_updates": a.vulns,
        } for a in systems],
        "heartbeats": [{  # no check-in URL: it is a credential
            "id": h.id, "name": h.name, "created_at": _when(h.created_at),
            "period_seconds": h.period_seconds, "grace_seconds": h.grace_seconds,
            "paused": h.paused, "state": h.state, "last_check_in_at": _when(h.last_ping_at),
            "recent_check_ins": by_beat.get(h.id, []),
        } for h in beats],
        "alerts": [{
            "site_id": a.site_id, "heartbeat_id": a.heartbeat_id, "system_id": a.agent_id,
            "kind": a.kind,
            "severity": a.severity,
            "subject": a.subject, "body": a.body, "created_at": _when(a.created_at),
            "sent_at": _when(a.sent_at), "suppressed": a.suppressed,
        } for a in alerts],
        "api_keys": [{  # never the key or its hash
            "name": k.name, "starts_with": k.prefix, "scope": k.scope,
            "created_by": k.created_by, "created_at": _when(k.created_at),
            "last_used_at": _when(k.last_used_at), "revoked_at": _when(k.revoked_at),
        } for k in keys],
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
