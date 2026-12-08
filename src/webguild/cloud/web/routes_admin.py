"""Admin back office for WebGuild staff: customers, plans, problems, audit log.

These are the only pages that read across organisations, on purpose. Every view of a
customer's account and every change is written to the audit log.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Form, Request, Response
from sqlalchemy import func, or_, select

from webguild.cloud import audit, billing, security_events, twofactor
from webguild.cloud.models import (
    Alert,
    AuditLog,
    Organization,
    PublicScan,
    Scan,
    SecurityEvent,
    Site,
    User,
)
from webguild.cloud.plans import PLANS
from webguild.cloud.security import end_all_sessions
from webguild.cloud.tenancy import NotFound
from webguild.cloud.web.deps import DB, Admin, CsrfAdmin
from webguild.cloud.web.render import redirect, render
from webguild.core.models import utcnow

router = APIRouter(prefix="/admin")


async def _count(db: DB, model: Any, *where: Any) -> int:
    return (await db.execute(select(func.count()).select_from(model).where(*where))).scalar_one()


@router.get("")
async def overview(request: Request, db: DB, current: Admin) -> Response:
    day_ago = utcnow() - timedelta(days=1)
    plans = dict((await db.execute(
        select(Organization.plan, func.count()).group_by(Organization.plan)
    )).all())
    stats = {
        "orgs": await _count(db, Organization),
        "users": await _count(db, User),
        "unconfirmed": await _count(db, User, User.email_verified_at.is_(None)),
        "sites": await _count(db, Site),
        "down": await _count(db, Site, Site.is_up.is_(False)),
        "scans_24h": await _count(db, Scan, Scan.started_at > day_ago),
        "failed_24h": await _count(db, Scan, Scan.status == "failed", Scan.started_at > day_ago),
        "public_24h": await _count(db, PublicScan, PublicScan.requested_at > day_ago),
        "alerts_24h": await _count(db, Alert, Alert.created_at > day_ago),
        "email_errors_24h": await _count(db, Alert, Alert.error.is_not(None),
                                         Alert.created_at > day_ago),
        "signups_24h": await _count(db, Organization, Organization.created_at > day_ago),
    }
    return render(request, "admin/overview.html", {"stats": stats, "plans": plans,
                                                   "all_plans": PLANS})


@router.get("/orgs")
async def orgs(request: Request, db: DB, current: Admin, q: str = "") -> Response:
    users = (select(func.count()).where(User.org_id == Organization.id)
             .correlate(Organization).scalar_subquery())
    sites = (select(func.count()).where(Site.org_id == Organization.id)
             .correlate(Organization).scalar_subquery())
    query = select(Organization, users, sites).order_by(Organization.created_at.desc())
    q = q.strip()[:200]
    if q:
        like = f"%{q.lower()}%"
        query = query.where(or_(
            func.lower(Organization.name).like(like),
            Organization.id.in_(select(User.org_id).where(User.email.like(like))),
            Organization.id.in_(select(Site.org_id).where(func.lower(Site.url).like(like))),
        ))
    rows = (await db.execute(query.limit(200))).all()
    return render(request, "admin/orgs.html", {"rows": rows, "q": q, "plans": PLANS})


async def _org(db: DB, org_id: str) -> Organization:
    org = await db.get(Organization, org_id)
    if org is None:
        raise NotFound
    return org


@router.get("/orgs/{org_id}")
async def org_detail(request: Request, db: DB, current: Admin, org_id: str) -> Response:
    org = await _org(db, org_id)
    users = (await db.execute(
        select(User).where(User.org_id == org.id).order_by(User.created_at))).scalars().all()
    sites = (await db.execute(
        select(Site).where(Site.org_id == org.id).order_by(Site.name))).scalars().all()
    alerts = (await db.execute(
        select(Alert).where(Alert.org_id == org.id)
        .order_by(Alert.created_at.desc()).limit(20))).scalars().all()
    history = (await db.execute(
        select(AuditLog).where(AuditLog.org_id == org.id)
        .order_by(AuditLog.created_at.desc()).limit(20))).scalars().all()
    audit.record(db, current.user.email, "view_org", org_id=org.id)
    await db.commit()
    return render(request, "admin/org.html", {
        "org": org, "users": users, "sites": sites, "alerts": alerts, "history": history,
        "plans": PLANS,
    })


@router.post("/orgs/{org_id}/plan")
async def change_plan(
    request: Request, db: DB, current: CsrfAdmin, org_id: str,
    plan: Annotated[str, Form()] = "",
) -> Response:
    org = await _org(db, org_id)
    if plan not in PLANS:
        return redirect(request, f"/admin/orgs/{org.id}", flash="Unknown plan.", kind="error")
    if plan != org.plan:
        await billing.set_plan(db, org, plan, actor=current.user.email, reason="staff")
        org.billing_status = "manual" if plan != "free" else "none"
        org.renews = False
        await db.commit()
    return redirect(request, f"/admin/orgs/{org.id}",
                    flash=f"{org.name} is on the {PLANS[plan].label} plan.", kind="success")


async def _org_user(db: DB, org_id: str, user_id: str) -> User:
    user = await db.get(User, user_id)
    if user is None or user.org_id != org_id:
        raise NotFound
    return user


@router.post("/orgs/{org_id}/users/{user_id}/confirm-email")
async def confirm_email(
    request: Request, db: DB, current: CsrfAdmin, org_id: str, user_id: str
) -> Response:
    """For a customer whose confirmation email never arrived, after checking who they are."""
    user = await _org_user(db, org_id, user_id)
    if not user.email_verified_at:
        user.email_verified_at = utcnow()
        audit.record(db, current.user.email, "confirm_email", org_id=org_id, user=user.email)
        await db.commit()
    return redirect(request, f"/admin/orgs/{org_id}", flash=f"{user.email} is confirmed.",
                    kind="success")


@router.post("/orgs/{org_id}/users/{user_id}/logout")
async def logout_everywhere(
    request: Request, db: DB, current: CsrfAdmin, org_id: str, user_id: str
) -> Response:
    """If an account may be compromised: end all its sessions."""
    user = await _org_user(db, org_id, user_id)
    await end_all_sessions(db, user)
    audit.record(db, current.user.email, "logout_everywhere", org_id=org_id, user=user.email)
    await db.commit()
    return redirect(request, f"/admin/orgs/{org_id}",
                    flash=f"{user.email} was logged out on every device.", kind="success")


@router.post("/orgs/{org_id}/users/{user_id}/reset-2fa")
async def reset_two_factor(
    request: Request, db: DB, current: CsrfAdmin, org_id: str, user_id: str
) -> Response:
    """For a customer who lost their phone and recovery codes, after checking who they are.
    Also logs them out everywhere, in case someone else has the password."""
    user = await _org_user(db, org_id, user_id)
    if user.id == current.user.id:
        return redirect(request, f"/admin/orgs/{org_id}", kind="error",
                        flash="Ask another staff member to reset your own two-factor login.")
    twofactor.disable(user)
    await end_all_sessions(db, user)
    audit.record(db, current.user.email, "reset_2fa", org_id=org_id, user=user.email)
    await db.commit()
    return redirect(request, f"/admin/orgs/{org_id}", kind="success",
                    flash=f"Two-factor login for {user.email} was reset. They can log in "
                          "with their password and set it up again.")


@router.get("/problems")
async def problems(request: Request, db: DB, current: Admin) -> Response:
    week_ago = utcnow() - timedelta(days=7)
    down = (await db.execute(
        select(Site, Organization).join(Organization, Organization.id == Site.org_id)
        .where(Site.is_up.is_(False)).order_by(Site.down_since))).all()
    failed = (await db.execute(
        select(Scan, Site).join(Site, Site.id == Scan.site_id)
        .where(Scan.status == "failed", Scan.started_at > week_ago)
        .order_by(Scan.started_at.desc()).limit(50))).all()
    email_errors = (await db.execute(
        select(Alert).where(Alert.error.is_not(None), Alert.created_at > week_ago)
        .order_by(Alert.created_at.desc()).limit(50))).scalars().all()
    public_failed = (await db.execute(
        select(PublicScan).where(PublicScan.status == "failed",
                                 PublicScan.requested_at > week_ago)
        .order_by(PublicScan.requested_at.desc()).limit(50))).scalars().all()
    return render(request, "admin/problems.html", {
        "down": down, "failed": failed, "email_errors": email_errors,
        "public_failed": public_failed,
    })


@router.get("/audit")
async def audit_log(request: Request, db: DB, current: Admin) -> Response:
    entries = (await db.execute(
        select(AuditLog).order_by(AuditLog.created_at.desc()).limit(200))).scalars().all()
    return render(request, "admin/audit.html", {"entries": entries})


@router.get("/security")
async def security_log(request: Request, db: DB, current: Admin) -> Response:
    events = await security_events.recent(db)
    # How many distinct sources per kind in the last day: a spike means an active probe.
    since = utcnow() - timedelta(days=1)
    rows = (await db.execute(
        select(SecurityEvent.kind, func.count(func.distinct(SecurityEvent.source)))
        .where(SecurityEvent.at > since).group_by(SecurityEvent.kind))).all()
    day = {kind: n for kind, n in rows}
    return render(request, "admin/security.html", {"events": events, "day": day})
