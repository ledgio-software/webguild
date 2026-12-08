"""Sites: list, add, detail, scan now, verify, pause alerts, delete."""

from __future__ import annotations

from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Form, Request, Response
from pydantic import ValidationError
from sqlalchemy import func, select

from webguild.cloud import audit, decisions, security_events
from webguild.cloud.models import Alert, FindingDecision, FindingRow, Scan, Site
from webguild.cloud.plans import get_plan
from webguild.cloud.security import new_token
from webguild.cloud.tenancy import NotFound, get_owned, owned
from webguild.cloud.verification import dns_name, file_url, txt_value, verify_site
from webguild.cloud.web.deps import (
    DB,
    CsrfUser,
    User,
    app_state,
    client_ip,
    target_problem,
)
from webguild.cloud.web.render import redirect, render
from webguild.core.config import SiteConfig
from webguild.core.models import utcnow

router = APIRouter(prefix="/sites")

PAUSE_CHOICES = {0, 1, 4, 24}


async def _site_count(db: DB, org_id: str) -> int:
    return (await db.execute(
        select(func.count()).select_from(Site).where(Site.org_id == org_id)
    )).scalar_one()


@router.get("")
async def list_sites(request: Request, db: DB, current: User) -> Response:
    sites = (await db.execute(owned(Site, current.org.id).order_by(Site.name))).scalars().all()
    plan = get_plan(current.org.plan)
    return render(request, "sites.html", {
        "sites": sites, "can_add": len(sites) < plan.max_sites, "form": {},
    })


@router.post("")
async def add_site(
    request: Request,
    db: DB,
    current: CsrfUser,
    name: Annotated[str, Form(max_length=200)] = "",
    url: Annotated[str, Form(max_length=2048)] = "",
) -> Response:
    plan = get_plan(current.org.plan)
    form = {"name": name, "url": url}

    async def error(message: str) -> Response:
        sites = (await db.execute(owned(Site, current.org.id).order_by(Site.name))).scalars().all()
        return render(request, "sites.html", {
            "sites": sites, "can_add": len(sites) < plan.max_sites, "form": form,
            "add_error": message,
        }, status_code=400)

    if not current.user.email_verified_at:
        return await error("Confirm your email before adding sites.")
    if await _site_count(db, current.org.id) >= plan.max_sites:
        return await error(f"The {plan.label} plan includes {plan.max_sites} site(s).")
    try:
        cfg = SiteConfig(name=name.strip() or url, url=url)
    except ValidationError:
        return await error("Enter a valid website address, for example https://example.com.")
    exists = (await db.execute(
        owned(Site, current.org.id).where(Site.url == cfg.url)
    )).scalar_one_or_none()
    if exists:
        return await error("You already monitor this address.")
    if problem := await target_problem(request, cfg.url):
        if "private network" in problem:
            security_events.record(
                db, app_state(request).settings, kind=security_events.BLOCKED_SSRF,
                ip=client_ip(request), org_id=current.org.id, host=cfg.host, path="/sites")
            await db.commit()
        return await error(problem)

    site = Site(org_id=current.org.id, name=cfg.name.strip()[:200], url=cfg.url, host=cfg.host,
                verify_token=new_token()[:32])
    db.add(site)
    await db.commit()
    return redirect(request, f"/sites/{site.id}",
                    flash="Site added. The first uptime check and scan start within a minute.")


def _scan_state(site: Site, running: bool) -> str:
    if running:
        return "running"
    requested = site.last_scan_requested_at
    if requested and (site.last_scan_at is None or requested > site.last_scan_at):
        return "queued"
    if site.last_scan_at is None:
        return "queued"
    return "idle"


async def _running(db: DB, site: Site) -> bool:
    return (await db.execute(
        select(Scan.id).where(Scan.site_id == site.id, Scan.org_id == site.org_id,
                              Scan.status == "running").limit(1)
    )).first() is not None


def quantum_state(scan: Scan | None) -> str | None:
    """"ready" or "not-ready" from the last scan's post-quantum check; None if unknown."""
    for run in (scan.checks or []) if scan else []:
        if run.get("check") == "post-quantum":
            return {"passed": "ready", "found": "not-ready"}.get(run.get("outcome", ""))
    return None


@router.get("/{site_id}")
async def site_detail(request: Request, db: DB, current: User, site_id: str) -> Response:
    site = await get_owned(db, Site, current.org.id, site_id)
    plan = get_plan(current.org.plan)
    last_scan = None
    findings: list[FindingRow] = []
    if site.last_scan_id:
        last_scan = await get_owned(db, Scan, current.org.id, site.last_scan_id)
        findings = list((await db.execute(
            owned(FindingRow, current.org.id)
            .where(FindingRow.scan_id == last_scan.id)
            .order_by(FindingRow.rank.desc(), FindingRow.check_id)
        )).scalars().all())
    alerts = (await db.execute(
        owned(Alert, current.org.id).where(Alert.site_id == site.id)
        .order_by(Alert.created_at.desc()).limit(8)
    )).scalars().all()
    decided = await decisions.for_site(db, site)
    open_findings = [f for f in findings if (f.check_id, f.title) not in decided]
    accepted = [(f, decided[(f.check_id, f.title)]) for f in findings
                if decided.get((f.check_id, f.title)) is not None
                and decided[(f.check_id, f.title)].status == decisions.ACCEPTED]
    fixed = [(f, decided[(f.check_id, f.title)]) for f in findings
             if decided.get((f.check_id, f.title)) is not None
             and decided[(f.check_id, f.title)].status == decisions.FIXED]
    return render(request, "site.html", {
        "site": site,
        "last_scan": last_scan,
        "quantum": quantum_state(last_scan),
        "findings": open_findings,
        "accepted": accepted,
        "fixed": fixed,
        "alerts": alerts,
        "scan_state": _scan_state(site, await _running(db, site)),
        "deep_allowed": plan.deep_checks,
        "verify": {"dns_name": dns_name(site.host), "txt_value": txt_value(site.verify_token),
                   "file_url": file_url(site), "token": site.verify_token},
        "paused": site.is_paused(utcnow()),
    })


@router.get("/{site_id}/status")
async def scan_status(
    request: Request, db: DB, current: User, site_id: str, was_busy: int = 0
) -> Response:
    site = await get_owned(db, Site, current.org.id, site_id)
    state = _scan_state(site, await _running(db, site))
    if was_busy and state == "idle":
        return Response(status_code=200, headers={"HX-Refresh": "true"})
    return render(request, "partials/scan_status.html", {"site": site, "scan_state": state})


@router.post("/{site_id}/scan")
async def scan_now(request: Request, db: DB, current: CsrfUser, site_id: str) -> Response:
    site = await get_owned(db, Site, current.org.id, site_id)
    cooldown = timedelta(minutes=app_state(request).settings.scan_now_cooldown_minutes)
    now = utcnow()
    message = None
    if site.last_scan_requested_at and now - site.last_scan_requested_at < cooldown:
        message = f"You can start a new scan {cooldown.seconds // 60} minutes after the last one."
    else:
        site.last_scan_requested_at = now
        site.next_scan_at = now
        await db.commit()
    state = _scan_state(site, await _running(db, site))
    return render(request, "partials/scan_status.html",
                  {"site": site, "scan_state": state, "message": message})


@router.post("/{site_id}/dns/accept")
async def accept_dns(request: Request, db: DB, current: CsrfUser, site_id: str) -> Response:
    """The new nameservers or mail servers are the customer's own change."""
    site = await get_owned(db, Site, current.org.id, site_id)
    if not site.dns_current:
        return redirect(request, f"/sites/{site.id}", flash="Nothing to accept yet.")
    records = {k: v for k, v in site.dns_current.items() if k != "lookalikes"}
    site.dns_baseline = {**(site.dns_baseline or {}), **records}
    site.next_scan_at = utcnow()  # rescan now so the warning goes away
    audit.record(db, current.user.email, "accept_dns", org_id=current.org.id,
                 site=site.url, records=records)
    await db.commit()
    return redirect(request, f"/sites/{site.id}", kind="success",
                    flash="Saved as expected. We'll warn only if they change again.")


@router.post("/{site_id}/lookalikes/accept")
async def accept_lookalikes(request: Request, db: DB, current: CsrfUser,
                            site_id: str) -> Response:
    """The look-alike domains found so far are known (the customer's own, or reported)."""
    site = await get_owned(db, Site, current.org.id, site_id)
    found = (site.dns_current or {}).get("lookalikes")
    if found is None:
        return redirect(request, f"/sites/{site.id}", flash="Nothing to accept yet.")
    site.dns_baseline = {**(site.dns_baseline or {}), "lookalikes": found}
    site.next_scan_at = utcnow()
    audit.record(db, current.user.email, "accept_lookalikes", org_id=current.org.id,
                 site=site.url, domains=found)
    await db.commit()
    return redirect(request, f"/sites/{site.id}", kind="success",
                    flash="Saved. We'll warn only about look-alike domains registered from now on.")


@router.post("/{site_id}/verify")
async def verify(request: Request, db: DB, current: CsrfUser, site_id: str) -> Response:
    site = await get_owned(db, Site, current.org.id, site_id)
    if site.verified_at:
        return redirect(request, f"/sites/{site.id}", flash="This site is already verified.")
    result = await verify_site(app_state(request).network, site)
    if not result.ok:
        return redirect(request, f"/sites/{site.id}", flash=result.message, kind="error")
    now = utcnow()
    site.verified_at = now
    site.verify_method = result.method
    if get_plan(current.org.plan).deep_checks:
        site.next_scan_at = now  # rescan now with deep checks unlocked
        site.last_scan_requested_at = now
    await db.commit()
    return redirect(request, f"/sites/{site.id}", flash=result.message, kind="success")


@router.post("/{site_id}/pause")
async def pause(
    request: Request, db: DB, current: CsrfUser, site_id: str,
    hours: Annotated[int, Form()],
) -> Response:
    site = await get_owned(db, Site, current.org.id, site_id)
    if hours not in PAUSE_CHOICES:
        hours = 0
    site.paused_until = utcnow() + timedelta(hours=hours) if hours else None
    await db.commit()
    message = f"Alerts paused for {hours} hour(s)." if hours else "Alerts resumed."
    return redirect(request, f"/sites/{site.id}", flash=message, kind="success")


@router.post("/{site_id}/keyword")
async def set_keyword(
    request: Request, db: DB, current: CsrfUser, site_id: str,
    keyword: Annotated[str, Form()] = "",
) -> Response:
    site = await get_owned(db, Site, current.org.id, site_id)
    word = keyword.strip()[:200]
    site.uptime_keyword = word or None
    await db.commit()
    message = (f'Uptime check will now also look for "{word}" on the page.' if word
               else "Removed the page-content check.")
    return redirect(request, f"/sites/{site.id}", flash=message, kind="success")


@router.post("/{site_id}/findings/{finding_id}/decide")
async def decide(
    request: Request, db: DB, current: CsrfUser, site_id: str, finding_id: str,
    status: Annotated[str, Form()] = "",
    note: Annotated[str, Form(max_length=1000)] = "",
) -> Response:
    site = await get_owned(db, Site, current.org.id, site_id)
    finding = await get_owned(db, FindingRow, current.org.id, finding_id)
    if finding.site_id != site.id or status not in (decisions.ACCEPTED, decisions.FIXED):
        raise NotFound
    decided = await decisions.for_site(db, site)
    row = decided.get((finding.check_id, finding.title))
    if row is None:
        row = FindingDecision(org_id=site.org_id, site_id=site.id,
                              check_id=finding.check_id, title=finding.title)
        db.add(row)
    row.status = status
    row.note = note.strip()
    row.decided_by = current.user.email
    row.decided_at = utcnow()
    await db.flush()
    await decisions.refresh_worst(db, site)
    if status == decisions.FIXED:  # check it now
        site.next_scan_at = utcnow()
        site.last_scan_requested_at = utcnow()
        message = "Marked as fixed. We are scanning again to confirm."
    else:
        message = ("Risk accepted. This problem no longer counts toward the site's status or "
                   "alerts. You can undo this below.")
    await db.commit()
    return redirect(request, f"/sites/{site.id}", flash=message, kind="success")


@router.post("/{site_id}/decisions/{decision_id}/undo")
async def undo_decision(
    request: Request, db: DB, current: CsrfUser, site_id: str, decision_id: str
) -> Response:
    site = await get_owned(db, Site, current.org.id, site_id)
    row = await get_owned(db, FindingDecision, current.org.id, decision_id)
    if row.site_id != site.id:
        raise NotFound
    await db.delete(row)
    await db.flush()
    await decisions.refresh_worst(db, site)
    await db.commit()
    return redirect(request, f"/sites/{site.id}", flash="The problem counts again.",
                    kind="success")


@router.post("/{site_id}/delete")
async def delete_site(request: Request, db: DB, current: CsrfUser, site_id: str) -> Response:
    site = await get_owned(db, Site, current.org.id, site_id)
    await db.delete(site)
    await db.commit()
    return redirect(request, "/sites", flash=f"{site.name} was deleted.", kind="success")
