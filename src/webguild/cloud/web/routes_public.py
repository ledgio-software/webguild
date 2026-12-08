"""Public "scan your site" page: anyone can get a basic report and grade, no account needed.

Safety: basic checks only (headers, TLS, what any browser sees); public addresses only;
per-IP rate limit; a cap on waiting scans; the same address asked again within a few
minutes shows the recent result instead of scanning again.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, Form, Request, Response
from pydantic import ValidationError
from sqlalchemy import func, select

from webguild.cloud import pulse, security_events
from webguild.cloud.models import PublicScan
from webguild.cloud.tenancy import NotFound
from webguild.cloud.web.deps import DB, MaybeUser, any_csrf, app_state, client_ip, target_problem
from webguild.cloud.web.render import redirect, render
from webguild.core import help as guides
from webguild.core.config import USER_AGENT, SiteConfig
from webguild.core.grade import SUMMARY
from webguild.core.models import utcnow

router = APIRouter()


@router.get("/scan")
async def scan_page(request: Request, current: MaybeUser, url: str = "") -> Response:
    return render(request, "scan.html", {"form": {"url": url[:2048]}})


@router.post("/scan", dependencies=[Depends(any_csrf)])
async def start_scan(
    request: Request,
    db: DB,
    current: MaybeUser,
    url: Annotated[str, Form(max_length=2048)] = "",
) -> Response:
    settings = app_state(request).settings

    def error(message: str, status: int = 400) -> Response:
        return render(request, "scan.html", {"form": {"url": url}, "error": message},
                      status_code=status)

    try:
        cfg = SiteConfig(name="public", url=url)
    except ValidationError:
        return error("Enter a website address, for example example.com.")
    if problem := await target_problem(request, cfg.url):
        if "private network" in problem:
            security_events.record(db, settings, kind=security_events.BLOCKED_SSRF,
                                   ip=client_ip(request), host=cfg.host, path="/scan")
            await db.commit()
        return error(problem)

    recent = (await db.execute(
        select(PublicScan).where(
            PublicScan.url == cfg.url,
            PublicScan.status != "failed",
            PublicScan.requested_at > utcnow() - timedelta(
                minutes=settings.public_scan_reuse_minutes),
        ).order_by(PublicScan.requested_at.desc()).limit(1)
    )).scalar_one_or_none()
    if recent:
        return redirect(request, f"/report/{recent.id}")

    limiter = app_state(request).public_scan_limiter
    key = f"ip:{client_ip(request)}"
    if limiter.blocked(key):
        return error("You have run a lot of scans. Try again in an hour, or create a free "
                     "account to monitor your site.", status=429)
    waiting = (await db.execute(
        select(func.count()).select_from(PublicScan).where(PublicScan.status == "queued")
    )).scalar_one()
    if waiting >= settings.public_scan_queue_max:
        return error("We are very busy right now. Try again in a few minutes.", status=503)

    limiter.failed(key)  # counts every scan
    row = PublicScan(url=cfg.url, host=cfg.host)
    db.add(row)
    await db.commit()
    return redirect(request, f"/report/{row.id}")


async def _get(db: DB, scan_id: str) -> PublicScan:
    row = await db.get(PublicScan, scan_id) if len(scan_id) == 32 else None
    if row is None:
        raise NotFound
    return row


@router.get("/report/{scan_id}")
async def report(request: Request, db: DB, current: MaybeUser, scan_id: str) -> Response:
    row = await _get(db, scan_id)
    return render(request, "report.html", {
        "scan": row,
        "summary": SUMMARY.get(row.grade or "", ""),
        "share_url": f"{app_state(request).settings.base_url.rstrip('/')}/report/{row.id}",
    })


@router.get("/report/{scan_id}/status")
async def report_status(request: Request, db: DB, scan_id: str) -> Response:
    row = await _get(db, scan_id)
    if row.status in ("done", "failed"):
        return Response(status_code=200, headers={"HX-Refresh": "true"})
    return render(request, "partials/report_status.html", {"scan": row})


# ------------------------------------------------------------------------------ help & legal


@router.get("/help")
async def help_index(request: Request, current: MaybeUser) -> Response:
    return render(request, "help_index.html", {"groups": guides.by_group()})


@router.get("/help/{check_id}")
async def help_page(request: Request, current: MaybeUser, check_id: str) -> Response:
    found = guides.guide(check_id.upper())
    if found is None:
        raise NotFound
    issue, guide = found
    return render(request, "help_page.html", {"check_id": check_id.upper(), "issue": issue,
                                              "guide": guide})


@router.get("/terms")
async def terms(request: Request, current: MaybeUser) -> Response:
    return render(request, "legal/terms.html", {"s": app_state(request).settings})


@router.get("/privacy")
async def privacy(request: Request, current: MaybeUser) -> Response:
    return render(request, "legal/privacy.html", {"s": app_state(request).settings})


@router.get("/scanner")
async def scanner_info(request: Request, current: MaybeUser) -> Response:
    return render(request, "legal/scanner.html", {"s": app_state(request).settings,
                                                  "user_agent": USER_AGENT})


@router.get("/status")
async def status_page(request: Request, db: DB, current: MaybeUser) -> Response:
    """WebGuild's own health, for customers who wonder whether a quiet inbox means all is well."""
    parts = await pulse.our_status(db, utcnow(), app_state(request).settings.worker_poll_seconds)
    worst = "down" if any(p["state"] == "down" for p in parts) else (
        "slow" if any(p["state"] == "slow" for p in parts) else "up")
    return render(request, "status.html", {"parts": parts, "worst": worst,
                                           "checked": utcnow()})


@router.get("/status.json", include_in_schema=False)
async def status_json(request: Request, db: DB) -> dict[str, object]:
    parts = await pulse.our_status(db, utcnow(), app_state(request).settings.worker_poll_seconds)
    return {"ok": all(p["state"] == "up" for p in parts),
            "parts": {p["name"]: p["state"] for p in parts}}
