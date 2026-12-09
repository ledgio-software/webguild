"""PDF reports (paid plans) and report branding (Agency plan)."""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, File, Form, Request, Response, UploadFile

from webguild.cloud import reports
from webguild.cloud.models import Site
from webguild.cloud.plans import get_plan
from webguild.cloud.tenancy import get_owned
from webguild.cloud.web.deps import DB, CsrfUser, User
from webguild.cloud.web.render import redirect
from webguild.core.models import utcnow

router = APIRouter()

COLOR_RE = re.compile(r"#[0-9a-fA-F]{6}")
MONTH_RE = re.compile(r"(\d{4})-(\d{2})")


def month_bounds(now: datetime, month: str = "") -> tuple[datetime, datetime]:
    """UTC start (inclusive) and end (exclusive) for a YYYY-MM, or the previous full month."""
    m = MONTH_RE.fullmatch(month.strip())
    if m and 1 <= int(m.group(2)) <= 12:
        year, mon = int(m.group(1)), int(m.group(2))
    else:
        first_this = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        prev = first_this - timedelta(days=1)  # some day in the previous month
        year, mon = prev.year, prev.month
    start = datetime(year, mon, 1, tzinfo=UTC)
    end = datetime(year + (mon == 12), (mon % 12) + 1, 1, tzinfo=UTC)
    return start, end


def _pdf(data: bytes, name: str) -> Response:
    safe = re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-")[:80] or "report"
    return Response(data, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{safe}.pdf"'})


def _no_reports(request: Request, back: str) -> Response:
    return redirect(request, back, kind="error",
                    flash="PDF reports come with the Pro and Agency plans. See Billing.")


@router.get("/sites/{site_id}/report.pdf")
async def site_report(request: Request, db: DB, current: User, site_id: str) -> Response:
    site = await get_owned(db, Site, current.org.id, site_id)
    if not get_plan(current.org.plan).pdf_reports:
        return _no_reports(request, f"/sites/{site.id}")
    now = utcnow()
    data = await reports.site_pdf(db, current.org, site, now)
    return _pdf(data, f"{site.name}-report-{now:%Y-%m-%d}")


@router.get("/reports/monthly.pdf")
async def monthly_report(request: Request, db: DB, current: User) -> Response:
    if not get_plan(current.org.plan).pdf_reports:
        return _no_reports(request, "/account")
    now = utcnow()
    data = await reports.account_pdf(db, current.org, now)
    return _pdf(data, f"{current.org.name}-{now:%Y-%m}")


@router.get("/reports/incidents.pdf")
async def incident_report(request: Request, db: DB, current: User, month: str = "") -> Response:
    if not get_plan(current.org.plan).pdf_reports:
        return _no_reports(request, "/account")
    now = utcnow()
    start, end = month_bounds(now, month)
    data = await reports.incident_report_pdf(db, current.org, start, end, now)
    return _pdf(data, f"{current.org.name}-incidents-{start:%Y-%m}")


@router.post("/account/branding")
async def branding(
    request: Request, db: DB, current: CsrfUser,
    brand_name: Annotated[str, Form(max_length=200)] = "",
    brand_color: Annotated[str, Form(max_length=7)] = "",
    remove_logo: Annotated[str, Form()] = "",
    logo: Annotated[UploadFile | None, File()] = None,
) -> Response:
    org = current.org
    if not get_plan(org.plan).white_label or current.user.role != "owner":
        return redirect(request, "/account", kind="error",
                        flash="Only the owner of an Agency account can brand reports.")
    if brand_color and not COLOR_RE.fullmatch(brand_color):
        return redirect(request, "/account", flash="Choose a colour.", kind="error")
    if logo is not None and logo.filename:
        data = await logo.read(reports.MAX_LOGO_BYTES + 1)
        if problem := reports.check_logo(data):
            return redirect(request, "/account", flash=problem, kind="error")
        org.brand_logo = data
    elif remove_logo:
        org.brand_logo = None
    org.brand_name = brand_name.strip()[:200] or None
    org.brand_color = brand_color.lower() or None
    await db.commit()
    return redirect(request, "/account", kind="success",
                    flash="Saved. Your reports now carry your brand.")
