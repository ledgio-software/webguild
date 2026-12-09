"""PDF reports and report branding."""

from __future__ import annotations

import io
from datetime import UTC, datetime, timedelta

import pytest
from PIL import Image
from sqlalchemy import select, update

from tests.cloud.conftest import ClientFactory, make_site, sign_up
from webguild.cloud import reports
from webguild.cloud.db import Database
from webguild.cloud.models import Alert, FindingDecision, FindingRow, Organization, Scan, Site
from webguild.core.models import utcnow


@pytest.fixture(autouse=True)
def readable_pdfs(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(reports, "COMPRESS", False)


def png(color: str = "red", size: tuple[int, int] = (40, 20)) -> bytes:
    out = io.BytesIO()
    Image.new("RGB", size, color).save(out, "PNG")
    return out.getvalue()


async def scanned_site(db: Database, plan: str) -> tuple[str, str]:
    org_id, site_id = await make_site(db, plan=plan)
    now = utcnow()
    async with db.session() as s:
        scan = Scan(org_id=org_id, site_id=site_id, status="done", started_at=now,
                    finished_at=now, worst="high")
        s.add(scan)
        await s.flush()
        for check_id, title, sev in [("H1", "No HSTS header", "high"),
                                     ("E1", f"No DMARC record {chr(0x2013)} spoofing possible", "medium"),
                                     ("C1", "Cookie without Secure", "low")]:
            s.add(FindingRow(org_id=org_id, site_id=site_id, scan_id=scan.id,
                             check_id=check_id, title=title, severity=sev, rank=0,
                             detail="Found on the home page.", why="Attackers could...",
                             fix="Add the header in your server settings."))
        s.add(FindingDecision(org_id=org_id, site_id=site_id, check_id="C1",
                              title="Cookie without Secure", status="accepted",
                              note="Only used on http test pages", decided_by="ama@example.com"))
        await s.execute(update(Site).where(Site.id == site_id).values(
            last_scan_id=scan.id, last_scan_at=now, created_at=now - timedelta(days=40)))
        s.add(Alert(org_id=org_id, site_id=site_id, kind="down", severity="high",
                    subject="Shop is down", body="", created_at=now - timedelta(hours=3)))
        s.add(Alert(org_id=org_id, site_id=site_id, kind="up", severity="info",
                    subject="Shop is back up", body="", created_at=now - timedelta(hours=2)))
        await s.commit()
    return org_id, site_id


async def test_site_report_contents(db: Database) -> None:
    org_id, site_id = await scanned_site(db, "pro")
    async with db.session() as s:
        org = await s.get(Organization, org_id)
        site = await s.get(Site, site_id)
        pdf = await reports.site_pdf(s, org, site, utcnow())
        data = await reports.site_data(s, site, utcnow())
    assert pdf.startswith(b"%PDF")
    for text in (b"Security and uptime report: Shop", b"What matters most",
                 b"No HSTS header", b"Other problems to fix",
                 b"No DMARC record - spoofing possible", b"Accepted risks",
                 b"Only used on http test pages", b"Made with WebGuild"):
        assert text in pdf, text
    assert data.outages == 1 and timedelta(minutes=59) < data.down_for < timedelta(minutes=61)
    assert 99.8 < data.uptime_percent < 99.9  # 1 hour of 30 days
    assert data.grade_letter is not None
    assert [f.check_id for f in data.open_problems] == ["H1", "E1"]


async def test_report_with_only_small_findings_groups_them(db: Database) -> None:
    org_id, site_id = await make_site(db, plan="pro")
    now = utcnow()
    async with db.session() as s:
        scan = Scan(org_id=org_id, site_id=site_id, status="done", started_at=now,
                    finished_at=now, worst="low")
        s.add(scan)
        await s.flush()
        s.add(FindingRow(org_id=org_id, site_id=site_id, scan_id=scan.id, check_id="SEC-1",
                         title="No security.txt", severity="low", rank=0, detail="",
                         why="Researchers can't report a hole.", fix="Publish one."))
        await s.execute(update(Site).where(Site.id == site_id).values(
            last_scan_id=scan.id, last_scan_at=now))
        org, site = await s.get(Organization, org_id), await s.get(Site, site_id)
        pdf = await reports.site_pdf(s, org, site, now)
    assert b"Smaller improvements" in pdf and b"Nothing urgent" in pdf
    assert b"What matters most" not in pdf  # nothing serious to headline


def test_month_bounds_explicit_default_and_wrap() -> None:
    from webguild.cloud.web.routes_reports import month_bounds
    now = datetime(2026, 12, 9, 10, 0, tzinfo=UTC)
    assert month_bounds(now, "2026-03") == (
        datetime(2026, 3, 1, tzinfo=UTC), datetime(2026, 4, 1, tzinfo=UTC))
    assert month_bounds(now, "2026-12")[1] == datetime(2027, 1, 1, tzinfo=UTC)  # year wrap
    assert month_bounds(now, "") == (  # default: the previous full month
        datetime(2026, 11, 1, tzinfo=UTC), datetime(2026, 12, 1, tzinfo=UTC))
    assert month_bounds(now, "nonsense")[0] == datetime(2026, 11, 1, tzinfo=UTC)


async def test_incident_report_lists_real_incidents(db: Database) -> None:
    org_id, site_id = await make_site(db, plan="pro")
    start, end = datetime(2026, 11, 1, tzinfo=UTC), datetime(2026, 12, 1, tzinfo=UTC)
    mid = datetime(2026, 11, 15, 9, 0, tzinfo=UTC)
    async with db.session() as s:
        s.add(Alert(org_id=org_id, site_id=site_id, kind="down", severity="critical",
                    subject="Shop is down", body="", created_at=mid))
        s.add(Alert(org_id=org_id, site_id=site_id, kind="up", severity="info",
                    subject="Shop is back up", body="", created_at=mid))  # a recovery, excluded
        await s.commit()
        org = await s.get(Organization, org_id)
        pdf = await reports.incident_report_pdf(
            s, org, start, end, datetime(2026, 12, 9, tzinfo=UTC))
    assert b"Shop is down" in pdf and b"Incidents" in pdf
    assert b"NIL return" not in pdf
    assert b"Shop is back up" not in pdf  # recoveries and info alerts are not incidents


async def test_incident_report_is_a_nil_return_when_quiet(db: Database) -> None:
    org_id, site_id = await make_site(db, plan="pro")
    start, end = datetime(2026, 11, 1, tzinfo=UTC), datetime(2026, 12, 1, tzinfo=UTC)
    async with db.session() as s:
        # An incident from a different month must not leak into this return.
        s.add(Alert(org_id=org_id, site_id=site_id, kind="down", severity="high",
                    subject="October outage", body="", created_at=datetime(2026, 10, 5, tzinfo=UTC)))
        await s.commit()
        org = await s.get(Organization, org_id)
        pdf = await reports.incident_report_pdf(
            s, org, start, end, datetime(2026, 12, 9, tzinfo=UTC))
    assert b"NIL return" in pdf and b"This is a NIL return" in pdf
    assert b"October outage" not in pdf


async def test_agency_reports_carry_the_agency_brand(db: Database) -> None:
    org_id, _ = await scanned_site(db, "agency")
    async with db.session() as s:
        org = await s.get(Organization, org_id)
        org.brand_name, org.brand_color, org.brand_logo = "Kofi Web Studio", "#aa3300", png()
        pdf = await reports.account_pdf(s, org, utcnow())
    assert b"Kofi Web Studio" in pdf and b"Made with WebGuild" not in pdf
    assert b"Monthly report: Acme" in pdf and b"/Subtype /Image" in pdf


async def test_pdf_routes_and_plans(app_client: ClientFactory, db: Database) -> None:
    client = app_client()
    csrf = await sign_up(client, "ama@example.com")
    r = await client.get("/reports/monthly.pdf")
    assert r.status_code == 303  # Free plan: no PDFs
    async with db.session() as s:
        await s.execute(update(Organization).values(plan="pro"))
        await s.commit()
    r = await client.get("/reports/monthly.pdf")
    assert r.status_code == 200 and r.headers["content-type"] == "application/pdf"
    assert "attachment" in r.headers["content-disposition"]
    assert "Download this month" in (await client.get("/account")).text

    # Branding is for Agency owners.
    files = {"logo": ("logo.png", png(), "image/png")}
    r = await client.post("/account/branding", data={"brand_name": "Kofi", "csrf_token": csrf},
                          files=files)
    assert "Only the owner of an Agency" in (await client.get(r.headers["location"])).text
    async with db.session() as s:
        await s.execute(update(Organization).values(plan="agency"))
        await s.commit()
    r = await client.post("/account/branding", data={
        "brand_name": "Kofi Web Studio", "brand_color": "#AA3300", "csrf_token": csrf},
        files=files)
    assert r.status_code == 303
    bad = {"logo": ("x.png", b"not a picture", "image/png")}
    r = await client.post("/account/branding", data={"csrf_token": csrf}, files=bad)
    assert "a picture we can read" in (await client.get(r.headers["location"])).text
    async with db.session() as s:
        org = (await s.execute(select(Organization))).scalar_one()
    assert (org.brand_name, org.brand_color) == ("Kofi Web Studio", "#aa3300")
    assert org.brand_logo is not None

    # Another account's site report is "not found".
    other = app_client()
    await sign_up(other, "kofi@example.com", "Other")
    _, site_id = await make_site(db, email="x@example.com", url="https://x.example.com/")
    assert (await other.get(f"/sites/{site_id}/report.pdf")).status_code == 404


def test_logo_checks() -> None:
    assert reports.check_logo(png()) is None
    assert "PNG or JPEG" in reports.check_logo(_gif())
    assert "300 KB" in reports.check_logo(b"x" * 400_000)


def _gif() -> bytes:
    out = io.BytesIO()
    Image.new("RGB", (4, 4)).save(out, "GIF")
    return out.getvalue()
