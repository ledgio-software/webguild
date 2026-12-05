"""Accepting risks and marking fixes, the weekly summary, and help/legal pages."""

from __future__ import annotations

import asyncio
import re
from datetime import timedelta

import httpx
from sqlalchemy import select, update

from tests.cloud.conftest import PASSWORD, ClientFactory, form_csrf, make_site
from tests.conftest import FakeNetwork, make_cert
from webguild.cloud import summary
from webguild.cloud.alerts import MemoryMailer
from webguild.cloud.db import Database
from webguild.cloud.models import Alert, FindingDecision, Organization, Site, User
from webguild.cloud.settings import CloudSettings
from webguild.cloud.worker import Worker
from webguild.core.catalog import CATALOG
from webguild.core.help import GUIDES
from webguild.core.models import utcnow
from webguild.scanner.network import TlsInfo

FINDING_RE = re.compile(r'/findings/([0-9a-f]{32})/decide')


def plain_site(_request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, text="<html><body>Shop</body></html>",
                          headers={"content-type": "text/html"})


async def scan_now(db: Database, settings: CloudSettings, site_id: str) -> None:
    async with db.session() as s:
        await s.execute(update(Site).where(Site.id == site_id).values(
            next_scan_at=utcnow(), next_uptime_at=utcnow() + timedelta(days=1)))
        await s.commit()
    tls = TlsInfo(verified=True, version="TLSv1.3", cert=make_cert())
    worker = Worker(db, settings, MemoryMailer(), network=FakeNetwork(plain_site, tls=tls),
                    sleep=lambda _s: asyncio.sleep(0))
    try:
        await worker.run_scan(site_id)
    finally:
        await worker.aclose()


async def site_row(db: Database, site_id: str) -> Site:
    async with db.session() as s:
        row = await s.get(Site, site_id)
        assert row is not None
        return row


async def log_in(client, email: str = "owner@example.com") -> str:
    token = await form_csrf(client, "/login")
    r = await client.post("/login", data={"email": email, "password": PASSWORD,
                                          "csrf_token": token})
    assert r.status_code == 303
    return await form_csrf(client, "/sites")


async def test_accept_risk_and_mark_fixed(
    app_client: ClientFactory, db: Database, settings: CloudSettings
) -> None:
    _, site_id = await make_site(db)
    await scan_now(db, settings, site_id)
    assert (await site_row(db, site_id)).worst is not None

    client = app_client()
    csrf = await log_in(client)
    page = (await client.get(f"/sites/{site_id}")).text
    finding_ids = FINDING_RE.findall(page)
    assert finding_ids and "Step-by-step guide" in page

    # Accept every open problem: the site's status clears, and it stays clear after a rescan.
    for fid in dict.fromkeys(finding_ids):
        r = await client.post(f"/sites/{site_id}/findings/{fid}/decide",
                              data={"status": "accepted", "note": "known", "csrf_token": csrf})
        assert r.status_code == 303
    assert (await site_row(db, site_id)).worst is None
    page = (await client.get(f"/sites/{site_id}")).text
    assert "Accepted risks" in page and "No open problems" in page
    await scan_now(db, settings, site_id)
    assert (await site_row(db, site_id)).worst is None

    # Undo one: it counts again.
    async with db.session() as s:
        decision = (await s.execute(select(FindingDecision).limit(1))).scalar_one()
    await client.post(f"/sites/{site_id}/decisions/{decision.id}/undo", data={"csrf_token": csrf})
    assert (await site_row(db, site_id)).worst is not None

    # "I fixed it": hidden until the next scan, which runs at once and settles it.
    page = (await client.get(f"/sites/{site_id}")).text
    fid = FINDING_RE.findall(page)[0]
    await client.post(f"/sites/{site_id}/findings/{fid}/decide",
                      data={"status": "fixed", "csrf_token": csrf})
    site = await site_row(db, site_id)
    assert site.next_scan_at <= utcnow()
    assert "Waiting for the rescan" in (await client.get(f"/sites/{site_id}")).text
    await scan_now(db, settings, site_id)  # the fake site still has the problem
    async with db.session() as s:
        statuses = {d.status for d in (await s.execute(select(FindingDecision))).scalars()}
    assert "fixed" not in statuses
    assert (await site_row(db, site_id)).worst is not None


async def test_other_accounts_cannot_decide(
    app_client: ClientFactory, db: Database, settings: CloudSettings
) -> None:
    _, site_id = await make_site(db)
    await scan_now(db, settings, site_id)
    owner = app_client()
    await log_in(owner)
    fid = FINDING_RE.findall((await owner.get(f"/sites/{site_id}")).text)[0]

    await make_site(db, email="mallory@example.com", url="https://mallory.example.com/")
    mallory = app_client()
    m_csrf = await log_in(mallory, "mallory@example.com")
    r = await mallory.post(f"/sites/{site_id}/findings/{fid}/decide",
                           data={"status": "accepted", "csrf_token": m_csrf})
    assert r.status_code == 404


async def test_weekly_summary(db: Database, settings: CloudSettings) -> None:
    _, site_id = await make_site(db)
    await scan_now(db, settings, site_id)
    now = utcnow()
    async with db.session() as s:
        await s.execute(update(Organization).values(created_at=now - timedelta(days=8)))
        site = await s.get(Site, site_id)
        assert site is not None
        site.is_up = True
        for kind, ago in (("down", 50), ("up", 20)):
            s.add(Alert(org_id=site.org_id, site_id=site.id, kind=kind, severity="info",
                        subject=kind, body="", created_at=now - timedelta(minutes=ago)))
        s.add(User(org_id=site.org_id, email="quiet@example.com", password_hash="x",
                   email_verified_at=now, weekly_summary=False))
        await s.commit()

    mailer = MemoryMailer()
    async with db.session() as s:
        assert await summary.send_due(s, mailer, settings, now) == 1
    assert [e.to for e in mailer.outbox] == ["owner@example.com"]
    body = mailer.outbox[0].body
    assert "1 outage, down for 30 minutes" in body
    assert "Security: open problems:" in body and "/account" in body

    async with db.session() as s:  # not again for a week
        assert await summary.send_due(s, mailer, settings, now + timedelta(days=1)) == 0
    assert len(mailer.outbox) == 1


def test_every_check_has_a_guide() -> None:
    assert set(GUIDES) == set(CATALOG)
    for check_id, guide in GUIDES.items():
        assert guide.steps, check_id


async def test_help_and_legal_pages(app_client: ClientFactory) -> None:
    client = app_client()
    index = (await client.get("/help")).text
    for check_id in CATALOG:
        assert f"/help/{check_id}" in index
    page = (await client.get("/help/hdr-1")).text
    assert "Strict-Transport-Security" in page and "vercel.json" in page
    assert (await client.get("/help/NOPE-1")).status_code == 404
    for path in ("/terms", "/privacy", "/scanner"):
        r = await client.get(path)
        assert r.status_code == 200, path
    assert "Draft." in (await client.get("/terms")).text
    assert "WebGuildScanner" in (await client.get("/scanner")).text
