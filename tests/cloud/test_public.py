"""Public "scan your site" page: works without an account, safely."""

from __future__ import annotations

import asyncio

import httpx
import pytest
from sqlalchemy import func, select

from tests.cloud.conftest import ClientFactory, form_csrf, sign_up
from tests.conftest import GOOD_DNS, FakeNetwork, make_cert
from tests.test_scan import good_site
from webguild.cloud.alerts import MemoryMailer
from webguild.cloud.db import Database
from webguild.cloud.models import PublicScan
from webguild.cloud.settings import CloudSettings
from webguild.cloud.worker import Worker
from webguild.scanner.network import TlsInfo


@pytest.fixture
def settings(settings: CloudSettings) -> CloudSettings:
    settings.public_scans_per_hour = 3
    return settings


requested_paths: list[str] = []


def weak_site(request: httpx.Request) -> httpx.Response:
    """No security headers, and a leaked .env a deep scan would find."""
    requested_paths.append(request.url.path)
    if request.url.path == "/.env":
        return httpx.Response(200, text="DB_PASSWORD=secret\nAPI_KEY=x\n")
    return httpx.Response(200, text="<html><body>Shop</body></html>",
                          headers={"content-type": "text/html"})


async def run_worker(db: Database, settings: CloudSettings, handler) -> dict[str, int]:
    tls = TlsInfo(verified=True, version="TLSv1.3", cert=make_cert())
    net = FakeNetwork(handler, tls=tls, txt=GOOD_DNS)
    worker = Worker(db, settings, MemoryMailer(), network=net, sleep=lambda _s: asyncio.sleep(0))
    try:
        return await worker.tick()
    finally:
        await worker.aclose()


async def start(client: httpx.AsyncClient, url: str) -> httpx.Response:
    return await client.post("/scan", data={"url": url,
                                            "csrf_token": await form_csrf(client, "/scan")})


async def test_anonymous_scan_gives_a_grade(
    app_client: ClientFactory, db: Database, settings: CloudSettings
) -> None:
    client = app_client()
    assert (await client.get("/")).headers["location"] == "/scan"

    r = await start(client, "shop.example.com")
    assert r.status_code == 303
    report_url = r.headers["location"]
    page = await client.get(report_url)
    assert "Waiting for a free scanner" in page.text
    assert '<meta name="robots" content="noindex, nofollow">' in page.text

    requested_paths.clear()
    assert (await run_worker(db, settings, weak_site))["public"] == 1
    assert "/.env" not in requested_paths  # never deep checks for anonymous scans

    status = await client.get(f"{report_url}/status")
    assert status.headers.get("HX-Refresh") == "true"
    page = (await client.get(report_url)).text
    assert 'aria-label="Grade' in page and "What we found" in page
    assert "Content-Security-Policy" in page or "CSP" in page
    assert "Monitor this site for free" in page

    async with db.session() as s:
        row = (await s.execute(select(PublicScan))).scalar_one()
    assert row.status == "done" and row.grade in {"C", "D", "F"}
    assert all("evidence" not in f for f in row.findings)


async def test_strong_site_gets_a_good_grade(
    app_client: ClientFactory, db: Database, settings: CloudSettings
) -> None:
    client = app_client()
    r = await start(client, "https://example.com")
    await run_worker(db, settings, good_site)
    async with db.session() as s:
        row = (await s.execute(select(PublicScan))).scalar_one()
    assert row.grade in {"A+", "A"}, row.findings
    assert (await client.get(r.headers["location"])).status_code == 200


async def test_same_address_reuses_recent_result(
    app_client: ClientFactory, db: Database
) -> None:
    client = app_client()
    first = await start(client, "https://shop.example.com")
    second = await start(app_client(), "https://shop.example.com")
    assert first.headers["location"] == second.headers["location"]
    async with db.session() as s:
        assert (await s.execute(select(func.count()).select_from(PublicScan))).scalar_one() == 1


async def test_rate_limit_per_visitor(app_client: ClientFactory) -> None:
    client = app_client()
    codes = [(await start(client, f"https://site{i}.example.com")).status_code for i in range(4)]
    assert codes == [303, 303, 303, 429]


async def test_private_addresses_are_refused(
    app_client: ClientFactory, settings: CloudSettings
) -> None:
    settings.allow_private_addresses = False
    client = app_client()
    for url in ("http://127.0.0.1/", "http://169.254.169.254/latest/meta-data/",
                "http://[::1]:8080/"):
        r = await start(client, url)
        assert r.status_code == 400 and "private network" in r.text, url
    r = await start(client, "http://93.184.216.34:22/")
    assert r.status_code == 400 and "ports 80, 443" in r.text

    # Adding a monitored site is refused the same way.
    csrf = await sign_up(client, "ama@example.com")
    r = await client.post("/sites", data={"url": "http://10.0.0.5/", "csrf_token": csrf})
    assert r.status_code == 400 and "private network" in r.text


async def test_logged_in_user_can_scan_too(app_client: ClientFactory) -> None:
    client = app_client()
    await sign_up(client, "ama@example.com")
    r = await start(client, "https://shop.example.com")
    assert r.status_code == 303


async def test_unknown_report_is_404(app_client: ClientFactory) -> None:
    client = app_client()
    assert (await client.get("/report/" + "0" * 32)).status_code == 404
    assert (await client.get("/report/nope")).status_code == 404
