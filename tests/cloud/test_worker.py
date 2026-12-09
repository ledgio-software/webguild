"""Worker: scheduled scans, uptime, alerts, our-outage protection, claiming."""

from __future__ import annotations

import asyncio
from datetime import timedelta

import httpx
from sqlalchemy import func, select

from tests.cloud.conftest import make_site
from tests.conftest import FakeNetwork, make_cert
from webguild.cloud.alerts import MemoryMailer
from webguild.cloud.db import Database
from webguild.cloud.models import Alert, FindingRow, Scan, Site
from webguild.cloud.settings import CloudSettings
from webguild.cloud.worker import Worker, uptime_reason
from webguild.core.models import utcnow
from webguild.scanner.network import TlsInfo

PAGE = "<html><body>Shop</body></html>"


def ok_site(_request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, text=PAGE)


def make_worker(
    db: Database, settings: CloudSettings, mailer: MemoryMailer, handler, *, tls=None
) -> Worker:
    return Worker(db, settings, mailer, network=FakeNetwork(handler, tls=tls),
                  sleep=lambda _s: asyncio.sleep(0))


async def site_row(db: Database, site_id: str) -> Site:
    async with db.session() as s:
        return await s.get(Site, site_id)


async def alerts(db: Database) -> list[Alert]:
    async with db.session() as s:
        return list((await s.execute(select(Alert).order_by(Alert.created_at))).scalars())


async def only_uptime_due(db: Database, site_id: str) -> None:
    async with db.session() as s:
        site = await s.get(Site, site_id)
        site.next_scan_at = utcnow() + timedelta(days=1)
        site.next_uptime_at = utcnow()
        await s.commit()


async def only_scan_due(db: Database, site_id: str) -> None:
    async with db.session() as s:
        site = await s.get(Site, site_id)
        site.next_uptime_at = utcnow() + timedelta(days=1)
        site.next_scan_at = utcnow()
        await s.commit()


# ----------------------------------------------------------------------------- scans


async def test_scheduled_scan_stores_findings_and_alerts_once(
    db: Database, settings: CloudSettings, mailer: MemoryMailer
) -> None:
    _, site_id = await make_site(db)
    await only_scan_due(db, site_id)
    expiring = TlsInfo(verified=True, version="TLSv1.3", cert=make_cert(days_left=3))
    worker = make_worker(db, settings, mailer, ok_site, tls=expiring)

    assert (await worker.tick())["scans"] == 1
    site = await site_row(db, site_id)
    assert site.worst == "critical" and site.last_scan_id
    assert site.next_scan_at > utcnow() + timedelta(days=6)  # free plan: weekly

    async with db.session() as s:
        scan_row = await s.get(Scan, site.last_scan_id)
        assert scan_row.status == "done" and scan_row.deep is False
        ids = set((await s.execute(
            select(FindingRow.check_id).where(FindingRow.scan_id == scan_row.id))).scalars())
    assert {"TLS-4", "HDR-1", "HDR-2"} <= ids

    assert len(mailer.outbox) == 1
    email = mailer.outbox[0]
    assert email.to == "owner@example.com" and "new serious problem" in email.subject
    assert "SSL certificate expires soon" in email.body

    # Same problems next time: no repeat alert.
    await only_scan_due(db, site_id)
    await worker.tick()
    assert len(mailer.outbox) == 1
    await worker.aclose()


async def test_deep_checks_need_paid_plan_and_verification(
    db: Database, settings: CloudSettings, mailer: MemoryMailer
) -> None:
    _, site_id = await make_site(db, plan="pro")
    worker = make_worker(db, settings, mailer, ok_site)

    await only_scan_due(db, site_id)
    await worker.tick()
    async with db.session() as s:
        assert (await s.get(Scan, (await s.get(Site, site_id)).last_scan_id)).deep is False
        site = await s.get(Site, site_id)
        site.verified_at = utcnow()
        await s.commit()

    await only_scan_due(db, site_id)
    await worker.tick()
    async with db.session() as s:
        assert (await s.get(Scan, (await s.get(Site, site_id)).last_scan_id)).deep is True
    await worker.aclose()


async def test_two_workers_never_run_the_same_scan(
    db: Database, settings: CloudSettings, mailer: MemoryMailer
) -> None:
    _, site_id = await make_site(db)
    await only_scan_due(db, site_id)
    w1 = make_worker(db, settings, mailer, ok_site)
    w2 = make_worker(db, settings, mailer, ok_site)
    results = await asyncio.gather(w1.tick(), w2.tick())
    assert sum(r["scans"] for r in results) == 1
    async with db.session() as s:
        assert (await s.execute(select(func.count()).select_from(Scan))).scalar_one() == 1
    await w1.aclose()
    await w2.aclose()


# ----------------------------------------------------------------------------- uptime


async def test_down_then_back_up(db: Database, settings: CloudSettings, mailer: MemoryMailer) -> None:
    _, site_id = await make_site(db)
    state = {"up": False}

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200 if state["up"] else 503, text=PAGE)

    worker = make_worker(db, settings, mailer, handler)
    await only_uptime_due(db, site_id)
    assert (await worker.tick())["uptime"] == 1
    site = await site_row(db, site_id)
    assert site.is_up is False and site.down_since is not None
    assert [a.kind for a in await alerts(db)] == ["down"]
    assert "Shop is down" in mailer.outbox[-1].subject

    # Still down: no second alert.
    await only_uptime_due(db, site_id)
    await worker.tick()
    assert len(await alerts(db)) == 1

    state["up"] = True
    await only_uptime_due(db, site_id)
    await worker.tick()
    site = await site_row(db, site_id)
    assert site.is_up is True and site.down_since is None
    assert [a.kind for a in await alerts(db)] == ["down", "up"]
    assert "back up" in mailer.outbox[-1].subject
    await worker.aclose()


def test_uptime_reason_is_plain_language() -> None:
    assert "certificate" in uptime_reason("tls", "SSL: CERTIFICATE_VERIFY_FAILED")
    assert uptime_reason("timeout", None) == "the server did not respond in time"
    assert uptime_reason("connect", None) == "we could not open a connection to the server"
    # An unknown kind falls back to the raw detail rather than hiding it.
    assert uptime_reason("other", "boom") == "other: boom"


async def test_down_alert_says_why_in_plain_language(
    db: Database, settings: CloudSettings, mailer: MemoryMailer
) -> None:
    _, site_id = await make_site(db)

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text=PAGE)

    worker = make_worker(db, settings, mailer, handler)
    await only_uptime_due(db, site_id)
    await worker.tick()

    down = await alerts(db)
    assert [a.kind for a in down] == ["down"]
    assert "the server returned HTTP 503" in down[0].body
    await worker.aclose()


async def test_blip_is_not_reported(db: Database, settings: CloudSettings, mailer: MemoryMailer) -> None:
    """One failed request followed by success on the retry is not 'down'."""
    _, site_id = await make_site(db)
    calls = {"n": 0}

    def flaky(_request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(502 if calls["n"] == 1 else 200, text=PAGE)

    worker = make_worker(db, settings, mailer, flaky)
    await only_uptime_due(db, site_id)
    await worker.tick()
    assert (await site_row(db, site_id)).is_up is True
    assert await alerts(db) == []
    await worker.aclose()


async def _set_keyword(db: Database, site_id: str, word: str) -> None:
    async with db.session() as s:
        site = await s.get(Site, site_id)
        site.uptime_keyword = word
        await s.commit()


async def test_missing_keyword_counts_as_down(
    db: Database, settings: CloudSettings, mailer: MemoryMailer
) -> None:
    """A 200 page that no longer shows the expected word is down (silent breakage)."""
    _, site_id = await make_site(db)
    await _set_keyword(db, site_id, "Add to cart")  # PAGE only contains "Shop"

    worker = make_worker(db, settings, mailer, ok_site)
    await only_uptime_due(db, site_id)
    await worker.tick()

    site = await site_row(db, site_id)
    assert site.is_up is False
    down = await alerts(db)
    assert [a.kind for a in down] == ["down"]
    assert "Add to cart" in down[0].body  # the alert says exactly what broke
    await worker.aclose()


async def test_present_keyword_stays_up(
    db: Database, settings: CloudSettings, mailer: MemoryMailer
) -> None:
    _, site_id = await make_site(db)
    await _set_keyword(db, site_id, "Shop")  # PAGE contains "Shop"

    worker = make_worker(db, settings, mailer, ok_site)
    await only_uptime_due(db, site_id)
    await worker.tick()

    assert (await site_row(db, site_id)).is_up is True
    assert await alerts(db) == []
    await worker.aclose()


async def test_our_outage_is_not_their_outage(
    db: Database, settings: CloudSettings, mailer: MemoryMailer
) -> None:
    """If our own connection is down (canaries fail too), sites are not marked down."""
    settings.canary_urls = ["https://canary.test/"]
    _, site_id = await make_site(db)

    def everything_fails(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("network unreachable", request=request)

    worker = make_worker(db, settings, mailer, everything_fails)
    await only_uptime_due(db, site_id)
    await worker.tick()
    site = await site_row(db, site_id)
    assert site.is_up is None  # unchanged
    assert site.next_uptime_at < utcnow() + timedelta(minutes=2)  # rechecked soon
    assert await alerts(db) == [] and mailer.outbox == []
    await worker.aclose()


async def test_paused_site_records_but_does_not_send(
    db: Database, settings: CloudSettings, mailer: MemoryMailer
) -> None:
    _, site_id = await make_site(db)
    async with db.session() as s:
        site = await s.get(Site, site_id)
        site.paused_until = utcnow() + timedelta(hours=1)
        await s.commit()

    worker = make_worker(db, settings, mailer, lambda r: httpx.Response(500))
    await only_uptime_due(db, site_id)
    await worker.tick()
    [alert] = await alerts(db)
    assert alert.suppressed and alert.sent_at is None
    assert mailer.outbox == []
    await worker.aclose()
