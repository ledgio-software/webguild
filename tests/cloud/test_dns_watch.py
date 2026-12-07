"""Nameserver and mail server changes: learnt on the first scan, warned on change, accepted."""

from __future__ import annotations

import asyncio
from datetime import timedelta

from sqlalchemy import select, update

from tests.cloud.conftest import ClientFactory, make_site
from tests.cloud.test_findings_summary import log_in, plain_site, site_row
from tests.conftest import FakeNetwork, make_cert
from webguild.cloud.alerts import MemoryMailer
from webguild.cloud.db import Database
from webguild.cloud.models import FindingRow, Site
from webguild.cloud.settings import CloudSettings
from webguild.cloud.worker import Worker
from webguild.core.models import utcnow
from webguild.scanner.network import TlsInfo

GOOD = {("example.com", "NS"): ["ns1.host.example", "ns2.host.example"],
        ("example.com", "MX"): ["mx.mail.example"]}


async def scan_with(db: Database, settings: CloudSettings, site_id: str,
                    dns: dict[tuple[str, str], list[str]]) -> None:
    async with db.session() as s:
        await s.execute(update(Site).where(Site.id == site_id).values(
            next_scan_at=utcnow(), next_uptime_at=utcnow() + timedelta(days=1)))
        await s.commit()
    net = FakeNetwork(plain_site, tls=TlsInfo(verified=True, version="TLSv1.3",
                                              cert=make_cert()), dns=dns)
    worker = Worker(db, settings, MemoryMailer(), network=net, sleep=lambda _s: asyncio.sleep(0))
    try:
        await worker.run_scan(site_id)
    finally:
        await worker.aclose()


async def int4(db: Database, site_id: str) -> list[FindingRow]:
    site = await site_row(db, site_id)
    async with db.session() as s:
        return list((await s.execute(select(FindingRow).where(
            FindingRow.scan_id == site.last_scan_id, FindingRow.check_id == "INT-4"))).scalars())


async def test_learn_warn_accept(app_client: ClientFactory, db: Database,
                                 settings: CloudSettings) -> None:
    _org, site_id = await make_site(db)
    await scan_with(db, settings, site_id, GOOD)
    site = await site_row(db, site_id)
    assert site.dns_baseline == {"ns": GOOD[("example.com", "NS")],
                                 "mx": GOOD[("example.com", "MX")]}
    assert await int4(db, site_id) == []

    moved = {**GOOD, ("example.com", "MX"): ["mx.attacker.example"]}
    await scan_with(db, settings, site_id, moved)
    [finding] = await int4(db, site_id)
    assert "mx.attacker.example" in finding.detail

    client = app_client()
    csrf = await log_in(client)
    page = (await client.get(f"/sites/{site_id}")).text
    assert "These changes are mine" in page
    r = await client.post(f"/sites/{site_id}/dns/accept", data={"csrf_token": csrf})
    assert r.status_code == 303
    assert (await site_row(db, site_id)).dns_baseline["mx"] == ["mx.attacker.example"]
    await scan_with(db, settings, site_id, moved)
    assert await int4(db, site_id) == []


async def int5(db: Database, site_id: str) -> list[FindingRow]:
    site = await site_row(db, site_id)
    async with db.session() as s:
        return list((await s.execute(select(FindingRow).where(
            FindingRow.scan_id == site.last_scan_id, FindingRow.check_id == "INT-5"))).scalars())


async def test_lookalikes_reported_until_known(app_client: ClientFactory, db: Database,
                                               settings: CloudSettings) -> None:
    _org, site_id = await make_site(db)
    fake = {**GOOD, ("examp1e.com", "NS"): ["ns.bad.example"]}
    await scan_with(db, settings, site_id, fake)
    site = await site_row(db, site_id)
    assert "lookalikes" not in site.dns_baseline  # never learnt silently
    assert site.dns_current["lookalikes"] == ["examp1e.com"]
    [finding] = await int5(db, site_id)
    assert "examp1e.com" in finding.detail

    client = app_client()
    csrf = await log_in(client)
    assert "We know these" in (await client.get(f"/sites/{site_id}")).text
    r = await client.post(f"/sites/{site_id}/lookalikes/accept", data={"csrf_token": csrf})
    assert r.status_code == 303
    site = await site_row(db, site_id)
    assert site.dns_baseline["lookalikes"] == ["examp1e.com"]
    assert site.dns_baseline["mx"] == GOOD[("example.com", "MX")]  # DNS records untouched
    await scan_with(db, settings, site_id, fake)
    assert await int5(db, site_id) == []
    # Accepting a DNS change keeps the known look-alikes.
    await client.post(f"/sites/{site_id}/dns/accept", data={"csrf_token": csrf})
    assert (await site_row(db, site_id)).dns_baseline["lookalikes"] == ["examp1e.com"]
