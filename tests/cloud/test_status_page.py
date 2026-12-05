"""The public status page reports WebGuild's own health, with no customer data."""

from __future__ import annotations

from datetime import timedelta

from tests.cloud.conftest import ClientFactory, make_site
from webguild.cloud import pulse
from webguild.cloud.db import Database
from webguild.cloud.models import Channel, Delivery
from webguild.core.models import utcnow


async def test_worker_never_seen_shows_monitoring_down(app_client: ClientFactory) -> None:
    r = await app_client().get("/status")
    assert r.status_code == 200
    assert "Part of WebGuild is down" in r.text
    r = await app_client().get("/status.json")
    assert r.json() == {"ok": False, "parts": {
        "Dashboard and API": "up", "Monitoring": "down", "Alerts": "down"}}


async def test_all_working_then_alerts_delayed(app_client: ClientFactory, db: Database) -> None:
    client = app_client()
    async with db.session() as s:
        await pulse.mark_alive(s, pulse.WORKER, utcnow())
    r = await client.get("/status")
    assert "All systems working" in r.text
    assert (await client.get("/status.json")).json()["ok"] is True

    org_id, _ = await make_site(db)
    async with db.session() as s:
        channel = Channel(org_id=org_id, kind="webhook", target_encrypted="x", target_hint="x",
                          name="Me")
        s.add(channel)
        await s.flush()
        s.add(Delivery(org_id=org_id, channel_id=channel.id, subject="Site down",
                       created_at=utcnow() - timedelta(minutes=30)))
        await s.commit()
    r = await client.get("/status")
    assert "Alerts are delayed" in r.text
    assert "Site down" not in r.text  # never shows a customer's messages


async def test_a_stale_worker_is_down(db: Database) -> None:
    now = utcnow()
    async with db.session() as s:
        await pulse.mark_alive(s, pulse.WORKER, now - timedelta(minutes=10))
        parts = await pulse.our_status(s, now, 15.0)
    assert parts[1]["state"] == "down"
