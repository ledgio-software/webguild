"""Attacker-visibility telemetry: bad API keys, blocked SSRF, and decoy-route hits."""

from __future__ import annotations

from sqlalchemy import select

from tests.cloud.conftest import ClientFactory, form_csrf, make_site, sign_up
from webguild.cloud import security_events
from webguild.cloud.db import Database
from webguild.cloud.models import SecurityEvent
from webguild.cloud.settings import CloudSettings


def auth(key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {key}"}


async def events(db: Database, kind: str | None = None) -> list[SecurityEvent]:
    async with db.session() as s:
        q = select(SecurityEvent).order_by(SecurityEvent.at)
        if kind:
            q = q.where(SecurityEvent.kind == kind)
        return list((await s.execute(q)).scalars())


def test_source_hash_is_stable_and_unlinkable(settings: CloudSettings) -> None:
    a = security_events.source_hash(settings, "203.0.113.9")
    assert a == security_events.source_hash(settings, "203.0.113.9")  # stable
    assert a != security_events.source_hash(settings, "203.0.113.10")  # per address
    assert "203.0.113.9" not in a and len(a) == 32  # nothing readable back


async def test_bad_api_key_is_recorded(app_client: ClientFactory, db: Database) -> None:
    api = app_client()
    r = await api.get("/v1/account", headers=auth("wg_" + "x" * 43))
    assert r.status_code == 401

    rows = await events(db, security_events.BAD_API_KEY)
    assert len(rows) == 1
    assert rows[0].detail["path"] == "/v1/account"
    assert rows[0].detail["prefix"].startswith("wg_")
    assert "x" * 43 not in str(rows[0].detail)  # the full key is never stored


async def test_no_key_is_not_recorded(app_client: ClientFactory, db: Database) -> None:
    """Plain unauthenticated calls are noise, not a probe: only a presented key counts."""
    api = app_client()
    assert (await api.get("/v1/account")).status_code == 401
    assert await events(db, security_events.BAD_API_KEY) == []


async def test_canary_route_records_and_looks_like_a_normal_404(
    app_client: ClientFactory, db: Database
) -> None:
    client = app_client()
    r = await client.get("/.env")
    assert r.status_code == 404  # same answer as any unknown path

    rows = await events(db, security_events.CANARY)
    assert len(rows) == 1 and rows[0].detail["path"] == "/.env"


async def test_blocked_ssrf_is_recorded(
    app_client: ClientFactory, db: Database, settings: CloudSettings
) -> None:
    settings.allow_private_addresses = False
    client = app_client()
    r = await client.post("/scan", data={
        "url": "http://169.254.169.254/latest/meta-data/",
        "csrf_token": await form_csrf(client, "/scan")})
    assert r.status_code == 400 and "private network" in r.text

    rows = await events(db, security_events.BLOCKED_SSRF)
    assert len(rows) == 1 and rows[0].detail["path"] == "/scan"


async def test_cross_tenant_probe_is_recorded(app_client: ClientFactory, db: Database) -> None:
    """A logged-in user asking for a resource that isn't theirs is a cross-tenant probe."""
    attacker = app_client()
    await sign_up(attacker, "ama@example.com")
    _, other_site = await make_site(db, email="victim@example.com",
                                    url="https://victim.example.com/")

    r = await attacker.get(f"/sites/{other_site}")
    assert r.status_code == 404  # looks the same as a missing resource

    rows = await events(db, security_events.CROSS_TENANT)
    assert len(rows) == 1 and rows[0].detail["path"] == f"/sites/{other_site}"


async def test_anonymous_not_found_is_not_a_probe(app_client: ClientFactory, db: Database) -> None:
    """A not-found for an anonymous visitor (no session) is noise, not a probe."""
    client = app_client()
    r = await client.get("/report/" + "a" * 32)  # a bad public-scan id raises NotFound
    assert r.status_code == 404
    assert await events(db, security_events.CROSS_TENANT) == []
