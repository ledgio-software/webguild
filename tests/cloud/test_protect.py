"""Protection APIs: login guard, breached passwords, link checks, and attack alerts."""

from __future__ import annotations

import asyncio
from datetime import timedelta
from typing import Any

import httpx
import pytest
from pydantic import SecretStr
from sqlalchemy import select

from tests.cloud.conftest import ClientFactory, SiteHandler, sign_up
from tests.cloud.test_developer_api import auth, make_key
from tests.conftest import FakeNetwork
from webguild.cloud import protect
from webguild.cloud.alerts import MemoryMailer
from webguild.cloud.db import Database
from webguild.cloud.models import Alert, ApiKey, LoginEvent
from webguild.cloud.settings import CloudSettings
from webguild.cloud.worker import Worker
from webguild.core.models import utcnow


async def login(client: Any, key: str, user: str, ip: str, outcome: str) -> dict[str, Any]:
    r = await client.post("/v1/protect/login", headers=auth(key),
                          json={"user": user, "ip": ip, "outcome": outcome})
    assert r.status_code == 200, r.text
    return r.json()


async def protect_key(app_client: ClientFactory, email: str = "owner@example.com",
                      org: str = "Acme") -> str:
    web = app_client()
    return await make_key(web, await sign_up(web, email, org=org), scope="protect")


async def test_one_account_under_attack(app_client: ClientFactory, db: Database) -> None:
    key = await protect_key(app_client)
    api = app_client()
    answers = [await login(api, key, "Ama@Example.com", f"198.51.100.{i}", "failure")
               for i in range(10)]
    actions = [a["action"] for a in answers]
    assert actions[:4] == ["allow"] * 4
    assert actions[4:9] == ["challenge"] * 5           # 5 failures on the account
    assert actions[9] == "block" and answers[9]["retry_after"] == 900
    assert "10 failed logins on this account" in answers[9]["reasons"]
    # The same account typed differently is the same account; "attempt" records nothing.
    assert (await login(api, key, " ama@example.COM ", "198.51.100.99", "attempt"))[
        "action"] == "block"
    # Nothing readable is stored.
    async with db.session() as s:
        rows = (await s.execute(select(LoginEvent))).scalars().all()
    assert len(rows) == 10
    assert all("ama" not in r.user_hash and "198.51" not in r.ip_hash for r in rows)
    assert len({r.user_hash for r in rows}) == 1


async def test_success_resets_the_account(app_client: ClientFactory) -> None:
    key = await protect_key(app_client)
    api = app_client()
    for _ in range(6):
        await login(api, key, "kofi", "203.0.113.5", "failure")
    assert (await login(api, key, "kofi", "203.0.113.5", "success"))["action"] == "allow"
    assert (await login(api, key, "kofi", "203.0.113.5", "attempt"))["action"] == "allow"


async def test_one_address_trying_many_accounts(app_client: ClientFactory) -> None:
    key = await protect_key(app_client)
    api = app_client()
    for i in range(4):  # different machines in one IPv6 /64 count as one address
        answer = await login(api, key, f"user{i}", f"2001:db8:1:2::{i + 1}", "failure")
        assert answer["action"] == "allow"
    answer = await login(api, key, "user4", "2001:db8:1:2:ffff::1", "failure")
    assert answer["action"] == "block" and answer["retry_after"] == 3600
    assert "different accounts" in answer["reasons"][0]
    # Another address, and the user's real login, are unaffected.
    assert (await login(api, key, "user0", "2001:db8:9::1", "attempt"))["action"] == "allow"
    r = await api.post("/v1/protect/login", headers=auth(key),
                       json={"user": "x", "ip": "not-an-ip", "outcome": "attempt"})
    assert r.status_code == 422 and r.json()["error"]["code"] == "invalid_ip"


async def test_organizations_are_counted_apart(app_client: ClientFactory) -> None:
    key_a = await protect_key(app_client, "a@example.com", "A")
    key_b = await protect_key(app_client, "b@example.com", "B")
    api = app_client()
    for _ in range(10):
        await login(api, key_a, "admin", "192.0.2.1", "failure")
    assert (await login(api, key_a, "admin", "192.0.2.1", "attempt"))["action"] == "block"
    assert (await login(api, key_b, "admin", "192.0.2.1", "attempt"))["action"] == "allow"


async def test_protect_keys_can_only_protect(app_client: ClientFactory) -> None:
    web = app_client()
    csrf = await sign_up(web, "owner@example.com")
    protect_only = await make_key(web, csrf, scope="protect")
    read = await make_key(web, csrf, scope="read", name="read")
    api = app_client()
    r = await api.get("/v1/sites", headers=auth(protect_only))
    assert r.status_code == 403 and r.json()["error"]["code"] == "protect_only_key"
    assert (await login(api, read, "x", "192.0.2.7", "attempt"))["action"] == "allow"
    page = await web.get("/developers")
    assert "Protect only" in page.text and "Last 24 hours: 0" not in page.text


async def test_attack_wave_alerts_once(app_client: ClientFactory, db: Database,
                                       settings: CloudSettings) -> None:
    key = await protect_key(app_client)
    api = app_client()
    async with db.session() as s:
        org_id = (await s.execute(select(ApiKey.org_id))).scalar_one()
        now = utcnow()
        for i in range(protect.WAVE_FAILURES):
            s.add(LoginEvent(org_id=org_id, user_hash=f"u{i % 40}", ip_hash=f"ip{i % 25}",
                             ok=False, action="allow", at=now - timedelta(seconds=i)))
        await s.commit()
    answer = await login(api, key, "someone-new", "192.0.2.50", "attempt")
    assert answer["action"] == "challenge" and "attack" in answer["reasons"][0]

    mailer = MemoryMailer()
    worker = Worker(db, settings, mailer, network=FakeNetwork(lambda r: httpx.Response(404)),
                    sleep=lambda _s: asyncio.sleep(0))
    assert await worker.run_attacks(utcnow()) == 1
    assert await worker.run_attacks(utcnow()) == 0   # once an hour
    async with db.session() as s:
        alert = (await s.execute(select(Alert))).scalar_one()
    assert alert.kind == "attack" and alert.org_id == org_id
    assert "100 failed logins" in alert.subject and "25 address(es)" in alert.body
    assert [m.to for m in mailer.outbox] == ["owner@example.com"]
    assert "/developers" in mailer.outbox[0].body

    page = await app_client().get("/developers")  # not logged in: redirected
    assert page.status_code == 303
    async with db.session() as s:  # a day later the events are gone
        await protect.prune(s, utcnow() + timedelta(hours=25))
        await s.commit()
        assert (await s.execute(select(LoginEvent))).first() is None


async def test_breached_password_ranges(app_client: ClientFactory, internet: SiteHandler) -> None:
    seen: list[httpx.Request] = []

    def hibp(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.path == "/range/00000":
            return httpx.Response(503)
        return httpx.Response(200, text=(
            "0018A45C4D1DEF81644B54AB7F969B88D65:10\r\n"
            "00D4F6E8FA6EECAD2A3AA415EEC418D38EC:2\r\n"
            "011053FD0102E94D6AE2F8B83D76FAF94F6:0\r\n"))  # padding

    internet.handler = hibp
    key = await protect_key(app_client)
    api = app_client()
    r = await api.post("/v1/protect/password", headers=auth(key), json={"sha1_prefix": "21bd1"})
    assert r.status_code == 200
    assert r.json() == {"matches": {"0018A45C4D1DEF81644B54AB7F969B88D65": 10,
                                    "00D4F6E8FA6EECAD2A3AA415EEC418D38EC": 2}}
    assert seen[0].url.path == "/range/21BD1" and seen[0].headers["Add-Padding"] == "true"
    r = await api.post("/v1/protect/password", headers=auth(key),
                       json={"sha1_prefix": "21BD1ABC"})  # more than 5: refused
    assert r.status_code == 422
    r = await api.post("/v1/protect/password", headers=auth(key), json={"sha1_prefix": "00000"})
    assert r.status_code == 503 and r.json()["error"]["code"] == "breach_list_unavailable"


async def test_link_checks(app_client: ClientFactory, internet: SiteHandler,
                           settings: CloudSettings) -> None:
    key = await protect_key(app_client)
    api = app_client()
    body = {"url": "http://bad.example/login"}
    r = await api.post("/v1/protect/url", headers=auth(key), json=body)
    assert r.status_code == 503 and r.json()["error"]["code"] == "unavailable"  # no key

    calls: list[str] = []

    def web_risk(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        if "bad.example" in request.url.params["uri"]:
            return httpx.Response(200, json={"threat": {
                "threatTypes": ["SOCIAL_ENGINEERING"], "expireTime": "2999-01-01T00:00:00Z"}})
        return httpx.Response(200, json={})

    internet.handler = web_risk
    settings.web_risk_key = SecretStr("test-key")
    r = await api.post("/v1/protect/url", headers=auth(key), json=body)
    assert r.json() == {"url": body["url"], "safe": False, "threats": ["phishing or scams"]}
    await api.post("/v1/protect/url", headers=auth(key), json=body)
    assert len(calls) == 1  # the answer is cached
    r = await api.post("/v1/protect/url", headers=auth(key), json={"url": "https://ok.example/"})
    assert r.json()["safe"] is True
    r = await api.post("/v1/protect/url", headers=auth(key), json={"url": "javascript:alert(1)"})
    assert r.status_code == 422


@pytest.mark.parametrize(("raw", "counted"), [
    ("203.0.113.9", "203.0.113.9"),
    ("2001:db8:1:2:3:4:5:6", "2001:db8:1:2::/64"),
    ("::ffff:203.0.113.9", "203.0.113.9"),
])
def test_addresses(raw: str, counted: str) -> None:
    assert protect.normal_ip(raw) == counted
