"""Alert channels: plan rules, WhatsApp confirmation, webhooks, signing, retries."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import re
from datetime import timedelta

import httpx
from sqlalchemy import select, update

from tests.cloud.conftest import ClientFactory, sign_up
from tests.conftest import FakeNetwork
from webguild.cloud import channels
from webguild.cloud.alerts import MemoryMailer, raise_alert
from webguild.cloud.db import Database
from webguild.cloud.models import Agent, Channel, Delivery, Organization
from webguild.cloud.plans import get_plan
from webguild.cloud.settings import CloudSettings
from webguild.cloud.worker import Worker
from webguild.core.models import utcnow

SLACK = "https://hooks.slack.com/services/T000/B000/XXXX"


class Hooks:
    """A fake internet that records webhook calls and can fail on purpose."""

    def __init__(self) -> None:
        self.calls: list[httpx.Request] = []
        self.fail = 0

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        if self.fail:
            self.fail -= 1
            return httpx.Response(500, text="oops")
        return httpx.Response(200, text="ok")


def worker(db: Database, settings: CloudSettings, hooks: Hooks) -> Worker:
    return Worker(db, settings, MemoryMailer(), network=FakeNetwork(hooks),
                  sleep=lambda _s: asyncio.sleep(0))


async def set_plan(db: Database, plan: str) -> None:
    async with db.session() as s:
        await s.execute(update(Organization).values(plan=plan))
        await s.commit()


# ------------------------------------------------------------------------------ rules


def test_targets_are_checked() -> None:
    assert channels.check_target("whatsapp", "+233 24 123 4567") == (
        "+233241234567", "+233 … 567")
    assert channels.check_target("whatsapp", "00233241234567")[0] == "+233241234567"
    assert isinstance(channels.check_target("whatsapp", "024 123 4567"), str)  # no country
    assert channels.check_target("slack", SLACK)[0] == SLACK
    assert isinstance(channels.check_target("slack", "https://evil.example/hook"), str)
    assert isinstance(channels.check_target("slack", "https://hooks.slack.com.evil.example/x"),
                      str)
    assert isinstance(channels.check_target("webhook", "http://example.com/x"), str)
    assert channels.check_target("webhook", "http://localhost:9000/x", allow_http=True)[0]


def test_plans_decide_the_channels() -> None:
    assert not channels.allowed(get_plan("free"), "whatsapp")
    assert channels.allowed(get_plan("pro"), "whatsapp")
    assert not channels.allowed(get_plan("pro"), "slack")
    assert channels.allowed(get_plan("agency"), "teams")


def test_payload_shapes() -> None:
    d = Delivery(purpose="alert", kind="down", severity="high", subject="Shop is down",
                 body="It stopped answering.", link="https://wg/sites/1", created_at=utcnow())
    assert channels.payload("slack", d)["text"].startswith("[HIGH] Shop is down")
    assert channels.payload("discord", d)["allowed_mentions"] == {"parse": []}
    card = channels.payload("teams", d)["attachments"][0]["content"]  # type: ignore[index]
    assert card["actions"][0]["url"] == "https://wg/sites/1"
    assert channels.payload("webhook", d)["severity"] == "high"


# ------------------------------------------------------------------------------ web + worker


async def test_slack_alerts_flow(app_client: ClientFactory, db: Database,
                                 settings: CloudSettings) -> None:
    client = app_client()
    csrf = await sign_up(client, "ama@example.com")
    r = await client.post("/channels", data={"kind": "slack", "target": SLACK,
                                              "csrf_token": csrf})
    assert r.status_code == 400 and "not part of the Free plan" in r.text

    await set_plan(db, "agency")
    r = await client.post("/channels", data={"kind": "slack", "name": "Ops", "target": SLACK,
                                              "min_severity": "high", "csrf_token": csrf})
    assert r.status_code == 303, r.text
    page = await client.get("/channels")
    assert "Ops" in page.text and "hooks.slack.com/…XXXX" in page.text
    assert "T000/B000" not in page.text  # the full URL is a secret
    async with db.session() as s:
        ch = (await s.execute(select(Channel))).scalar_one()
        assert SLACK not in ch.target_encrypted

    # A high alert goes to Slack; a medium one doesn't (the channel wants high and up).
    async with db.session() as s:
        org = (await s.execute(select(Organization))).scalar_one()
        agent = Agent(org_id=org.id, name="Box")
        s.add(agent)
        await s.flush()
        await raise_alert(s, MemoryMailer(), settings, agent=agent, kind="offline",
                          severity="high", subject="Box stopped reporting", body="…")
        await raise_alert(s, MemoryMailer(), settings, agent=agent, kind="system",
                          severity="medium", subject="Box: disk 91% full", body="…")
    hooks = Hooks()
    hooks.fail = 1  # the first try fails: retried later
    w = worker(db, settings, hooks)
    assert await w.run_deliveries(utcnow()) == 0
    async with db.session() as s:
        d = (await s.execute(select(Delivery))).scalar_one()
        assert (d.status, d.attempts) == ("pending", 1) and "500" in d.error
    assert await w.run_deliveries(utcnow()) == 0  # not due yet
    assert await w.run_deliveries(utcnow() + timedelta(minutes=2)) == 1
    assert len(hooks.calls) == 2
    assert str(hooks.calls[-1].url) == SLACK
    assert json.loads(hooks.calls[-1].content)["text"].startswith(
        "[HIGH] Box stopped reporting")

    # Test messages.
    r = await client.post(f"/channels/{ch.id}/test", data={"csrf_token": csrf})
    assert r.status_code == 303
    await w.run_deliveries(utcnow())
    assert "Test message from WebGuild" in json.loads(hooks.calls[-1].content)["text"]
    assert "Sent" in (await client.get("/channels")).text

    # Other accounts can't touch it.
    other = app_client()
    other_csrf = await sign_up(other, "kofi@example.com", "Other")
    assert (await other.post(f"/channels/{ch.id}/delete",
                             data={"csrf_token": other_csrf})).status_code == 404
    export = (await client.get("/account/export")).json()
    assert export["alert_channels"][0]["address"] == "hooks.slack.com/…XXXX"
    assert SLACK not in json.dumps(export)


async def test_webhooks_are_signed(app_client: ClientFactory, db: Database,
                                   settings: CloudSettings) -> None:
    client = app_client()
    csrf = await sign_up(client, "ama@example.com")
    await set_plan(db, "agency")
    r = await client.post("/channels", data={"kind": "webhook",
                                              "target": "https://example.com/hook",
                                              "csrf_token": csrf})
    secret = re.search(r"(whsec_[\w-]+)", r.text).group(1)
    async with db.session() as s:
        ch = (await s.execute(select(Channel))).scalar_one()
    await client.post(f"/channels/{ch.id}/test", data={"csrf_token": csrf})
    hooks = Hooks()
    await worker(db, settings, hooks).run_deliveries(utcnow())
    req = hooks.calls[0]
    stamp = req.headers["x-webguild-timestamp"]
    expected = "sha256=" + hmac.new(secret.encode(), stamp.encode() + b"." + req.content,
                                    hashlib.sha256).hexdigest()
    assert req.headers["x-webguild-signature"] == expected
    assert json.loads(req.content)["type"] == "test"


async def test_whatsapp_needs_a_code(app_client: ClientFactory, db: Database,
                                     settings: CloudSettings, caplog) -> None:  # type: ignore[no-untyped-def]
    client = app_client()
    csrf = await sign_up(client, "ama@example.com")
    await set_plan(db, "pro")
    r = await client.post("/channels", data={"kind": "whatsapp", "target": "+233 24 123 4567",
                                              "csrf_token": csrf})
    assert r.status_code == 303, r.text
    async with db.session() as s:
        ch = (await s.execute(select(Channel))).scalar_one()
        code = (await s.execute(select(Delivery))).scalar_one().subject
    assert ch.verified_at is None

    # Development mode: no WhatsApp account, so the code goes to the log.
    with caplog.at_level("WARNING"):
        await worker(db, settings, Hooks()).run_deliveries(utcnow())
    assert code in caplog.text

    wrong = "000000" if code != "000000" else "111111"
    r = await client.post(f"/channels/{ch.id}/verify", data={"code": wrong, "csrf_token": csrf})
    assert "not right" in (await client.get(r.headers["location"])).text
    await client.post(f"/channels/{ch.id}/verify", data={"code": code, "csrf_token": csrf})
    async with db.session() as s:
        assert (await s.get(Channel, ch.id)).verified_at is not None


async def test_whatsapp_messages_use_meta_templates(db: Database,
                                                    settings: CloudSettings) -> None:
    from pydantic import SecretStr

    settings.whatsapp_token = SecretStr("meta-token")
    settings.whatsapp_phone_number_id = "12345"
    async with db.session() as s:
        org = Organization(name="Acme", plan="pro")
        s.add(org)
        await s.flush()
        ch, _ = channels.new_channel(settings, org.id, "whatsapp", "Phone", "+233241234567",
                                     "+233 … 567")
        ch.verified_at = utcnow()
        s.add(ch)
        await s.flush()
        s.add(Delivery(org_id=org.id, channel_id=ch.id, purpose="alert", kind="down",
                       severity="high", subject="Shop is down", link="https://wg/sites/1"))
        await s.commit()
    hooks = Hooks()
    assert await worker(db, settings, hooks).run_deliveries(utcnow()) == 1
    req = hooks.calls[0]
    assert str(req.url) == "https://graph.facebook.com/v21.0/12345/messages"
    assert req.headers["authorization"] == "Bearer meta-token"
    body = json.loads(req.content)
    assert body["to"] == "233241234567"
    assert body["template"]["name"] == "webguild_alert"
    assert body["template"]["components"][0]["parameters"][0]["text"] == "HIGH: Shop is down"


async def test_whatsapp_daily_limit(db: Database, settings: CloudSettings) -> None:
    settings.whatsapp_daily_limit = 2
    async with db.session() as s:
        org = Organization(name="Acme", plan="pro")
        s.add(org)
        await s.flush()
        ch, _ = channels.new_channel(settings, org.id, "whatsapp", "Phone", "+233241234567",
                                     "+233 … 567")
        ch.verified_at = utcnow()
        s.add(ch)
        agent = Agent(org_id=org.id, name="Box")
        s.add(agent)
        await s.flush()
        for i in range(3):
            await raise_alert(s, MemoryMailer(), settings, agent=agent, kind="offline",
                              severity="high", subject=f"Alert {i}", body="")
        count = len((await s.execute(select(Delivery))).scalars().all())
        await s.refresh(ch)
    assert count == 2
    assert "Daily WhatsApp limit" in ch.last_error
