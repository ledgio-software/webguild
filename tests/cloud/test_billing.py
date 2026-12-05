"""Billing: Paystack checkout and webhook, prepaid time, expiry, downgrades, limits."""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import timedelta

import httpx
import pytest
from pydantic import SecretStr
from sqlalchemy import select

from tests.cloud.conftest import ClientFactory, SiteHandler, sign_up
from webguild.cloud import billing
from webguild.cloud.alerts import MemoryMailer
from webguild.cloud.db import Database
from webguild.cloud.models import Agent, Heartbeat, Organization, Payment, Site, User
from webguild.cloud.security import hash_password, new_token
from webguild.cloud.settings import CloudSettings
from webguild.core.models import utcnow

SECRET = "sk_test_secret"


@pytest.fixture
def settings(settings: CloudSettings) -> CloudSettings:
    settings.paystack_secret_key = SecretStr(SECRET)
    settings.paystack_plan_pro = "PLN_pro"
    settings.paystack_plan_agency = "PLN_agency"
    return settings


class FakePaystack:
    """Answers Paystack API calls; everything else gets the normal fake site."""

    def __init__(self, internet: SiteHandler) -> None:
        self.calls: list[httpx.Request] = []
        self.verify_status = "success"
        self.fallback = internet.handler
        internet.handler = self

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.host != "api.paystack.co":
            return self.fallback(request)
        self.calls.append(request)
        assert request.headers["authorization"] == f"Bearer {SECRET}"
        if request.url.path == "/transaction/initialize":
            body = json.loads(request.content)
            return httpx.Response(200, json={"status": True, "data": {
                "authorization_url": f"https://checkout.paystack.com/{body['reference']}"}})
        if request.url.path.startswith("/transaction/verify/"):
            ref = request.url.path.rsplit("/", 1)[-1]
            init = next(json.loads(c.content) for c in self.calls
                        if c.url.path == "/transaction/initialize"
                        and json.loads(c.content)["reference"] == ref)
            return httpx.Response(200, json={"status": True, "data": charge(
                ref, init["amount"], init["metadata"], status=self.verify_status)})
        if request.url.path == "/subscription/disable":
            return httpx.Response(200, json={"status": True, "message": "disabled"})
        return httpx.Response(404, json={"status": False, "message": "unknown"})


def charge(reference: str, amount: int, metadata: dict[str, object], *,
           status: str = "success", plan_code: str | None = None) -> dict[str, object]:
    data: dict[str, object] = {
        "status": status, "reference": reference, "amount": amount, "currency": "GHS",
        "metadata": metadata, "channel": "mobile_money",
        "customer": {"customer_code": "CUS_123", "email": "ama@example.com"},
    }
    if plan_code:
        data["plan_object"] = {"plan_code": plan_code}
        data["authorization"] = {"channel": "card"}
    return data


def signed(event: dict[str, object]) -> tuple[bytes, dict[str, str]]:
    body = json.dumps(event).encode()
    sig = hmac.new(SECRET.encode(), body, hashlib.sha512).hexdigest()
    return body, {"x-paystack-signature": sig, "content-type": "application/json"}


async def org_row(db: Database) -> Organization:
    async with db.session() as s:
        return (await s.execute(select(Organization))).scalar_one()


# ------------------------------------------------------------------------------ checkout


async def test_prepaid_mobile_money(app_client: ClientFactory, db: Database,
                                    internet: SiteHandler) -> None:
    paystack = FakePaystack(internet)
    client = app_client()
    csrf = await sign_up(client, "ama@example.com")
    page = await client.get("/billing")
    assert "GHS 150" in page.text and "Pay ahead" in page.text

    r = await client.post("/billing/checkout", data={
        "plan": "pro", "method": "prepaid", "months": "12", "csrf_token": csrf})
    assert r.status_code == 303
    assert r.headers["location"].startswith("https://checkout.paystack.com/wg_")
    init = json.loads(paystack.calls[0].content)
    assert init["amount"] == 150 * 10 * 100  # 12 months for the price of 10, in pesewas
    assert init["channels"] == ["mobile_money", "card"]
    assert "plan" not in init  # prepaid: a one-off payment

    reference = init["reference"]
    r = await client.get(f"/billing/return?reference={reference}")
    assert r.status_code == 303
    org = await org_row(db)
    assert (org.plan, org.billing_status, org.renews) == ("pro", "active", False)
    assert org.paid_until is not None
    assert timedelta(days=300) < org.paid_until - utcnow() < timedelta(days=320)

    # The webhook for the same payment doesn't count it twice.
    body, headers = signed({"event": "charge.success",
                            "data": charge(reference, init["amount"], init["metadata"])})
    assert (await app_client().post("/billing/paystack", content=body,
                                    headers=headers)).status_code == 200
    assert (await org_row(db)).paid_until == org.paid_until
    async with db.session() as s:
        payments = (await s.execute(select(Payment))).scalars().all()
    assert [(p.status, p.months, p.method) for p in payments] == [("paid", 12, "mobile_money")]
    assert "Mobile money" in (await client.get("/billing")).text


async def test_failed_payment_changes_nothing(app_client: ClientFactory, db: Database,
                                              internet: SiteHandler) -> None:
    paystack = FakePaystack(internet)
    paystack.verify_status = "failed"
    client = app_client()
    csrf = await sign_up(client, "ama@example.com")
    await client.post("/billing/checkout", data={"plan": "pro", "months": "1",
                                                 "csrf_token": csrf})
    ref = json.loads(paystack.calls[0].content)["reference"]
    r = await client.get(f"/billing/return?reference={ref}")
    assert "didn" in (await client.get(r.headers["location"])).text
    assert (await org_row(db)).plan == "free"


async def test_card_subscription_and_cancel(app_client: ClientFactory, db: Database,
                                            internet: SiteHandler) -> None:
    paystack = FakePaystack(internet)
    client = app_client()
    csrf = await sign_up(client, "ama@example.com")
    await client.post("/billing/checkout", data={"plan": "agency", "method": "card",
                                                 "csrf_token": csrf})
    init = json.loads(paystack.calls[0].content)
    assert init["plan"] == "PLN_agency" and init["channels"] == ["card"]

    hook = app_client()
    for event in (
        {"event": "charge.success", "data": charge(init["reference"], 75000, init["metadata"],
                                                   plan_code="PLN_agency")},
        {"event": "subscription.create", "data": {
            "subscription_code": "SUB_1", "email_token": "tok_1",
            "customer": {"customer_code": "CUS_123"}}},
    ):
        body, headers = signed(event)
        assert (await hook.post("/billing/paystack", content=body,
                                headers=headers)).status_code == 200
    org = await org_row(db)
    assert (org.plan, org.renews, org.paystack_subscription_code) == ("agency", True, "SUB_1")
    assert "tok_1" not in (org.paystack_email_token or "")  # stored encrypted

    # A renewal: Paystack makes the reference; we find the account by customer.
    body, headers = signed({"event": "charge.success", "data": charge(
        "T_renewal_1", 75000, {}, plan_code="PLN_agency")})
    await hook.post("/billing/paystack", content=body, headers=headers)
    async with db.session() as s:
        assert len((await s.execute(select(Payment))).scalars().all()) == 2

    r = await client.post("/billing/cancel", data={"csrf_token": csrf})
    assert r.status_code == 303
    assert json.loads(paystack.calls[-1].content) == {"code": "SUB_1", "token": "tok_1"}
    org = await org_row(db)
    assert (org.plan, org.renews, org.billing_status) == ("agency", False, "cancelled")


async def test_webhook_needs_a_valid_signature(app_client: ClientFactory, db: Database) -> None:
    client = app_client()
    await sign_up(client, "ama@example.com")
    org = await org_row(db)
    body, _ = signed({"event": "charge.success", "data": charge(
        "x1", 15000, {"org_id": org.id, "plan": "pro", "months": 1})})
    r = await client.post("/billing/paystack", content=body,
                          headers={"x-paystack-signature": "forged"})
    assert r.status_code == 401
    assert (await org_row(db)).plan == "free"


async def test_underpaying_is_refused(db: Database, settings: CloudSettings) -> None:
    async with db.session() as s:
        org = Organization(name="Acme")
        s.add(org)
        await s.commit()
        data = charge("x2", 100, {"org_id": org.id, "plan": "agency", "months": 12})
        assert await billing.record_payment(s, settings, data, utcnow()) is None


async def test_only_the_owner_pays(app_client: ClientFactory, db: Database) -> None:
    client = app_client()
    await sign_up(client, "ama@example.com")
    async with db.session() as s:
        user = (await s.execute(select(User))).scalar_one()
        user.role = "member"
        await s.commit()
    csrf = (await client.get("/billing")).text.split('name="csrf_token" value="')[1][:43]
    r = await client.post("/billing/checkout", data={"plan": "pro", "months": "1",
                                                     "csrf_token": csrf})
    assert "Only the account owner" in (await client.get(r.headers["location"])).text


# ------------------------------------------------------------------------------ rules


async def make_full_org(db: Database, plan: str) -> str:
    """An org on `plan` with 3 sites, 4 heartbeats and 2 systems."""
    async with db.session() as s:
        org = Organization(name="Acme", plan=plan, billing_status="active")
        s.add(org)
        await s.flush()
        s.add(User(org_id=org.id, email="owner@example.com", password_hash=hash_password("x"),
                   email_verified_at=utcnow(), role="owner"))
        base = utcnow() - timedelta(days=10)
        for i in range(3):
            s.add(Site(org_id=org.id, name=f"S{i}", url=f"https://s{i}.example.com/",
                       host=f"s{i}.example.com", verify_token=new_token()[:32],
                       created_at=base + timedelta(hours=i)))
        for i in range(4):
            s.add(Heartbeat(org_id=org.id, name=f"H{i}", token=new_token()[:20],
                            period_seconds=3600, grace_seconds=3600,
                            created_at=base + timedelta(hours=i)))
        for i in range(2):
            s.add(Agent(org_id=org.id, name=f"A{i}", created_at=base + timedelta(hours=i)))
        await s.commit()
        return org.id


async def test_expiry_reminders_then_free_without_deleting(db: Database,
                                                           settings: CloudSettings) -> None:
    org_id = await make_full_org(db, "pro")
    mailer = MemoryMailer()
    now = utcnow()
    async with db.session() as s:
        org = await s.get(Organization, org_id)
        org.paid_until = now + timedelta(days=6, hours=12)
        await s.commit()
    async with db.session() as s:
        await billing.check_expiry(s, mailer, settings, now)
        await billing.check_expiry(s, mailer, settings, now + timedelta(hours=1))
    assert [e.subject for e in mailer.outbox] == ["[WebGuild] Your Pro plan ends in 7 days"]
    async with db.session() as s:
        await billing.check_expiry(s, mailer, settings, now + timedelta(days=6))
    assert mailer.outbox[-1].subject == "[WebGuild] Your Pro plan ends in 1 day"

    # Past the end plus the grace period: Free, with extras paused, nothing deleted.
    later = now + timedelta(days=6 + 1 + settings.billing_grace_days)
    async with db.session() as s:
        assert await billing.check_expiry(s, mailer, settings, later) == 1
    assert "Nothing was deleted" in mailer.outbox[-1].body
    assert "2 sites" in mailer.outbox[-1].body
    async with db.session() as s:
        org = await s.get(Organization, org_id)
        sites = (await s.execute(select(Site).order_by(Site.created_at))).scalars().all()
        beats = (await s.execute(select(Heartbeat).order_by(Heartbeat.created_at))) \
            .scalars().all()
        systems = (await s.execute(select(Agent).order_by(Agent.created_at))).scalars().all()
    assert org.plan == "free"
    assert [x.over_plan for x in sites] == [False, True, True]  # the oldest one stays on
    assert [x.over_plan for x in beats] == [False, False, False, True]
    assert [x.over_plan for x in systems] == [False, True]

    # Upgrading brings them all back.
    async with db.session() as s:
        org = await s.get(Organization, org_id)
        await billing.set_plan(s, org, "pro", actor="test", reason="test")
        await s.commit()
        assert not any(x.over_plan for x in (await s.execute(select(Site))).scalars())


async def test_manual_plans_never_expire(db: Database, settings: CloudSettings) -> None:
    org_id = await make_full_org(db, "agency")
    async with db.session() as s:
        org = await s.get(Organization, org_id)
        org.billing_status = "manual"
        org.paid_until = utcnow() - timedelta(days=100)
        await s.commit()
    async with db.session() as s:
        assert await billing.check_expiry(s, MemoryMailer(), settings, utcnow()) == 0
        assert (await s.get(Organization, org_id)).plan == "agency"


async def test_failed_renewal_warns_the_owner(db: Database, settings: CloudSettings) -> None:
    org_id = await make_full_org(db, "pro")
    async with db.session() as s:
        org = await s.get(Organization, org_id)
        org.paystack_customer_code = "CUS_9"
        await s.commit()
    mailer = MemoryMailer()
    async with db.session() as s:
        done = await billing.handle_event(s, settings, mailer, {
            "event": "invoice.payment_failed",
            "data": {"customer": {"customer_code": "CUS_9"}}}, utcnow())
        await s.commit()
    assert done == "payment failed"
    assert "didn't go through" in mailer.outbox[0].subject
    async with db.session() as s:
        assert (await s.get(Organization, org_id)).billing_status == "past_due"
