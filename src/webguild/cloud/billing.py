"""Paid plans with Paystack, and the rules for what happens when a plan changes.

Two ways to pay, because Mobile Money can't renew by itself:
- Card, monthly: a Paystack subscription that renews automatically.
- Prepaid (Mobile Money or card): 1, 3 or 12 months at once (12 months: 2 free). We email
  reminders 7 days and 1 day before it runs out.

Paystack's webhook is the authority: a payment counts once (by its reference) and only
after Paystack confirms it, signed with our secret key. The return page after checkout
asks Paystack directly, so customers see their new plan at once.

Billing rules:
- Upgrading takes effect as soon as the payment is confirmed.
- Cancelling keeps the plan until the end of the paid time.
- A failed renewal or an expired prepaid period gets a grace period (WEBGUILD_BILLING_GRACE_DAYS),
  then the account moves to Free.
- Moving to a smaller plan never deletes anything: sites, heartbeats and systems over the
  new limit (the newest ones) are kept but paused, and come back after upgrading.
- Plans set by staff ("manual") are never changed automatically.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import math
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from webguild.cloud import audit
from webguild.cloud.alerts import Email, Mailer
from webguild.cloud.models import Agent, Heartbeat, Organization, Payment, Site, User
from webguild.cloud.plans import PLANS, get_plan
from webguild.cloud.settings import CloudSettings
from webguild.cloud.twofactor import decrypt, encrypt

log = logging.getLogger("webguild.billing")

API = "https://api.paystack.co"
PAID_PLANS = ("pro", "agency")
PREPAID_MONTHS = {1: 1, 3: 3, 12: 10}  # months bought -> months paid for
MONTH = timedelta(days=31)  # a little generous, so a renewal is never cut short


class BillingError(Exception):
    pass


def configured(settings: CloudSettings) -> bool:
    return settings.paystack_secret_key is not None


def monthly_price(settings: CloudSettings, plan: str) -> int:
    """In cedis."""
    return {"pro": settings.price_pro_ghs, "agency": settings.price_agency_ghs}[plan]


def prepaid_amount(settings: CloudSettings, plan: str, months: int) -> int:
    """In pesewas."""
    return monthly_price(settings, plan) * PREPAID_MONTHS[months] * 100


def plan_code(settings: CloudSettings, plan: str) -> str | None:
    return {"pro": settings.paystack_plan_pro, "agency": settings.paystack_plan_agency}[plan]


# ------------------------------------------------------------------------------ Paystack API


@dataclass
class Paystack:
    settings: CloudSettings
    client: httpx.AsyncClient

    async def _call(self, method: str, path: str, json: dict[str, Any] | None = None
                    ) -> dict[str, Any]:
        key = self.settings.paystack_secret_key
        if key is None:
            raise BillingError("Payments are not set up yet.")
        try:
            r = await self.client.request(
                method, API + path, json=json, timeout=20,
                headers={"Authorization": f"Bearer {key.get_secret_value()}"})
        except httpx.HTTPError as exc:
            raise BillingError("We couldn't reach Paystack. Please try again.") from exc
        data: dict[str, Any] = r.json() if r.content else {}
        if r.status_code >= 400 or not data.get("status"):
            log.warning("paystack %s %s: %s %s", method, path, r.status_code,
                        data.get("message"))
            raise BillingError(str(data.get("message") or "Paystack refused the request."))
        return data.get("data") or {}

    async def initialize(self, *, email: str, amount: int, reference: str,
                         callback_url: str, metadata: dict[str, Any],
                         plan: str | None = None, channels: list[str] | None = None) -> str:
        body: dict[str, Any] = {"email": email, "amount": amount, "currency": "GHS",
                                "reference": reference, "callback_url": callback_url,
                                "metadata": metadata}
        if plan:
            body["plan"] = plan
        if channels:
            body["channels"] = channels
        data = await self._call("POST", "/transaction/initialize", body)
        return str(data["authorization_url"])

    async def verify(self, reference: str) -> dict[str, Any]:
        return await self._call("GET", f"/transaction/verify/{reference}")

    async def disable_subscription(self, code: str, email_token: str) -> None:
        await self._call("POST", "/subscription/disable", {"code": code, "token": email_token})


def signature_ok(settings: CloudSettings, body: bytes, signature: str) -> bool:
    key = settings.paystack_secret_key
    if key is None or not signature:
        return False
    expected = hmac.new(key.get_secret_value().encode(), body, hashlib.sha512).hexdigest()
    return hmac.compare_digest(expected, signature)


def new_reference(org: Organization) -> str:
    return f"wg_{org.id[:8]}_{secrets.token_hex(8)}"


# ------------------------------------------------------------------------------ plan limits


async def apply_limits(db: AsyncSession, org: Organization) -> dict[str, int]:
    """Pause what is over the plan's limits (the newest first); resume the rest.
    Never deletes anything. Caller commits. Returns how many of each are paused."""
    plan = get_plan(org.plan)
    paused: dict[str, int] = {}
    for model, limit, key in ((Site, plan.max_sites, "sites"),
                              (Heartbeat, plan.max_heartbeats, "heartbeats"),
                              (Agent, plan.max_agents, "systems")):
        rows = (await db.execute(select(model).where(model.org_id == org.id)
                                 .order_by(model.created_at, model.id))).scalars().all()
        for i, row in enumerate(rows):
            row.over_plan = i >= limit
        paused[key] = max(0, len(rows) - limit)
    return paused


async def set_plan(db: AsyncSession, org: Organization, plan: str, *, actor: str,
                   reason: str) -> dict[str, int]:
    """Change the plan, apply its limits, and record it. Caller commits."""
    if plan not in PLANS:
        raise ValueError(plan)
    if plan != org.plan:
        audit.record(db, actor, "change_plan", org_id=org.id, old=org.plan, new=plan,
                     reason=reason)
        org.plan = plan
    return await apply_limits(db, org)


# ------------------------------------------------------------------------------ payments


async def record_payment(db: AsyncSession, settings: CloudSettings, data: dict[str, Any],
                         now: datetime) -> Organization | None:
    """A successful charge (from the webhook or the return page). Counted once per
    reference. Returns the organisation, or None if it isn't ours / already counted."""
    if data.get("status") != "success" or data.get("currency", "GHS") != "GHS":
        return None
    reference = str(data.get("reference") or "")
    meta = data.get("metadata") or {}
    if not isinstance(meta, dict):
        meta = {}
    customer = (data.get("customer") or {}).get("customer_code")
    payment = (await db.execute(select(Payment).where(Payment.reference == reference))) \
        .scalar_one_or_none()
    if payment is not None and payment.status == "paid":
        return None  # already counted
    org: Organization | None = None
    if payment is not None:
        org = await db.get(Organization, payment.org_id)
    elif meta.get("org_id"):
        org = await db.get(Organization, str(meta["org_id"]))
    elif customer:  # a subscription renewal: Paystack made the reference
        org = (await db.execute(select(Organization).where(
            Organization.paystack_customer_code == customer))).scalar_one_or_none()
    if org is None:
        log.warning("payment %s does not match an account", reference)
        return None

    plan_code_paid = ((data.get("plan_object") or {}).get("plan_code")
                      or (data.get("plan") if isinstance(data.get("plan"), str) else None))
    plan = payment.plan if payment else str(meta.get("plan") or "")
    if plan_code_paid:
        plan = next((p for p in PAID_PLANS if plan_code(settings, p) == plan_code_paid), plan)
    if plan not in PAID_PLANS:
        log.warning("payment %s: unknown plan %r", reference, plan)
        return None
    months = payment.months if payment else int(meta.get("months") or 1)
    amount = int(data.get("amount") or 0)
    expected = (prepaid_amount(settings, plan, months) if months in PREPAID_MONTHS
                and not plan_code_paid else None)
    if expected is not None and amount < expected:
        log.warning("payment %s: paid %s, expected %s", reference, amount, expected)
        return None

    if payment is None:
        payment = Payment(org_id=org.id, reference=reference, plan=plan, months=months,
                          amount=amount)
        db.add(payment)
    payment.status, payment.paid_at, payment.amount = "paid", now, amount
    payment.method = str((data.get("authorization") or {}).get("channel")
                         or data.get("channel") or "")
    if customer:
        org.paystack_customer_code = customer
    if plan_code_paid:  # a card subscription: paid month by month
        org.paid_until = now + MONTH
    else:  # prepaid: add to any time left on the same plan
        left = org.paid_until if (org.paid_until is not None and org.paid_until > now
                                  and org.plan == plan) else None
        org.paid_until = (left or now) + MONTH * PREPAID_MONTHS.get(months, 1)
    org.renews = bool(plan_code_paid)
    org.billing_status = "active"
    org.reminder_sent_for = None
    await set_plan(db, org, plan, actor="paystack", reason=f"payment {reference}")
    return org


async def handle_event(db: AsyncSession, settings: CloudSettings, mailer: Mailer,
                       event: dict[str, Any], now: datetime) -> str:
    """One Paystack webhook event. Caller commits. Returns what was done (for logs)."""
    kind = event.get("event", "")
    data = event.get("data") or {}
    if kind == "charge.success":
        org = await record_payment(db, settings, data, now)
        return f"payment for {org.id}" if org else "ignored"
    customer = (data.get("customer") or {}).get("customer_code")
    org = (await db.execute(select(Organization).where(
        Organization.paystack_customer_code == customer))).scalar_one_or_none() \
        if customer else None
    if org is None:
        return "ignored"
    if kind == "subscription.create":
        org.paystack_subscription_code = data.get("subscription_code")
        if token := data.get("email_token"):
            org.paystack_email_token = encrypt(settings, str(token))
        org.renews = True
        return "subscription saved"
    if kind in ("subscription.not_renew", "subscription.disable"):
        org.renews = False
        if org.billing_status == "active":
            org.billing_status = "cancelled"
        return "subscription ended"
    if kind == "invoice.payment_failed":
        org.billing_status = "past_due"
        await _email_owner(db, mailer, settings, org,
                           "Your WebGuild payment didn't go through",
                           "Paystack couldn't take this month's payment for your "
                           f"{get_plan(org.plan).label} plan. Please update your card, or "
                           "pay with Mobile Money on the Billing page, within "
                           f"{settings.billing_grace_days} days to keep your plan.")
        return "payment failed"
    return "ignored"


async def cancel(db: AsyncSession, settings: CloudSettings, paystack: Paystack,
                 org: Organization) -> None:
    """Stop renewing. The plan stays until the paid time ends. Caller commits."""
    if org.paystack_subscription_code and org.paystack_email_token:
        token = decrypt(settings, org.paystack_email_token)
        if token:
            await paystack.disable_subscription(org.paystack_subscription_code, token)
    org.renews = False
    if org.billing_status == "active":
        org.billing_status = "cancelled"


# ------------------------------------------------------------------------------ daily check


async def _email_owner(db: AsyncSession, mailer: Mailer, settings: CloudSettings,
                       org: Organization, subject: str, body: str) -> None:
    owners = (await db.execute(select(User.email).where(
        User.org_id == org.id, User.role == "owner",
        User.email_verified_at.is_not(None)))).scalars().all()
    link = settings.base_url.rstrip("/") + "/billing"
    for to in owners:
        try:
            await mailer.send(Email(to=to, subject=f"[WebGuild] {subject}",
                                    body=f"{body}\n\nBilling: {link}\n"))
        except Exception:
            log.exception("billing email to %s failed", to)


async def check_expiry(db: AsyncSession, mailer: Mailer, settings: CloudSettings,
                       now: datetime) -> int:
    """Reminders before prepaid time runs out; move to Free after the grace period.
    Returns how many accounts moved to Free. Commits."""
    grace = timedelta(days=settings.billing_grace_days)
    orgs = (await db.execute(select(Organization).where(
        Organization.plan.in_(PAID_PLANS), Organization.paid_until.is_not(None),
        Organization.billing_status.in_(("active", "cancelled", "past_due"))))).scalars().all()
    moved = 0
    for org in orgs:
        assert org.paid_until is not None
        left = org.paid_until - now
        if org.paid_until + grace < now:
            label = get_plan(org.plan).label
            paused = await set_plan(db, org, "free", actor="billing", reason="paid time ended")
            org.billing_status, org.renews = "none", False
            kept = ", ".join(f"{n} {k}" for k, n in paused.items() if n)
            await _email_owner(
                db, mailer, settings, org, "Your account is now on the Free plan",
                f"Your {label} plan ended, so your account moved to the Free plan. Nothing was "
                "deleted." + (f" Over the Free plan's limits, these are paused: {kept}. They "
                              "start again as soon as you upgrade." if kept else ""))
            moved += 1
        elif not org.renews and timedelta(0) < left <= timedelta(days=7):
            last = org.reminder_sent_for  # when we last reminded (reset by each payment)
            first = last is None
            final = (left <= timedelta(days=1) and last is not None
                     and last < org.paid_until - timedelta(days=2))
            if first or final:
                org.reminder_sent_for = now
                days = max(1, math.ceil(left / timedelta(days=1)))
                await _email_owner(
                    db, mailer, settings, org,
                    f"Your {get_plan(org.plan).label} plan ends in {days} day"
                    f"{'s' if days != 1 else ''}",
                    f"Your paid time ends on {org.paid_until:%d %B %Y}. Pay for more months "
                    "on the Billing page (Mobile Money or card) to keep your plan.")
    await db.commit()
    return moved
