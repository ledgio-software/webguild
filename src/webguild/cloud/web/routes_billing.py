"""Billing: the plan, paying with Paystack (card subscription or prepaid Mobile Money),
cancelling, receipts, and Paystack's webhook."""

from __future__ import annotations

import json
import logging
from typing import Annotated

from fastapi import APIRouter, Form, Request, Response
from sqlalchemy import select

from webguild.cloud import billing
from webguild.cloud.models import Payment
from webguild.cloud.plans import PLANS, get_plan
from webguild.cloud.tenancy import NotFound
from webguild.cloud.web.deps import DB, CsrfUser, User, app_state
from webguild.cloud.web.render import redirect, render
from webguild.core.models import utcnow

log = logging.getLogger("webguild.billing")
router = APIRouter(prefix="/billing")


def _paystack(request: Request) -> billing.Paystack:
    state = app_state(request)
    return billing.Paystack(state.settings, state.network.client)


@router.get("")
async def billing_page(request: Request, db: DB, current: User) -> Response:
    settings = app_state(request).settings
    payments = (await db.execute(
        select(Payment).where(Payment.org_id == current.org.id, Payment.status == "paid")
        .order_by(Payment.paid_at.desc()).limit(24))).scalars().all()
    return render(request, "billing.html", {
        "plans": PLANS, "current_plan": get_plan(current.org.plan), "org": current.org,
        "is_owner": current.user.role == "owner", "payments": payments,
        "configured": billing.configured(settings),
        "prices": {p: billing.monthly_price(settings, p) for p in billing.PAID_PLANS},
        "prepaid": {m: billing.PREPAID_MONTHS[m] for m in billing.PREPAID_MONTHS},
        "card_ok": {p: bool(billing.plan_code(settings, p)) for p in billing.PAID_PLANS},
        "grace_days": settings.billing_grace_days,
        "support_email": settings.support_email,
    })


@router.post("/checkout")
async def checkout(
    request: Request, db: DB, current: CsrfUser,
    plan: Annotated[str, Form()] = "",
    method: Annotated[str, Form()] = "prepaid",
    months: Annotated[int, Form()] = 1,
) -> Response:
    settings = app_state(request).settings
    org = current.org
    if current.user.role != "owner":
        return redirect(request, "/billing", kind="error",
                        flash="Only the account owner can change the plan.")
    if org.billing_status == "manual":
        return redirect(request, "/billing", kind="error",
                        flash="Your plan is managed by WebGuild staff. Contact support.")
    if plan not in billing.PAID_PLANS or months not in billing.PREPAID_MONTHS:
        return redirect(request, "/billing", flash="Choose a plan.", kind="error")
    if method == "card" and org.renews and org.plan == plan:
        return redirect(request, "/billing", flash="This plan already renews by card.")
    code = billing.plan_code(settings, plan) if method == "card" else None
    if method == "card" and not code:
        return redirect(request, "/billing", kind="error",
                        flash="Monthly card payments aren't available yet; pay ahead instead.")
    months = 1 if method == "card" else months
    reference = billing.new_reference(org)
    amount = billing.prepaid_amount(settings, plan, months) if method != "card" \
        else billing.monthly_price(settings, plan) * 100
    db.add(Payment(org_id=org.id, reference=reference, plan=plan, months=months,
                   amount=amount))
    await db.commit()
    try:
        url = await _paystack(request).initialize(
            email=current.user.email, amount=amount, reference=reference, plan=code,
            callback_url=settings.base_url.rstrip("/") + "/billing/return",
            metadata={"org_id": org.id, "plan": plan, "months": months},
            channels=["card"] if method == "card" else ["mobile_money", "card"])
    except billing.BillingError as exc:
        return redirect(request, "/billing", flash=str(exc), kind="error")
    return redirect(request, url)


@router.get("/return")
async def returned(request: Request, db: DB, current: User, reference: str = "") -> Response:
    """Paystack sends the customer back here. Ask Paystack (never trust the URL)."""
    payment = None
    if reference:
        payment = (await db.execute(select(Payment).where(
            Payment.reference == reference, Payment.org_id == current.org.id)
        )).scalar_one_or_none()
    if payment is None:
        raise NotFound
    if payment.status != "paid":
        try:
            data = await _paystack(request).verify(reference)
        except billing.BillingError as exc:
            return redirect(request, "/billing", flash=str(exc), kind="error")
        org = await billing.record_payment(db, app_state(request).settings, data, utcnow())
        await db.commit()
        if org is None and data.get("status") != "success":
            return redirect(request, "/billing", kind="error",
                            flash="The payment didn't go through. You haven't been charged.")
    plan = get_plan(current.org.plan)
    return redirect(request, "/billing", kind="success",
                    flash=f"Thank you! You're on the {plan.label} plan.")


@router.post("/cancel")
async def cancel(request: Request, db: DB, current: CsrfUser) -> Response:
    if current.user.role != "owner":
        return redirect(request, "/billing", kind="error",
                        flash="Only the account owner can change the plan.")
    try:
        await billing.cancel(db, app_state(request).settings, _paystack(request), current.org)
    except billing.BillingError as exc:
        return redirect(request, "/billing", flash=str(exc), kind="error")
    await db.commit()
    until = current.org.paid_until
    return redirect(request, "/billing", kind="success",
                    flash="Your plan won't renew." + (
                        f" You keep it until {until:%d %B %Y}." if until else ""))


@router.post("/paystack", include_in_schema=False)
async def paystack_webhook(request: Request, db: DB) -> Response:
    """Paystack's events. Only accepted with a valid signature (HMAC-SHA512, secret key)."""
    state = app_state(request)
    body = await request.body()
    if len(body) > 200_000 or not billing.signature_ok(
            state.settings, body, request.headers.get("x-paystack-signature", "")):
        return Response(status_code=401)
    try:
        event = json.loads(body)
    except ValueError:
        return Response(status_code=400)
    done = await billing.handle_event(db, state.settings, state.mailer, event, utcnow())
    await db.commit()
    log.info("paystack %s: %s", event.get("event"), done)
    return Response(status_code=200)
