"""Alert channels: WhatsApp numbers and webhooks (Slack, Discord, Teams, JSON)."""

from __future__ import annotations

from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Form, Request, Response

from webguild.cloud import channels
from webguild.cloud.models import Channel, Delivery
from webguild.cloud.plans import get_plan
from webguild.cloud.tenancy import get_owned, owned
from webguild.cloud.web.deps import DB, CsrfUser, User, app_state, target_problem
from webguild.cloud.web.render import redirect, render
from webguild.core.models import utcnow

router = APIRouter(prefix="/channels")

RESEND_AFTER = timedelta(minutes=1)


async def _page(request: Request, db: DB, current: User, *, form: dict[str, str] | None = None,
                error: str | None = None, new_secret: str | None = None,
                status_code: int = 200) -> Response:
    plan = get_plan(current.org.plan)
    rows = (await db.execute(owned(Channel, current.org.id).order_by(Channel.created_at))) \
        .scalars().all()
    deliveries = (await db.execute(owned(Delivery, current.org.id)
                                   .order_by(Delivery.created_at.desc()).limit(15))) \
        .scalars().all()
    names = {c.id: c.name for c in rows}
    return render(request, "channels.html", {
        "channels": rows, "deliveries": deliveries, "channel_names": names,
        "kinds": channels.KINDS, "allowed": {k for k in channels.KINDS
                                             if channels.allowed(plan, k)},
        "severities": channels.MIN_SEVERITY_CHOICES, "form": form or {}, "error": error,
        "new_secret": new_secret,
        "whatsapp_live": app_state(request).settings.whatsapp_token is not None,
    }, status_code=status_code)


@router.get("")
async def list_channels(request: Request, db: DB, current: User) -> Response:
    return await _page(request, db, current)


@router.post("")
async def add_channel(
    request: Request, db: DB, current: CsrfUser,
    kind: Annotated[str, Form()] = "",
    name: Annotated[str, Form(max_length=200)] = "",
    target: Annotated[str, Form(max_length=2000)] = "",
    min_severity: Annotated[str, Form()] = "medium",
) -> Response:
    settings = app_state(request).settings
    form = {"kind": kind, "name": name, "target": target, "min_severity": min_severity}

    async def error(message: str) -> Response:
        return await _page(request, db, current, form=form, error=message, status_code=400)

    if not current.user.email_verified_at:
        return await error("Confirm your email first.")
    if kind not in channels.KINDS:
        return await error("Choose where to send alerts.")
    plan = get_plan(current.org.plan)
    if not channels.allowed(plan, kind):
        return await error(f"{channels.KINDS[kind].label} alerts are not part of the "
                           f"{plan.label} plan.")
    count = len((await db.execute(owned(Channel, current.org.id))).scalars().all())
    if count >= 20:
        return await error("You can have up to 20 alert channels.")
    if min_severity not in channels.MIN_SEVERITY_CHOICES:
        min_severity = "medium"
    checked = channels.check_target(kind, target,
                                    allow_http=settings.allow_private_addresses)
    if isinstance(checked, str):
        return await error(checked)
    value, hint = checked
    if kind != "whatsapp" and (problem := await target_problem(request, value)):
        return await error(problem)
    label = name.strip()[:200] or channels.KINDS[kind].label
    channel, secret = channels.new_channel(settings, current.org.id, kind, label, value, hint)
    channel.min_severity = min_severity
    now = utcnow()
    if kind == "whatsapp":
        db.add(channel)
        await db.flush()
        db.add(channels.start_code(channel, now))
        await db.commit()
        return redirect(request, "/channels", kind="success",
                        flash=f"We sent a 6-digit code to {hint} on WhatsApp. Enter it below "
                              "to start getting alerts there.")
    channel.verified_at = now  # the customer pasted their own webhook address
    db.add(channel)
    await db.commit()
    if secret:
        return await _page(request, db, current, new_secret=secret)
    return redirect(request, "/channels", kind="success",
                    flash=f"{label} added. Send a test message to check it works.")


@router.post("/{channel_id}/verify")
async def verify(request: Request, db: DB, current: CsrfUser, channel_id: str,
                 code: Annotated[str, Form(max_length=20)] = "") -> Response:
    channel = await get_owned(db, Channel, current.org.id, channel_id)
    problem = channels.check_code(channel, code, utcnow())
    await db.commit()
    if problem:
        return redirect(request, "/channels", flash=problem, kind="error")
    return redirect(request, "/channels", kind="success",
                    flash=f"{channel.name} is confirmed. Alerts will go there too.")


@router.post("/{channel_id}/resend")
async def resend_code(request: Request, db: DB, current: CsrfUser, channel_id: str) -> Response:
    channel = await get_owned(db, Channel, current.org.id, channel_id)
    now = utcnow()
    sent_at = channel.code_expires_at - channels.CODE_VALID if channel.code_expires_at else None
    if channel.verified_at or (sent_at and now - sent_at < RESEND_AFTER):
        return redirect(request, "/channels", kind="error",
                        flash="Wait a minute before asking for another code.")
    db.add(channels.start_code(channel, now))
    await db.commit()
    return redirect(request, "/channels", flash="A new code is on its way.", kind="success")


@router.post("/{channel_id}/test")
async def send_test(request: Request, db: DB, current: CsrfUser, channel_id: str) -> Response:
    channel = await get_owned(db, Channel, current.org.id, channel_id)
    if not channel.verified_at:
        return redirect(request, "/channels", flash="Confirm this channel first.",
                        kind="error")
    db.add(channels.queue_test(app_state(request).settings, channel, utcnow()))
    await db.commit()
    return redirect(request, "/channels", kind="success",
                    flash="Test message queued. It should arrive within a minute; the result "
                          "shows under Recent messages.")


@router.post("/{channel_id}/settings")
async def save(request: Request, db: DB, current: CsrfUser, channel_id: str,
               min_severity: Annotated[str, Form()] = "medium",
               enabled: Annotated[str, Form()] = "") -> Response:
    channel = await get_owned(db, Channel, current.org.id, channel_id)
    if min_severity in channels.MIN_SEVERITY_CHOICES:
        channel.min_severity = min_severity
    channel.enabled = enabled == "on"
    await db.commit()
    return redirect(request, "/channels", flash="Saved.", kind="success")


@router.post("/{channel_id}/delete")
async def delete(request: Request, db: DB, current: CsrfUser, channel_id: str) -> Response:
    channel = await get_owned(db, Channel, current.org.id, channel_id)
    await db.delete(channel)
    await db.commit()
    return redirect(request, "/channels", flash=f"{channel.name} was removed.", kind="success")
