"""Pulse heartbeats: list, add, detail, change schedule, pause, new URL, delete."""

from __future__ import annotations

from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Form, Request, Response
from sqlalchemy import func, select

from webguild.cloud import pulse
from webguild.cloud.models import Alert, Heartbeat, HeartbeatPing
from webguild.cloud.plans import get_plan
from webguild.cloud.tenancy import get_owned, owned
from webguild.cloud.web.deps import DB, CsrfUser, User, app_state
from webguild.cloud.web.render import redirect, render
from webguild.core.models import utcnow

router = APIRouter(prefix="/heartbeats")


def ping_url(request: Request, hb: Heartbeat) -> str:
    return f"{app_state(request).settings.base_url.rstrip('/')}/v1/ping/{hb.token}"


async def _list(db: DB, org_id: str) -> list[Heartbeat]:
    return list((await db.execute(
        owned(Heartbeat, org_id).order_by(Heartbeat.name))).scalars().all())


def _choices() -> dict[str, object]:
    return {"periods": pulse.PERIODS, "graces": pulse.GRACES}


def _schedule(period: str, grace: str) -> tuple[int, int] | None:
    if period not in pulse.PERIODS or grace not in pulse.GRACES:
        return None
    return pulse.PERIODS[period], pulse.GRACES[grace]


def _reschedule(hb: Heartbeat) -> None:
    """After a schedule change or resume: the next deadline counts from now at the earliest."""
    if hb.last_ping_at is not None:
        window = timedelta(seconds=hb.period_seconds + hb.grace_seconds)
        hb.next_due_at = max(hb.last_ping_at, utcnow()) + window


@router.get("")
async def list_heartbeats(request: Request, db: DB, current: User) -> Response:
    beats = await _list(db, current.org.id)
    plan = get_plan(current.org.plan)
    return render(request, "heartbeats.html", {
        "beats": beats, "can_add": len(beats) < plan.max_heartbeats, "form": {},
        **_choices(),
    })


@router.post("")
async def add_heartbeat(
    request: Request,
    db: DB,
    current: CsrfUser,
    name: Annotated[str, Form(max_length=200)] = "",
    period: Annotated[str, Form()] = "1 day",
    grace: Annotated[str, Form()] = "1 hour",
) -> Response:
    plan = get_plan(current.org.plan)
    form = {"name": name, "period": period, "grace": grace}

    async def error(message: str) -> Response:
        beats = await _list(db, current.org.id)
        return render(request, "heartbeats.html", {
            "beats": beats, "can_add": len(beats) < plan.max_heartbeats, "form": form,
            "add_error": message, **_choices(),
        }, status_code=400)

    if not current.user.email_verified_at:
        return await error("Confirm your email before adding heartbeats.")
    count = (await db.execute(select(func.count()).select_from(Heartbeat)
                              .where(Heartbeat.org_id == current.org.id))).scalar_one()
    if count >= plan.max_heartbeats:
        return await error(f"The {plan.label} plan includes {plan.max_heartbeats} heartbeats.")
    if not name.strip():
        return await error("Give the job a name, for example “Nightly backup”.")
    schedule = _schedule(period, grace)
    if schedule is None:
        return await error("Choose how often the job runs and how late it may be.")
    hb = Heartbeat(org_id=current.org.id, name=name.strip()[:200], token=pulse.new_token(),
                   period_seconds=schedule[0], grace_seconds=schedule[1])
    db.add(hb)
    await db.commit()
    return redirect(request, f"/heartbeats/{hb.id}", kind="success",
                    flash="Heartbeat added. Make your job call the URL below when it finishes.")


@router.get("/{hb_id}")
async def heartbeat_detail(request: Request, db: DB, current: User, hb_id: str) -> Response:
    hb = await get_owned(db, Heartbeat, current.org.id, hb_id)
    pings = (await db.execute(
        owned(HeartbeatPing, current.org.id).where(HeartbeatPing.heartbeat_id == hb.id)
        .order_by(HeartbeatPing.at.desc()).limit(20))).scalars().all()
    alerts = (await db.execute(
        owned(Alert, current.org.id).where(Alert.heartbeat_id == hb.id)
        .order_by(Alert.created_at.desc()).limit(8))).scalars().all()
    return render(request, "heartbeat.html", {
        "hb": hb, "url": ping_url(request, hb), "pings": pings, "alerts": alerts,
        "period": pulse.label(hb.period_seconds), "grace": pulse.label(hb.grace_seconds),
        **_choices(),
    })


@router.post("/{hb_id}/edit")
async def edit_heartbeat(
    request: Request, db: DB, current: CsrfUser, hb_id: str,
    name: Annotated[str, Form(max_length=200)] = "",
    period: Annotated[str, Form()] = "",
    grace: Annotated[str, Form()] = "",
) -> Response:
    hb = await get_owned(db, Heartbeat, current.org.id, hb_id)
    schedule = _schedule(period, grace)
    if schedule is None or not name.strip():
        return redirect(request, f"/heartbeats/{hb.id}", kind="error",
                        flash="Enter a name and choose a schedule.")
    hb.name = name.strip()[:200]
    hb.period_seconds, hb.grace_seconds = schedule
    _reschedule(hb)
    hb.dirty = True  # the worker looks at it again
    await db.commit()
    return redirect(request, f"/heartbeats/{hb.id}", flash="Saved.", kind="success")


@router.post("/{hb_id}/pause")
async def pause_heartbeat(request: Request, db: DB, current: CsrfUser, hb_id: str) -> Response:
    hb = await get_owned(db, Heartbeat, current.org.id, hb_id)
    hb.paused = not hb.paused
    if not hb.paused:
        # A fresh start: no "late" alert for the time it was paused, and no "working again"
        # alert either. The state is set here directly; later changes alert as usual.
        _reschedule(hb)
        hb.state = pulse.target_state(hb, utcnow(), None) or hb.state
        hb.dirty = False
    await db.commit()
    message = ("Paused. Check-ins are still recorded, but nothing is checked or alerted."
               if hb.paused else "Resumed. The next check-in is expected on schedule.")
    return redirect(request, f"/heartbeats/{hb.id}", flash=message, kind="success")


@router.post("/{hb_id}/new-url")
async def new_url(request: Request, db: DB, current: CsrfUser, hb_id: str) -> Response:
    hb = await get_owned(db, Heartbeat, current.org.id, hb_id)
    hb.token = pulse.new_token()
    await db.commit()
    return redirect(request, f"/heartbeats/{hb.id}", kind="success",
                    flash="New URL made. The old one stops working now: update your job.")


@router.post("/{hb_id}/delete")
async def delete_heartbeat(request: Request, db: DB, current: CsrfUser, hb_id: str) -> Response:
    hb = await get_owned(db, Heartbeat, current.org.id, hb_id)
    await db.delete(hb)
    await db.commit()
    return redirect(request, "/heartbeats", flash=f"{hb.name} was deleted.", kind="success")
