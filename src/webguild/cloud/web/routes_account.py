"""Account page: two-factor login, data export, deleting the account."""

from __future__ import annotations

import json
import re
from typing import Annotated

from fastapi import APIRouter, BackgroundTasks, Depends, Form, Request, Response
from sqlalchemy import delete

from webguild.cloud import accounts, audit, datarights, twofactor
from webguild.cloud.alerts import Email
from webguild.cloud.models import UserSession
from webguild.cloud.security import (
    MFA_COOKIE,
    SESSION_COOKIE,
    create_session,
    load_session,
    verify_password,
)
from webguild.cloud.web.deps import DB, CsrfUser, User, anon_csrf, app_state
from webguild.cloud.web.render import redirect, render
from webguild.core.models import utcnow

router = APIRouter()


@router.post("/account/summary")
async def weekly_summary(
    request: Request, db: DB, current: CsrfUser, on: Annotated[str, Form()] = "",
) -> Response:
    current.user.weekly_summary = on == "1"
    await db.commit()
    message = ("You'll get a summary email every week." if current.user.weekly_summary
               else "Weekly summaries are off. Alerts still arrive as usual.")
    return redirect(request, "/account", flash=message, kind="success")


# ------------------------------------------------------------------------------ data rights


@router.get("/account/export")
async def export(request: Request, db: DB, current: User) -> Response:
    """Download everything we hold about this organisation (any team member)."""
    data = await datarights.export_org(db, current.org)
    slug = re.sub(r"[^a-z0-9]+", "-", current.org.name.lower()).strip("-")[:40] or "account"
    filename = f"webguild-{slug}-{utcnow():%Y-%m-%d}.json"
    return Response(
        content=json.dumps(data, indent=2, ensure_ascii=False),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post("/account/delete")
async def delete_account(
    request: Request, db: DB, current: CsrfUser, background: BackgroundTasks,
    password: Annotated[str, Form(max_length=256)] = "",
    code: Annotated[str, Form(max_length=40)] = "",
    confirm: Annotated[str, Form(max_length=200)] = "",
) -> Response:
    """Owner only: delete the organisation and everything in it, for good."""
    user, org = current.user, current.org
    settings = app_state(request).settings
    if user.role != "owner":
        return redirect(request, "/account", kind="error",
                        flash="Only the account owner can delete it. You can leave the team "
                              "on the Team page instead.")
    if user.is_admin:
        return redirect(request, "/account", kind="error",
                        flash="Remove staff access first (webguild-cloud make-admin --remove).")
    problem = None
    if confirm.strip() != org.name:
        problem = f"Type the account name exactly: {org.name}"
    elif not verify_password(password, user.password_hash)[0]:
        problem = "Wrong password."
    elif twofactor.enabled(user) and twofactor.verify_login(settings, user, code) is None:
        problem = "Enter a current code from your authenticator app."
    if problem:
        await db.commit()  # keep a used two-factor step, if any
        return redirect(request, "/account", flash=problem, kind="error")

    name = org.name
    emails = await datarights.delete_org(db, org)
    for to in emails:
        background.add_task(accounts.send_quietly, app_state(request).mailer, Email(
            to=to, subject="Your WebGuild account was deleted",
            body=(f"The WebGuild account \"{name}\" and all its data (sites, scan results, "
                  "alerts and team members) were deleted at the owner's request. "
                  "Monitoring has stopped.\n\nIf this was not expected, reply to this "
                  "email.\n"),
        ))
    response = redirect(request, "/scan", kind="success",
                        flash="Your account and all its data were deleted.")
    response.delete_cookie(SESSION_COOKIE)
    return response


# ------------------------------------------------------------------------------ at login


@router.get("/login/2fa")
async def code_page(request: Request, db: DB) -> Response:
    if await load_session(db, request.cookies.get(MFA_COOKIE), pending=True) is None:
        return redirect(request, "/login", flash="Log in again.", kind="error")
    return render(request, "login_2fa.html", {})


@router.post("/login/2fa", dependencies=[Depends(anon_csrf)])
async def submit_code(
    request: Request, db: DB, code: Annotated[str, Form(max_length=40)] = "",
) -> Response:
    state = app_state(request)
    pending = await load_session(db, request.cookies.get(MFA_COOKIE), pending=True)
    if pending is None:
        return redirect(request, "/login", flash="Log in again.", kind="error")
    user = pending.user
    key = f"2fa:{user.id}"
    if state.limiter.blocked(key):
        await db.delete(pending.session)
        await db.commit()
        response = redirect(request, "/login", kind="error",
                            flash="Too many wrong codes. Wait 15 minutes and log in again.")
        response.delete_cookie(MFA_COOKIE)
        return response

    method = twofactor.verify_login(state.settings, user, code)
    if method is None:
        state.limiter.failed(key)
        await db.commit()
        return render(request, "login_2fa.html",
                      {"error": "That code is not right, or was already used."},
                      status_code=400)

    state.limiter.succeeded(key)
    await db.delete(pending.session)
    token = await create_session(db, user, state.settings.session_days)  # commits
    flash = None
    if method == "recovery":
        left = len(user.recovery_codes)
        flash = (f"You used a recovery code; {left} left. If you lost your phone, turn "
                 "two-factor login off and on again on your Account page to get new codes.")
    response = redirect(request, "/admin" if user.is_admin else "/sites", flash=flash,
                        kind="info")
    response.set_cookie(SESSION_COOKIE, token, httponly=True, samesite="lax",
                        secure=state.settings.secure_cookies,
                        max_age=state.settings.session_days * 86400)
    response.delete_cookie(MFA_COOKIE)
    return response


# ------------------------------------------------------------------------------ account page


@router.get("/account")
async def account(request: Request, current: User) -> Response:
    user = current.user
    setup = None
    if user.totp_secret and not twofactor.enabled(user):
        secret = twofactor.decrypt(app_state(request).settings, user.totp_secret)
        if secret:
            uri = twofactor.setup_uri(secret, user.email)
            setup = {"qr": twofactor.qr_svg(uri), "key": secret}
    return render(request, "account.html", {
        "setup": setup, "codes_left": len(user.recovery_codes or []),
    })


@router.post("/account/2fa/start")
async def start_setup(request: Request, db: DB, current: CsrfUser) -> Response:
    user = current.user
    if not twofactor.enabled(user):
        user.totp_secret = twofactor.encrypt(app_state(request).settings, twofactor.new_secret())
        await db.commit()
    return redirect(request, "/account")


@router.post("/account/2fa/confirm")
async def confirm_setup(
    request: Request, db: DB, current: CsrfUser,
    code: Annotated[str, Form(max_length=40)] = "",
) -> Response:
    settings = app_state(request).settings
    user = current.user
    if twofactor.enabled(user) or not user.totp_secret:
        return redirect(request, "/account")
    secret = twofactor.decrypt(settings, user.totp_secret)
    step = twofactor.check_code(secret, code, None) if secret else None
    if step is None:
        return redirect(request, "/account", kind="error",
                        flash="That code is not right. Check the time on your phone is "
                              "set automatically, and type the newest code.")
    codes, hashes = twofactor.new_recovery_codes()
    user.totp_enabled_at = utcnow()
    user.totp_last_step = step
    user.recovery_codes = hashes
    # Sign out every other device: from now on they need the code too.
    await db.execute(delete(UserSession).where(UserSession.user_id == user.id,
                                               UserSession.id != current.session.id))
    if user.is_admin:
        audit.record(db, user.email, "enable_2fa", org_id=user.org_id)
    await db.commit()
    # Shown once, on this response only.
    return render(request, "recovery_codes.html", {"codes": codes})


@router.post("/account/2fa/disable")
async def disable(
    request: Request, db: DB, current: CsrfUser,
    code: Annotated[str, Form(max_length=40)] = "",
) -> Response:
    user = current.user
    if not twofactor.enabled(user):
        return redirect(request, "/account")
    if user.is_admin:
        return redirect(request, "/account", kind="error",
                        flash="Staff accounts must keep two-factor login on.")
    if twofactor.verify_login(app_state(request).settings, user, code) is None:
        await db.commit()
        return redirect(request, "/account", kind="error",
                        flash="Enter a current code from your app (or a recovery code) to "
                              "turn two-factor login off.")
    twofactor.disable(user)
    await db.commit()
    return redirect(request, "/account", flash="Two-factor login is off.", kind="success")
