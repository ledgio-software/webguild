"""Sign up, log in, log out, confirm email, reset password."""

from __future__ import annotations

from typing import Annotated

from email_validator import EmailNotValidError, validate_email
from fastapi import APIRouter, BackgroundTasks, Depends, Form, Request, Response
from sqlalchemy import select

from webguild.cloud import accounts, twofactor
from webguild.cloud.models import Organization, User
from webguild.cloud.security import (
    MFA_COOKIE,
    MFA_WINDOW,
    SESSION_COOKIE,
    create_session,
    end_all_sessions,
    end_session,
    hash_password,
    password_problem,
    verify_password,
)
from webguild.cloud.web.deps import DB, CsrfUser, MaybeUser, anon_csrf, app_state
from webguild.cloud.web.deps import client_ip as _client_ip
from webguild.cloud.web.render import redirect, render
from webguild.core.models import utcnow

router = APIRouter()

EXPIRED_LINK = "This link has expired or was already used."


def _login_response(
    request: Request, token: str, *, flash: str | None = None, kind: str = "success",
    to: str = "/sites",
) -> Response:
    settings = app_state(request).settings
    response = redirect(request, to, flash=flash, kind=kind)
    response.set_cookie(SESSION_COOKIE, token, httponly=True, samesite="lax",
                        secure=settings.secure_cookies, max_age=settings.session_days * 86400)
    return response


def _normalise_email(raw: str) -> str | None:
    try:
        return validate_email(raw.strip(), check_deliverability=False).normalized.lower()
    except EmailNotValidError:
        return None


@router.get("/")
async def home(request: Request, current: MaybeUser) -> Response:
    return redirect(request, "/sites" if current else "/scan")


@router.get("/signup")
async def signup_page(request: Request, current: MaybeUser) -> Response:
    if current:
        return redirect(request, "/sites")
    return render(request, "signup.html", {"form": {}})


@router.post("/signup", dependencies=[Depends(anon_csrf)])
async def signup(
    request: Request,
    db: DB,
    background: BackgroundTasks,
    org_name: Annotated[str, Form(max_length=200)] = "",
    name: Annotated[str, Form(max_length=200)] = "",
    email: Annotated[str, Form(max_length=320)] = "",
    password: Annotated[str, Form(max_length=256)] = "",
) -> Response:
    form = {"org_name": org_name, "name": name, "email": email}
    errors: dict[str, str] = {}
    clean_email = _normalise_email(email)
    if not clean_email:
        errors["email"] = "Enter a valid email address."
    if problem := password_problem(password):
        errors["password"] = problem
    if not org_name.strip():
        errors["org_name"] = "Enter your business or team name."
    if clean_email and not errors:
        exists = (await db.execute(select(User.id).where(User.email == clean_email))).first()
        if exists:
            errors["email"] = "An account with this email already exists. Log in instead."
    if errors:
        return render(request, "signup.html", {"form": form, "errors": errors}, status_code=400)

    org = Organization(name=org_name.strip())
    db.add(org)
    await db.flush()
    user = User(org_id=org.id, email=clean_email, name=name.strip(),
                password_hash=hash_password(password), role="owner")
    db.add(user)
    await db.flush()
    state = app_state(request)
    link_token = await accounts.issue_token(db, user, accounts.VERIFY)
    token = await create_session(db, user, state.settings.session_days)  # commits
    background.add_task(accounts.send_quietly, state.mailer,
                        accounts.verify_email(state.settings, user, link_token))
    return _login_response(request, token,
                           flash=f"Welcome! We sent a link to {clean_email}. "
                                 "Open it to confirm your email, then add your first site.")


@router.get("/login")
async def login_page(request: Request, current: MaybeUser) -> Response:
    if current:
        return redirect(request, "/sites")
    return render(request, "login.html", {"form": {}})


@router.post("/login", dependencies=[Depends(anon_csrf)])
async def login(
    request: Request,
    db: DB,
    email: Annotated[str, Form(max_length=320)] = "",
    password: Annotated[str, Form(max_length=256)] = "",
) -> Response:
    limiter = app_state(request).limiter
    clean_email = (_normalise_email(email) or email.strip().lower())[:320]
    keys = (f"ip:{_client_ip(request)}", f"email:{clean_email}")
    if limiter.blocked(*keys):
        return render(request, "login.html",
                      {"form": {"email": email},
                       "error": "Too many failed attempts. Wait 15 minutes and try again."},
                      status_code=429)

    user = (await db.execute(select(User).where(User.email == clean_email))).scalar_one_or_none()
    valid, new_hash = verify_password(password, user.password_hash if user else None)
    if not user or not valid:
        limiter.failed(*keys)
        return render(request, "login.html",
                      {"form": {"email": email}, "error": "Wrong email or password."},
                      status_code=400)

    limiter.succeeded(*keys)
    if new_hash:
        user.password_hash = new_hash
    return await _start_login(request, db, user)


async def _start_login(
    request: Request, db: DB, user: User, *, flash: str | None = None
) -> Response:
    """Password (or reset link) accepted: log in, or ask for the two-factor code first."""
    settings = app_state(request).settings
    if twofactor.enabled(user):
        pending = await create_session(db, user, 0, pending=True)
        response = redirect(request, "/login/2fa", flash=flash, kind="success")
        response.set_cookie(MFA_COOKIE, pending, httponly=True, samesite="lax",
                            secure=settings.secure_cookies,
                            max_age=int(MFA_WINDOW.total_seconds()))
        return response
    token = await create_session(db, user, settings.session_days)
    return _login_response(request, token, flash=flash)


@router.post("/logout")
async def logout(request: Request, db: DB, current: CsrfUser) -> Response:
    await end_session(db, request.cookies.get(SESSION_COOKIE))
    response = redirect(request, "/login")
    response.delete_cookie(SESSION_COOKIE)
    return response


# ------------------------------------------------------------------------------ confirm email


@router.get("/verify-email")
async def verify_email(request: Request, db: DB, current: MaybeUser, token: str = "") -> Response:
    """The link in the welcome email. Opening it proves the user reads this mailbox."""
    user = await accounts.use_token(db, token, accounts.VERIFY)
    if user is None:
        message = EXPIRED_LINK
        if current and not current.user.email_verified_at:
            message += " Use “Send the link again” on your sites page."
        return render(request, "error.html", {"message": message}, status_code=400)
    user.email_verified_at = user.email_verified_at or utcnow()
    await db.commit()
    target = "/sites" if current else "/login"
    return redirect(request, target, flash="Email confirmed. You can now add your sites.",
                    kind="success")


@router.post("/verify-email/resend")
async def resend_verification(
    request: Request, db: DB, current: CsrfUser, background: BackgroundTasks
) -> Response:
    user = current.user
    if user.email_verified_at:
        return redirect(request, "/sites", flash="Your email is already confirmed.")
    if await accounts.recently_sent(db, user, accounts.VERIFY):
        return redirect(request, "/sites", kind="error",
                        flash="We just sent a link. Check your inbox and spam folder, "
                              "or try again in 2 minutes.")
    state = app_state(request)
    token = await accounts.issue_token(db, user, accounts.VERIFY)
    await db.commit()
    background.add_task(accounts.send_quietly, state.mailer,
                        accounts.verify_email(state.settings, user, token))
    return redirect(request, "/sites", flash=f"We sent a new link to {user.email}.",
                    kind="success")


# ------------------------------------------------------------------------------ reset password


@router.get("/forgot-password")
async def forgot_password_page(request: Request) -> Response:
    return render(request, "forgot_password.html", {"form": {}})


@router.post("/forgot-password", dependencies=[Depends(anon_csrf)])
async def forgot_password(
    request: Request,
    db: DB,
    background: BackgroundTasks,
    email: Annotated[str, Form(max_length=320)] = "",
) -> Response:
    """Always gives the same answer, so it cannot be used to find out who has an account."""
    clean_email = _normalise_email(email)
    if not clean_email:
        return render(request, "forgot_password.html",
                      {"form": {"email": email}, "error": "Enter a valid email address."},
                      status_code=400)
    state = app_state(request)
    keys = (f"ip:{_client_ip(request)}", f"email:{clean_email}")
    if state.reset_limiter.blocked(*keys):
        return render(request, "forgot_password.html",
                      {"form": {"email": email},
                       "error": "Too many requests. Wait an hour and try again."},
                      status_code=429)
    state.reset_limiter.failed(*keys)  # counts every request

    user = (await db.execute(select(User).where(User.email == clean_email))).scalar_one_or_none()
    if user is not None:
        token = await accounts.issue_token(db, user, accounts.RESET)
        await db.commit()
        # Sent after the response, so the reply takes the same time whether or not we send.
        background.add_task(accounts.send_quietly, state.mailer,
                            accounts.reset_email(state.settings, user, token))
    return render(request, "forgot_password.html", {"sent_to": clean_email, "form": {}})


@router.get("/reset-password")
async def reset_password_page(request: Request, db: DB, token: str = "") -> Response:
    if await accounts.find_token(db, token, accounts.RESET) is None:
        return render(request, "error.html", {"message": EXPIRED_LINK, "forgot_link": True},
                      status_code=400)
    return render(request, "reset_password.html", {"token": token})


@router.post("/reset-password", dependencies=[Depends(anon_csrf)])
async def reset_password(
    request: Request,
    db: DB,
    token: Annotated[str, Form(max_length=100)] = "",
    password: Annotated[str, Form(max_length=256)] = "",
) -> Response:
    if problem := password_problem(password):
        if await accounts.find_token(db, token, accounts.RESET) is None:
            return render(request, "error.html", {"message": EXPIRED_LINK, "forgot_link": True},
                          status_code=400)
        return render(request, "reset_password.html", {"token": token, "error": problem},
                      status_code=400)
    user = await accounts.use_token(db, token, accounts.RESET)
    if user is None:
        return render(request, "error.html", {"message": EXPIRED_LINK, "forgot_link": True},
                      status_code=400)

    user.password_hash = hash_password(password)
    user.email_verified_at = user.email_verified_at or utcnow()  # they read the mailbox
    await end_all_sessions(db, user)  # anyone logged in with the old password is logged out
    app_state(request).limiter.succeeded(f"email:{user.email}")
    await db.commit()
    # A reset link proves access to the mailbox, not the second factor: still ask for it.
    return await _start_login(request, db, user, flash="Your password was changed.")
