"""Sign up, log in, log out."""

from __future__ import annotations

from typing import Annotated

from email_validator import EmailNotValidError, validate_email
from fastapi import APIRouter, Depends, Form, Request, Response
from sqlalchemy import select

from webguild.cloud.models import Organization, User
from webguild.cloud.security import (
    SESSION_COOKIE,
    create_session,
    end_session,
    hash_password,
    password_problem,
    verify_password,
)
from webguild.cloud.web.deps import DB, CsrfUser, MaybeUser, anon_csrf, app_state
from webguild.cloud.web.render import redirect, render

router = APIRouter()


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _login_response(request: Request, token: str) -> Response:
    settings = app_state(request).settings
    response = redirect(request, "/sites")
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
    return redirect(request, "/sites" if current else "/login")


@router.get("/signup")
async def signup_page(request: Request, current: MaybeUser) -> Response:
    if current:
        return redirect(request, "/sites")
    return render(request, "signup.html", {"form": {}})


@router.post("/signup", dependencies=[Depends(anon_csrf)])
async def signup(
    request: Request,
    db: DB,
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
    token = await create_session(db, user, app_state(request).settings.session_days)
    return _login_response(request, token)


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
    token = await create_session(db, user, app_state(request).settings.session_days)
    return _login_response(request, token)


@router.post("/logout")
async def logout(request: Request, db: DB, current: CsrfUser) -> Response:
    await end_session(db, request.cookies.get(SESSION_COOKIE))
    response = redirect(request, "/login")
    response.delete_cookie(SESSION_COOKIE)
    return response
