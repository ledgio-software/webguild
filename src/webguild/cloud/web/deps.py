"""Request dependencies: database session, current user, CSRF checks."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import TYPE_CHECKING, Annotated
from urllib.parse import urlsplit

from fastapi import Depends, HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession

from webguild.cloud.security import (
    ANON_CSRF_COOKIE,
    SESSION_COOKIE,
    CurrentUser,
    load_session,
    tokens_match,
)
from webguild.cloud.tenancy import NotFound
from webguild.scanner.guard import check_url_target

if TYPE_CHECKING:
    from webguild.cloud.web.app import AppState


class LoginRequired(Exception):
    pass


class TwoFactorRequired(Exception):
    """Staff pages need two-factor login switched on."""


def app_state(request: Request) -> AppState:
    return request.app.state.wg


async def db_session(request: Request) -> AsyncIterator[AsyncSession]:
    async with app_state(request).db.session() as session:
        yield session


DB = Annotated[AsyncSession, Depends(db_session)]


async def optional_user(request: Request, db: DB) -> CurrentUser | None:
    current = await load_session(db, request.cookies.get(SESSION_COOKIE))
    request.state.current = current
    return current


async def require_user(
    current: Annotated[CurrentUser | None, Depends(optional_user)],
) -> CurrentUser:
    if current is None:
        raise LoginRequired
    return current


async def _submitted_csrf(request: Request) -> str | None:
    header = request.headers.get("X-CSRF-Token")
    if header:
        return header
    form = await request.form()
    value = form.get("csrf_token")
    return value if isinstance(value, str) else None


async def csrf_user(
    request: Request, current: Annotated[CurrentUser, Depends(require_user)]
) -> CurrentUser:
    """For state-changing requests by a logged-in user."""
    if not tokens_match(await _submitted_csrf(request), current.csrf_token):
        raise HTTPException(status_code=403, detail="Invalid or missing CSRF token")
    return current


async def anon_csrf(request: Request) -> None:
    """For login/signup forms: double-submit cookie."""
    if not tokens_match(await _submitted_csrf(request), request.cookies.get(ANON_CSRF_COOKIE)):
        raise HTTPException(status_code=403, detail="Form expired. Reload the page and try again.")


def client_ip(request: Request) -> str:
    """The visitor's IP (uvicorn applies X-Forwarded-For only from trusted proxies)."""
    return request.client.host if request.client else "unknown"


async def target_problem(request: Request, url: str) -> str | None:
    """Why the cloud can't check this URL (private network, odd port), or None if it can."""
    if app_state(request).settings.allow_private_addresses:
        return None
    parts = urlsplit(url)
    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return "Enter a valid website address, for example https://example.com."
    return await check_url_target(parts.hostname or "", port)


async def any_csrf(
    request: Request, current: Annotated[CurrentUser | None, Depends(optional_user)]
) -> None:
    """For forms anyone can use: the session token if logged in, else the cookie token."""
    expected = current.csrf_token if current else request.cookies.get(ANON_CSRF_COOKIE)
    if not tokens_match(await _submitted_csrf(request), expected):
        raise HTTPException(status_code=403, detail="Form expired. Reload the page and try again.")


async def require_admin(
    current: Annotated[CurrentUser, Depends(require_user)],
) -> CurrentUser:
    """WebGuild staff only. Everyone else gets "not found", so the pages stay hidden."""
    if not current.user.is_admin:
        raise NotFound
    if current.user.totp_enabled_at is None:
        raise TwoFactorRequired
    return current


async def admin_csrf(
    request: Request, current: Annotated[CurrentUser, Depends(require_admin)]
) -> CurrentUser:
    if not tokens_match(await _submitted_csrf(request), current.csrf_token):
        raise HTTPException(status_code=403, detail="Invalid or missing CSRF token")
    return current


User = Annotated[CurrentUser, Depends(require_user)]
Admin = Annotated[CurrentUser, Depends(require_admin)]
CsrfAdmin = Annotated[CurrentUser, Depends(admin_csrf)]
CsrfUser = Annotated[CurrentUser, Depends(csrf_user)]
MaybeUser = Annotated[CurrentUser | None, Depends(optional_user)]
