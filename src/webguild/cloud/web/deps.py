"""Request dependencies: database session, current user, CSRF checks."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import TYPE_CHECKING, Annotated

from fastapi import Depends, HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession

from webguild.cloud.security import (
    ANON_CSRF_COOKIE,
    SESSION_COOKIE,
    CurrentUser,
    load_session,
    tokens_match,
)

if TYPE_CHECKING:
    from webguild.cloud.web.app import AppState


class LoginRequired(Exception):
    pass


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


User = Annotated[CurrentUser, Depends(require_user)]
CsrfUser = Annotated[CurrentUser, Depends(csrf_user)]
MaybeUser = Annotated[CurrentUser | None, Depends(optional_user)]
