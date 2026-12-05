"""Template rendering, flash messages and redirects."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote

from fastapi import Request, Response
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates

from webguild.cloud import agents, pulse
from webguild.cloud.plans import get_plan
from webguild.cloud.security import ANON_CSRF_COOKIE, new_token
from webguild.cloud.timefmt import format_duration
from webguild.core.models import utcnow

TEMPLATES_DIR = Path(__file__).parent / "templates"
FLASH_COOKIE = "wg_flash"

templates = Jinja2Templates(directory=TEMPLATES_DIR)


def ago(value: datetime | None) -> str:
    if value is None:
        return "never"
    delta = utcnow() - value
    if delta.total_seconds() < 0:
        return f"in {format_duration(-delta)}"
    if delta.total_seconds() < 60:
        return "just now"
    return f"{format_duration(delta)} ago"


def when(value: datetime | None) -> str:
    return value.strftime("%Y-%m-%d %H:%M UTC") if value else "—"


templates.env.filters["ago"] = ago
templates.env.filters["when"] = when
templates.env.filters["pulse_label"] = pulse.label
templates.env.filters["size"] = agents.size


def _secure(request: Request) -> bool:
    return bool(request.app.state.wg.settings.secure_cookies)


def render(
    request: Request, name: str, context: dict[str, Any] | None = None, *, status_code: int = 200
) -> Response:
    current = getattr(request.state, "current", None)
    ctx: dict[str, Any] = {
        "current": current,
        "plan": get_plan(current.org.plan) if current else None,
        "csrf": current.csrf_token if current else None,
    }
    anon_token = None
    if current is None:
        anon_token = request.cookies.get(ANON_CSRF_COOKIE) or new_token()
        ctx["csrf"] = anon_token

    flash = request.cookies.get(FLASH_COOKIE)
    if flash:
        kind, _, message = unquote(flash).partition("|")
        ctx["flash"], ctx["flash_kind"] = message, kind

    ctx.update(context or {})
    response = templates.TemplateResponse(request, name, ctx, status_code=status_code)
    if anon_token and request.cookies.get(ANON_CSRF_COOKIE) != anon_token:
        response.set_cookie(ANON_CSRF_COOKIE, anon_token, httponly=True, samesite="lax",
                            secure=_secure(request), max_age=60 * 60 * 12)
    if flash:
        response.delete_cookie(FLASH_COOKIE)
    return response


def set_flash(response: Response, message: str, kind: str = "info") -> None:
    response.set_cookie(FLASH_COOKIE, quote(f"{kind}|{message}"[:400]), httponly=True,
                        samesite="lax", max_age=60)


def redirect(
    request: Request, url: str, *, flash: str | None = None, kind: str = "info"
) -> Response:
    """303 redirect, or an HX-Redirect for HTMX requests."""
    if request.headers.get("HX-Request"):
        response: Response = Response(status_code=200, headers={"HX-Redirect": url})
    else:
        response = RedirectResponse(url, status_code=303)
    if flash:
        set_flash(response, flash, kind)
    return response
