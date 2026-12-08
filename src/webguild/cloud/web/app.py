"""FastAPI application factory."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import secrets
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path

from fastapi import FastAPI, Request, Response
from fastapi.exception_handlers import (
    http_exception_handler,
    request_validation_exception_handler,
)
from fastapi.exceptions import RequestValidationError
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from webguild.cloud import pulse, security_events
from webguild.cloud.alerts import Mailer, make_mailer
from webguild.cloud.db import Database
from webguild.cloud.security import LoginLimiter
from webguild.cloud.settings import CloudSettings, get_settings
from webguild.cloud.tenancy import NotFound
from webguild.cloud.twofactor import check_key
from webguild.cloud.web.bodylimit import BodyLimit
from webguild.cloud.web.deps import LoginRequired, TwoFactorRequired, client_ip
from webguild.cloud.web.render import redirect, render
from webguild.cloud.web.routes_devapi import ApiError, error_response
from webguild.core.models import utcnow
from webguild.scanner.network import Network

log = logging.getLogger("webguild.web")
STATIC_DIR = Path(__file__).parent / "static"
API_BODY_LIMIT = 12_000_000  # the developer API's largest request (lock files)


@dataclass
class AppState:
    settings: CloudSettings
    db: Database
    network: Network
    mailer: Mailer
    limiter: LoginLimiter
    reset_limiter: LoginLimiter  # counts password-reset requests, not failures
    public_scan_limiter: LoginLimiter  # counts public scans per IP
    api_limiters: dict[str, LoginLimiter] = field(default_factory=dict)  # see routes_api
    # Link checks: url -> (expires at, monotonic seconds; threat types). See routes_protect.
    url_cache: dict[str, tuple[float, list[str]]] = field(default_factory=dict)


def content_security_policy(nonce: str) -> str:
    return "; ".join([
        "default-src 'self'",
        f"script-src 'nonce-{nonce}' 'strict-dynamic'",
        "style-src 'self'",
        "img-src 'self' data:",
        "connect-src 'self'",
        "form-action 'self'",
        "frame-ancestors 'none'",
        "base-uri 'none'",
        "object-src 'none'",
    ])


async def _keep_alive(db: Database) -> None:
    """Record that the web app is up, so Pulse never blames a job for our own outage."""
    while True:
        try:
            async with db.session() as s:
                await pulse.mark_alive(s, pulse.WEB, utcnow())
        except Exception:
            log.exception("recording that the web app is up failed")
        await asyncio.sleep(pulse.ALIVE_EVERY.total_seconds())


def create_app(
    settings: CloudSettings | None = None,
    *,
    db: Database | None = None,
    network: Network | None = None,
    mailer: Mailer | None = None,
) -> FastAPI:
    settings = settings or get_settings()
    check_key(settings)  # production must have WEBGUILD_SECRET_KEY
    state = AppState(
        settings=settings,
        db=db or Database(settings.database_url),
        network=network or Network(settings.scanner_config()),
        mailer=mailer or make_mailer(settings),
        limiter=LoginLimiter(settings.login_max_failures, settings.login_window_minutes * 60),
        reset_limiter=LoginLimiter(5, 60 * 60),
        public_scan_limiter=LoginLimiter(settings.public_scans_per_hour, 60 * 60),
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        if settings.auto_migrate:
            await state.db.migrate()
        alive = asyncio.create_task(_keep_alive(state.db))
        yield
        alive.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await alive
        await state.network.aclose()
        await state.db.dispose()

    app = FastAPI(title="WebGuild", lifespan=lifespan, docs_url=None, redoc_url=None,
                  openapi_url=None)
    app.state.wg = state
    app.add_middleware(BodyLimit, prefix="/v1/", limit=API_BODY_LIMIT)
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    @app.middleware("http")
    async def security_headers(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        nonce = secrets.token_urlsafe(16)
        request.state.csp_nonce = nonce
        response = await call_next(request)
        h = response.headers
        h["Content-Security-Policy"] = content_security_policy(nonce)
        h["X-Content-Type-Options"] = "nosniff"
        h["X-Frame-Options"] = "DENY"
        h["Referrer-Policy"] = "strict-origin-when-cross-origin"
        h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()"
        h["Cross-Origin-Opener-Policy"] = "same-origin"
        if settings.secure_cookies:
            h["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if not request.url.path.startswith("/static/"):
            h["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(LoginRequired)
    async def _login_required(request: Request, _exc: LoginRequired) -> Response:
        target = "/login"
        if request.headers.get("HX-Request"):
            return Response(status_code=200, headers={"HX-Redirect": target})
        return RedirectResponse(target, status_code=303)

    @app.exception_handler(TwoFactorRequired)
    async def _two_factor_required(request: Request, _exc: TwoFactorRequired) -> Response:
        return redirect(request, "/account", kind="error",
                        flash="Staff accounts need two-factor login. Turn it on below, "
                              "then open the admin pages again.")

    @app.exception_handler(ApiError)
    async def _api_error(_request: Request, exc: ApiError) -> Response:
        return error_response(exc)

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(request: Request, exc: StarletteHTTPException) -> Response:
        if request.url.path.startswith("/v1/"):  # the developer API's error shape
            code = {404: "not_found", 405: "method_not_allowed",
                    413: "too_large"}.get(exc.status_code, "error")
            return error_response(ApiError(exc.status_code, code, str(exc.detail),
                                           dict(exc.headers or {})))
        return await http_exception_handler(request, exc)

    @app.exception_handler(RequestValidationError)
    async def _invalid(request: Request, exc: RequestValidationError) -> Response:
        if request.url.path.startswith("/v1/"):  # the developer API's error shape
            problems = [f"{'.'.join(str(p) for p in e.get('loc', [])[1:])}: {e.get('msg')}"
                        for e in exc.errors()]
            return error_response(ApiError(
                422, "invalid_request", "; ".join(problems) or "The request is not valid."))
        return await request_validation_exception_handler(request, exc)

    @app.exception_handler(NotFound)
    async def _not_found(request: Request, _exc: NotFound) -> Response:
        # A logged-in user reaching one of these asked for a resource that isn't theirs (or
        # is gone). One is a stale link; a burst from one source is id enumeration (IDOR).
        current = getattr(request.state, "current", None)
        if current is not None:
            try:
                async with state.db.session() as s:
                    security_events.record(
                        s, state.settings, kind=security_events.CROSS_TENANT,
                        ip=client_ip(request), org_id=current.org.id,
                        path=request.url.path, method=request.method)
                    await s.commit()
            except Exception:  # telemetry must never break the 404 itself
                log.exception("could not record a cross-tenant probe")
        return render(request, "error.html", {"message": "Not found."}, status_code=404)

    @app.get("/healthz", include_in_schema=False)
    async def healthz() -> dict[str, bool]:
        return {"ok": True}

    from webguild.cloud.web import (
        routes_account,
        routes_admin,
        routes_api,
        routes_auth,
        routes_billing,
        routes_canary,
        routes_channels,
        routes_devapi,
        routes_developers,
        routes_heartbeats,
        routes_protect,
        routes_public,
        routes_reports,
        routes_sites,
        routes_systems,
        routes_team,
    )

    app.include_router(routes_auth.router)
    app.include_router(routes_account.router)
    app.include_router(routes_team.router)
    app.include_router(routes_sites.router)
    app.include_router(routes_heartbeats.router)
    app.include_router(routes_systems.router)
    app.include_router(routes_systems.downloads)
    app.include_router(routes_channels.router)
    app.include_router(routes_billing.router)
    app.include_router(routes_reports.router)
    app.include_router(routes_api.router)
    app.include_router(routes_developers.router)
    app.include_router(routes_devapi.router)
    app.include_router(routes_protect.router)
    app.include_router(routes_public.router)
    app.include_router(routes_admin.router)
    app.include_router(routes_canary.router)
    return app
