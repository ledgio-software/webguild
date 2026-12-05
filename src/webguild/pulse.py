"""Report scheduled jobs to WebGuild Pulse.

    from webguild.pulse import monitor

    with monitor("https://.../v1/ping/abc123"):
        run_backup()

For web apps, PulseASGI / PulseWSGI / DjangoPulseMiddleware check in every few minutes
with request and error counts (see the end of this file).

Reporting never breaks your job: network errors are retried a few times, then logged and
ignored. An exception inside the block is reported as a failure and then raised as usual.
"""

from __future__ import annotations

import logging
import threading
import time
import traceback
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import httpx

from webguild import __version__

log = logging.getLogger("webguild.pulse")

MESSAGE_LIMIT = 10_000


class Pulse:
    def __init__(self, url: str, *, timeout: float = 10, retries: int = 3,
                 backoff: float = 1.0) -> None:
        self.url = url.rstrip("/")
        self.timeout = timeout
        self.retries = retries
        self.backoff = backoff

    def _send(self, suffix: str, message: str = "") -> bool:
        url = self.url + suffix
        data = message.encode("utf-8")[-MESSAGE_LIMIT:]  # the end of the output matters most
        for attempt in range(self.retries + 1):
            try:
                r = httpx.post(url, content=data, timeout=self.timeout,
                               headers={"User-Agent": f"webguild-pulse/{__version__}",
                                        "Content-Type": "text/plain; charset=utf-8"})
                if r.status_code < 500 and r.status_code != 429:
                    if r.status_code >= 400:
                        log.warning("WebGuild Pulse refused the check-in (%s): is the URL "
                                    "right?", r.status_code)
                    return r.status_code < 400
            except httpx.HTTPError as exc:
                log.debug("check-in to Pulse failed: %s", exc)
            if attempt < self.retries:
                time.sleep(self.backoff * 2 ** attempt)
        log.warning("could not reach WebGuild Pulse after %s tries", self.retries + 1)
        return False

    def ok(self, message: str = "") -> bool:
        return self._send("", message)

    def fail(self, message: str = "") -> bool:
        return self._send("/fail", message)

    def start(self) -> bool:
        return self._send("/start")


@contextmanager
def monitor(url: str, **kwargs: float) -> Iterator[Pulse]:
    """Report the start, then success or failure (an exception) of the block."""
    pulse = Pulse(url, **kwargs)  # type: ignore[arg-type]
    pulse.start()
    try:
        yield pulse
    except BaseException as exc:
        pulse.fail("".join(traceback.format_exception(exc))
                   if isinstance(exc, Exception) else f"stopped: {type(exc).__name__}")
        raise
    pulse.ok()


# ------------------------------------------------------------------------------ web apps
#
# Middleware that proves a web app is really running (not just that a page loads): every
# few minutes it checks in with how many requests it served and how many failed (5xx).
# When too many fail, it reports a failure instead. Pair it with a heartbeat that "runs
# every 5 minutes". Each server process reports on its own; that is fine.


class AppPulse:
    """Counts requests and server errors, and reports them from a background thread."""

    def __init__(self, url: str, *, every: float = 300, error_rate: float = 0.5,
                 min_errors: int = 5, **pulse_options: float) -> None:
        self.pulse = Pulse(url, **pulse_options)  # type: ignore[arg-type]
        self.every = every
        self.error_rate = error_rate
        self.min_errors = min_errors
        self.requests = 0
        self.errors = 0
        self._lock = threading.Lock()
        self._started = False

    def record(self, status: int | None) -> None:
        """status None: the app raised an exception (counts as a server error)."""
        with self._lock:
            self.requests += 1
            if status is None or status >= 500:
                self.errors += 1
            if not self._started:  # start lazily: after any fork by the app server
                self._started = True
                threading.Thread(target=self._loop, name="webguild-pulse", daemon=True).start()

    def take(self) -> tuple[int, int]:
        with self._lock:
            counts = (self.requests, self.errors)
            self.requests = self.errors = 0
            return counts

    def report(self) -> bool:
        requests, errors = self.take()
        minutes = max(1, round(self.every / 60))
        message = (f"{requests} request{'s' if requests != 1 else ''}, {errors} server "
                   f"error{'s' if errors != 1 else ''} (5xx) in the last {minutes} minutes")
        if errors >= self.min_errors and errors >= requests * self.error_rate:
            return self.pulse.fail(message)
        return self.pulse.ok(message)

    def _loop(self) -> None:
        self.report()  # straight away, so a restart shows up at once
        while True:
            time.sleep(self.every)
            self.report()


class PulseASGI:
    """ASGI middleware (FastAPI, Starlette, Django ASGI):

        app = PulseASGI(app, "https://.../v1/ping/TOKEN")
    """

    def __init__(self, app: Any, url: str, **options: Any) -> None:
        self.app = app
        self.counter = AppPulse(url, **options)

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        status: dict[str, int] = {}

        async def watch(message: Any) -> None:
            if message["type"] == "http.response.start":
                status["code"] = message["status"]
            await send(message)

        try:
            await self.app(scope, receive, watch)
        except Exception:
            self.counter.record(None)
            raise
        self.counter.record(status.get("code"))


class PulseWSGI:
    """WSGI middleware (Flask, Django WSGI):

        app.wsgi_app = PulseWSGI(app.wsgi_app, "https://.../v1/ping/TOKEN")
    """

    def __init__(self, app: Any, url: str, **options: Any) -> None:
        self.app = app
        self.counter = AppPulse(url, **options)

    def __call__(self, environ: Any, start_response: Any) -> Any:
        status: dict[str, int] = {}

        def watch(code: str, headers: Any, exc_info: Any = None) -> Any:
            status["code"] = int(code.split(" ", 1)[0])
            return start_response(code, headers, exc_info)

        try:
            result = self.app(environ, watch)
        except Exception:
            self.counter.record(None)
            raise
        self.counter.record(status.get("code"))
        return result


class DjangoPulseMiddleware:
    """Django: add "webguild.pulse.DjangoPulseMiddleware" to MIDDLEWARE and set
    WEBGUILD_PULSE_URL in settings."""

    counter: AppPulse | None = None

    def __init__(self, get_response: Any) -> None:
        from django.conf import settings  # type: ignore[import-not-found]

        self.get_response = get_response
        if DjangoPulseMiddleware.counter is None:
            DjangoPulseMiddleware.counter = AppPulse(settings.WEBGUILD_PULSE_URL)

    def __call__(self, request: Any) -> Any:
        assert self.counter is not None
        try:
            response = self.get_response(request)
        except Exception:
            self.counter.record(None)
            raise
        self.counter.record(response.status_code)
        return response
