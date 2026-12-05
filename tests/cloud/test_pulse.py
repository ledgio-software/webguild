"""Pulse heartbeats: check-in URLs, states and alerts, our-outage rule, pages, client, CLI."""

from __future__ import annotations

import asyncio
import re
import sys
from datetime import datetime, timedelta

import httpx
import pytest
from sqlalchemy import func, select
from typer.testing import CliRunner

from tests.cloud.conftest import ClientFactory, form_csrf, sign_up
from tests.conftest import FakeNetwork
from webguild import pulse as client_pulse
from webguild.cli.main import app as cli_app
from webguild.cloud import pulse
from webguild.cloud.alerts import MemoryMailer
from webguild.cloud.db import Database
from webguild.cloud.models import Alert, Heartbeat, HeartbeatPing, Organization, ServiceStatus, User
from webguild.cloud.security import hash_password
from webguild.cloud.settings import CloudSettings
from webguild.cloud.worker import Worker
from webguild.core.models import utcnow

URL_RE = re.compile(r"http://localhost:8000/v1/ping/([\w-]+)")
HOUR = 3600


def no_internet(_request: httpx.Request) -> httpx.Response:
    return httpx.Response(500)


def make_worker(db: Database, settings: CloudSettings, mailer: MemoryMailer) -> Worker:
    return Worker(db, settings, mailer, network=FakeNetwork(no_internet),
                  sleep=lambda _s: asyncio.sleep(0))


async def make_heartbeat(db: Database, *, paused: bool = False) -> str:
    async with db.session() as s:
        org = Organization(name="Acme", plan="free")
        s.add(org)
        await s.flush()
        s.add(User(org_id=org.id, email="owner@example.com", password_hash=hash_password("x"),
                   email_verified_at=utcnow()))
        hb = Heartbeat(org_id=org.id, name="Backup", token=pulse.new_token(),
                       period_seconds=HOUR, grace_seconds=HOUR, paused=paused)
        s.add(hb)
        await s.commit()
        return hb.id


async def web_up(db: Database, since: datetime, seen: datetime) -> None:
    async with db.session() as s:
        row = await s.get(ServiceStatus, pulse.WEB)
        if row is None:
            s.add(ServiceStatus(name=pulse.WEB, up_since=since, last_seen=seen))
        else:
            row.up_since, row.last_seen = since, seen
        await s.commit()


async def ping(db: Database, hb_id: str, kind: str, at: datetime, message: str = "") -> None:
    async with db.session() as s:
        hb = await s.get(Heartbeat, hb_id)
        await pulse.record_ping(s, hb, kind, message, at)
        await s.commit()


async def state(db: Database, hb_id: str) -> str:
    async with db.session() as s:
        return (await s.get(Heartbeat, hb_id)).state


async def add_heartbeat(client: httpx.AsyncClient, csrf: str, name: str = "Backup") -> httpx.Response:
    return await client.post("/heartbeats", data={
        "name": name, "period": "1 hour", "grace": "15 minutes", "csrf_token": csrf})


# ------------------------------------------------------------------------------ states


async def test_late_then_recovered(db: Database, settings: CloudSettings) -> None:
    mailer = MemoryMailer()
    worker = make_worker(db, settings, mailer)
    hb_id = await make_heartbeat(db)
    t0 = utcnow()
    await web_up(db, since=t0 - timedelta(days=1), seen=t0)

    assert await worker.run_heartbeats(t0) == 0
    assert await state(db, hb_id) == "new"  # never checked in: nothing to check

    await ping(db, hb_id, "ok", t0)
    assert await worker.run_heartbeats(t0) == 0  # new -> up: no alert
    assert await state(db, hb_id) == "up"

    on_time = t0 + timedelta(seconds=2 * HOUR - 60)
    await web_up(db, since=t0 - timedelta(days=1), seen=on_time)
    assert await worker.run_heartbeats(on_time) == 0
    assert await state(db, hb_id) == "up"

    late = t0 + timedelta(seconds=2 * HOUR + 60)
    await web_up(db, since=t0 - timedelta(days=1), seen=late)
    assert await worker.run_heartbeats(late) == 1
    assert await state(db, hb_id) == "late"
    assert [e.subject for e in mailer.outbox] == ["[WebGuild] Backup did not check in"]
    assert f"/heartbeats/{hb_id}" in mailer.outbox[0].body
    assert await worker.run_heartbeats(late + timedelta(minutes=1)) == 0  # alerted once

    await ping(db, hb_id, "ok", late + timedelta(minutes=2))
    assert await worker.run_heartbeats(late + timedelta(minutes=2)) == 1
    assert await state(db, hb_id) == "up"
    assert mailer.outbox[-1].subject == "[WebGuild] Backup is working again"


async def test_failure_report(db: Database, settings: CloudSettings) -> None:
    mailer = MemoryMailer()
    worker = make_worker(db, settings, mailer)
    hb_id = await make_heartbeat(db)
    t0 = utcnow()
    await ping(db, hb_id, "start", t0)
    await ping(db, hb_id, "fail", t0 + timedelta(seconds=90), "disk full")
    assert await worker.run_heartbeats(t0 + timedelta(seconds=90)) == 1
    assert await state(db, hb_id) == "failed"
    assert "disk full" in mailer.outbox[0].body
    async with db.session() as s:
        hb = await s.get(Heartbeat, hb_id)
        assert hb.last_duration_ms == 90_000
        assert hb.last_start_at is None

    await ping(db, hb_id, "fail", t0 + timedelta(minutes=5), "still full")
    assert await worker.run_heartbeats(t0 + timedelta(minutes=5)) == 0  # already failed


async def test_our_outage_is_not_their_outage(db: Database, settings: CloudSettings) -> None:
    mailer = MemoryMailer()
    worker = make_worker(db, settings, mailer)
    hb_id = await make_heartbeat(db)
    t0 = utcnow()
    await web_up(db, since=t0 - timedelta(days=1), seen=t0)
    await ping(db, hb_id, "ok", t0)
    await worker.run_heartbeats(t0)

    # Overdue, but our web app has not been seen for a while: it may be us. Wait.
    overdue = t0 + timedelta(seconds=2 * HOUR + 60)
    await web_up(db, since=t0 - timedelta(days=1), seen=t0 + timedelta(seconds=HOUR))
    assert await worker.run_heartbeats(overdue) == 0
    assert await state(db, hb_id) == "up"

    # We came back after the check-in was due: give the job a full grace period.
    back = overdue + timedelta(minutes=5)
    await web_up(db, since=back, seen=back)
    assert await worker.run_heartbeats(back) == 0
    almost = back + timedelta(seconds=HOUR - 60)
    await web_up(db, since=back, seen=almost)
    assert await worker.run_heartbeats(almost) == 0

    after = back + timedelta(seconds=HOUR + 60)
    await web_up(db, since=back, seen=after)
    assert await worker.run_heartbeats(after) == 1
    assert await state(db, hb_id) == "late"


async def test_paused_heartbeats_are_not_checked(db: Database, settings: CloudSettings) -> None:
    mailer = MemoryMailer()
    worker = make_worker(db, settings, mailer)
    hb_id = await make_heartbeat(db, paused=True)
    t0 = utcnow()
    await ping(db, hb_id, "fail", t0, "boom")
    assert await worker.run_heartbeats(t0) == 0
    assert mailer.outbox == []


async def test_old_check_ins_are_pruned(db: Database) -> None:
    hb_id = await make_heartbeat(db)
    t0 = utcnow()
    for i in range(pulse.KEEP_PINGS + 20):
        await ping(db, hb_id, "ok", t0 + timedelta(seconds=i))
    async with db.session() as s:
        count = (await s.execute(select(func.count()).select_from(HeartbeatPing))).scalar_one()
    assert count == pulse.KEEP_PINGS


async def test_mark_alive_starts_again_after_a_gap(db: Database) -> None:
    t0 = utcnow()
    async with db.session() as s:
        await pulse.mark_alive(s, pulse.WEB, t0)
        await pulse.mark_alive(s, pulse.WEB, t0 + timedelta(seconds=30))
        row = await s.get(ServiceStatus, pulse.WEB)
        assert row.up_since == t0
        await pulse.mark_alive(s, pulse.WEB, t0 + timedelta(minutes=10))
        await s.refresh(row)
        assert row.up_since == t0 + timedelta(minutes=10)


# ------------------------------------------------------------------------------ web


async def test_check_in_urls(app_client: ClientFactory, db: Database,
                             settings: CloudSettings) -> None:
    client = app_client()
    csrf = await sign_up(client, "ama@example.com")
    r = await add_heartbeat(client, csrf)
    assert r.status_code == 303, r.text
    page = await client.get(r.headers["location"])
    token = URL_RE.search(page.text).group(1)
    assert "webguild pulse run" in page.text

    anon = app_client()
    r = await anon.get(f"/v1/ping/{token}")
    assert (r.status_code, r.text) == (200, "OK\n")
    assert (await anon.head(f"/v1/ping/{token}")).status_code == 200
    assert (await anon.post(f"/v1/ping/{token}/start")).status_code == 200
    r = await anon.post(f"/v1/ping/{token}/fail", content=b"backup failed: disk full")
    assert r.status_code == 200
    assert (await anon.get("/v1/ping/not-a-real-token")).status_code == 404
    assert (await anon.get(f"/v1/ping/{token}/sideways")).status_code == 404

    async with db.session() as s:
        hb = (await s.execute(select(Heartbeat))).scalar_one()
        assert hb.pings == 4 and hb.last_ping_kind == "fail"
    mailer = MemoryMailer()
    await make_worker(db, settings, mailer).run_heartbeats(utcnow())
    assert "disk full" in mailer.outbox[0].body

    detail = await client.get(f"/heartbeats/{hb.id}")
    assert "backup failed: disk full" in detail.text
    assert "Failed" in detail.text

    # A new URL replaces the old one.
    r = await client.post(f"/heartbeats/{hb.id}/new-url", data={"csrf_token": csrf})
    assert r.status_code == 303
    assert (await anon.get(f"/v1/ping/{token}")).status_code == 404


async def test_too_many_check_ins(app_client: ClientFactory) -> None:
    client = app_client()
    csrf = await sign_up(client, "ama@example.com")
    page = await client.get((await add_heartbeat(client, csrf)).headers["location"])
    token = URL_RE.search(page.text).group(1)
    codes = [(await client.get(f"/v1/ping/{token}")).status_code for _ in range(61)]
    assert codes[:60] == [200] * 60
    assert codes[60] == 429


async def test_pages_edit_pause_delete_and_limits(app_client: ClientFactory, db: Database) -> None:
    client = app_client()
    csrf = await sign_up(client, "ama@example.com")
    for i in range(3):
        assert (await add_heartbeat(client, csrf, f"Job {i}")).status_code == 303
    r = await add_heartbeat(client, csrf, "One too many")
    assert r.status_code == 400
    assert "includes 3 heartbeats" in r.text

    listing = await client.get("/heartbeats")
    assert "Job 0" in listing.text and "Waiting for first check-in" in listing.text
    async with db.session() as s:
        hb_id = (await s.execute(select(Heartbeat.id).where(Heartbeat.name == "Job 0"))) \
            .scalar_one()

    r = await client.post(f"/heartbeats/{hb_id}/edit", data={
        "name": "Nightly backup", "period": "1 day", "grace": "1 hour", "csrf_token": csrf})
    assert r.status_code == 303
    r = await client.post(f"/heartbeats/{hb_id}/edit", data={
        "name": "x", "period": "3 days", "grace": "1 hour", "csrf_token": csrf})
    assert "choose a schedule" in (await client.get(r.headers["location"])).text
    assert (await client.post(f"/heartbeats/{hb_id}/pause", data={"csrf_token": csrf})) \
        .status_code == 303
    async with db.session() as s:
        hb = await s.get(Heartbeat, hb_id)
        assert (hb.name, hb.period_seconds, hb.paused) == ("Nightly backup", 86400, True)

    # Another organisation sees nothing.
    other = app_client()
    other_csrf = await sign_up(other, "kofi@example.com", "Other")
    assert (await other.get(f"/heartbeats/{hb_id}")).status_code == 404
    r = await other.post(f"/heartbeats/{hb_id}/delete", data={"csrf_token": other_csrf})
    assert r.status_code == 404

    export = (await client.get("/account/export")).json()
    assert {h["name"] for h in export["heartbeats"]} == {"Nightly backup", "Job 1", "Job 2"}
    async with db.session() as s:
        token = (await s.get(Heartbeat, hb_id)).token
    assert token not in str(export)

    r = await client.post(f"/heartbeats/{hb_id}/delete", data={"csrf_token": csrf})
    assert r.status_code == 303
    async with db.session() as s:
        assert await s.get(Heartbeat, hb_id) is None
    assert await form_csrf(client, "/heartbeats")


async def test_adding_needs_a_confirmed_email(app_client: ClientFactory) -> None:
    client = app_client()
    csrf = await sign_up(client, "ama@example.com", confirm=False)
    r = await add_heartbeat(client, csrf)
    assert r.status_code == 400
    assert "Confirm your email" in r.text


async def test_alerts_link_to_the_heartbeat(db: Database, settings: CloudSettings) -> None:
    hb_id = await make_heartbeat(db)
    await ping(db, hb_id, "fail", utcnow())
    await make_worker(db, settings, MemoryMailer()).run_heartbeats(utcnow())
    async with db.session() as s:
        alert = (await s.execute(select(Alert))).scalar_one()
    assert (alert.heartbeat_id, alert.site_id, alert.kind) == (hb_id, None, "failed")


# ------------------------------------------------------------------------------ client


class Recorder:
    def __init__(self, fail_times: int = 0) -> None:
        self.calls: list[tuple[str, str]] = []
        self.fail_times = fail_times

    def __call__(self, url: str, *, content: bytes, **_kw: object) -> httpx.Response:
        if self.fail_times:
            self.fail_times -= 1
            raise httpx.ConnectError("no route")
        self.calls.append((url, content.decode()))
        return httpx.Response(200, text="OK\n")


@pytest.fixture
def recorder(monkeypatch: pytest.MonkeyPatch) -> Recorder:
    rec = Recorder()
    monkeypatch.setattr(client_pulse.httpx, "post", rec)
    monkeypatch.setattr(client_pulse.time, "sleep", lambda _s: None)
    return rec


URL = "https://webguild.example.com/v1/ping/abc"


def test_monitor_reports_start_and_success(recorder: Recorder) -> None:
    with client_pulse.monitor(URL):
        pass
    assert [u for u, _ in recorder.calls] == [f"{URL}/start", URL]


def test_monitor_reports_an_exception(recorder: Recorder) -> None:
    with pytest.raises(ValueError, match="bad data"), client_pulse.monitor(URL):
        raise ValueError("bad data")
    url, message = recorder.calls[-1]
    assert url == f"{URL}/fail"
    assert "ValueError: bad data" in message


def test_network_errors_are_retried_not_raised(recorder: Recorder) -> None:
    recorder.fail_times = 2
    assert client_pulse.Pulse(URL).ok() is True
    recorder.fail_times = 10
    assert client_pulse.Pulse(URL, retries=2).ok() is False


def test_cli_run_reports_exit_code_and_output(recorder: Recorder) -> None:
    result = CliRunner().invoke(cli_app, [
        "pulse", "run", URL, "--", sys.executable, "-c",
        "print('copied 3 files'); raise SystemExit(3)"])
    assert result.exit_code == 3
    url, message = recorder.calls[-1]
    assert url == f"{URL}/fail"
    assert "exit code 3" in message and "copied 3 files" in message

    result = CliRunner().invoke(cli_app, ["pulse", "run", URL, "--", sys.executable, "-c",
                                          "print('ok')"])
    assert result.exit_code == 0
    assert recorder.calls[-1][0] == URL


def test_cli_ping(recorder: Recorder) -> None:
    result = CliRunner().invoke(cli_app, ["pulse", "ping", URL, "--fail", "-m", "nope"])
    assert result.exit_code == 0
    assert recorder.calls[-1] == (f"{URL}/fail", "nope")


# ------------------------------------------------------------------------------ app middleware


def test_app_pulse_reports_counts_and_failures(recorder: Recorder) -> None:
    counter = client_pulse.AppPulse(URL, every=300, min_errors=5)
    counter._started = True  # no background thread in tests
    for code in [200] * 8 + [500, 502]:
        counter.record(code)
    assert counter.report() is True
    assert recorder.calls[-1] == (URL, "10 requests, 2 server errors (5xx) in the last "
                                       "5 minutes")
    for _ in range(6):
        counter.record(None)  # exceptions count as server errors
    counter.record(200)
    counter.report()
    assert recorder.calls[-1][0] == f"{URL}/fail"
    counter.report()  # nothing since: still a check-in, so the app counts as alive
    assert recorder.calls[-1] == (URL, "0 requests, 0 server errors (5xx) in the last "
                                       "5 minutes")


async def test_asgi_middleware_counts_responses(recorder: Recorder) -> None:
    async def app(scope, receive, send):  # type: ignore[no-untyped-def]
        status = 500 if scope["path"] == "/broken" else 200
        await send({"type": "http.response.start", "status": status, "headers": []})
        await send({"type": "http.response.body", "body": b"x"})

    wrapped = client_pulse.PulseASGI(app, URL)
    wrapped.counter._started = True
    transport = httpx.ASGITransport(app=wrapped)
    async with httpx.AsyncClient(transport=transport, base_url="http://app") as c:
        await c.get("/")
        await c.get("/broken")
    assert (wrapped.counter.requests, wrapped.counter.errors) == (2, 1)


def test_wsgi_middleware_counts_responses(recorder: Recorder) -> None:
    def app(environ, start_response):  # type: ignore[no-untyped-def]
        if environ["PATH_INFO"] == "/crash":
            raise RuntimeError("boom")
        start_response("404 Not Found", [])
        return [b"nope"]

    wrapped = client_pulse.PulseWSGI(app, URL)
    wrapped.counter._started = True
    assert wrapped({"PATH_INFO": "/"}, lambda *_a: None) == [b"nope"]
    with pytest.raises(RuntimeError):
        wrapped({"PATH_INFO": "/crash"}, lambda *_a: None)
    assert (wrapped.counter.requests, wrapped.counter.errors) == (2, 1)
