"""Systems (the WebGuild Agent): enrolment, reports, problems, offline alerts, pages, agent."""

from __future__ import annotations

import asyncio
import re
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
from sqlalchemy import select
from typer.testing import CliRunner

from tests.cloud.conftest import ClientFactory, sign_up
from tests.conftest import FakeNetwork
from webguild.agent import collect as agent_collect
from webguild.agent import service
from webguild.agent import state as agent_state
from webguild.agent.client import Revoked, send_report
from webguild.agent.runner import run
from webguild.cloud import agents, pulse
from webguild.cloud.alerts import MemoryMailer
from webguild.cloud.db import Database
from webguild.cloud.models import Agent, Organization, ServiceStatus, User
from webguild.cloud.security import hash_password, token_hash
from webguild.cloud.settings import CloudSettings
from webguild.cloud.worker import Worker
from webguild.core.agent_report import AgentConfig, Disk, LocalUrl, Report, Service, WindowsInfo
from webguild.core.models import utcnow

CODE_RE = re.compile(r'class="enroll-code">([A-Z0-9-]+)<')
BOOT = datetime(2026, 12, 1, 8, 0, tzinfo=UTC)


def report(**changes: object) -> Report:
    base = Report(agent_version="0.1.0", hostname="web-1", os="linux",
                  os_version="Ubuntu 24.04", boot_time=BOOT, cpu_percent=12, memory_percent=40,
                  disks=[Disk(mount="/", total_bytes=100 * 2**30, used_bytes=50 * 2**30,
                              percent=50)])
    return base.model_copy(update=changes)


def make_worker(db: Database, settings: CloudSettings, mailer: MemoryMailer) -> Worker:
    return Worker(db, settings, mailer,
                  network=FakeNetwork(lambda _r: httpx.Response(500)),
                  sleep=lambda _s: asyncio.sleep(0))


async def make_agent(db: Database, **fields: object) -> str:
    async with db.session() as s:
        org = Organization(name="Acme", plan="free")
        s.add(org)
        await s.flush()
        s.add(User(org_id=org.id, email="owner@example.com", password_hash=hash_password("x"),
                   email_verified_at=utcnow()))
        agent = Agent(org_id=org.id, name="Office server", token_hash=token_hash("t"),
                      enrolled_at=utcnow(), **fields)
        s.add(agent)
        await s.commit()
        return agent.id


async def web_up(db: Database, since: datetime, seen: datetime) -> None:
    async with db.session() as s:
        row = await s.get(ServiceStatus, pulse.WEB)
        if row is None:
            s.add(ServiceStatus(name=pulse.WEB, up_since=since, last_seen=seen))
        else:
            row.up_since, row.last_seen = since, seen
        await s.commit()


async def send(db: Database, agent_id: str, r: Report, at: datetime) -> None:
    async with db.session() as s:
        agents.record_report(await s.get(Agent, agent_id), r, at)
        await s.commit()


async def get(db: Database, agent_id: str) -> Agent:
    async with db.session() as s:
        return await s.get(Agent, agent_id)


# ------------------------------------------------------------------------------ problems


def test_problems_from_a_report() -> None:
    agent = Agent(name="x", disk_percent=90, watch_services=["nginx", "mysql", "redis"],
                  local_url="http://localhost:8080/health")
    agent.report = report(
        disks=[Disk(mount="/", total_bytes=100, used_bytes=95, percent=95),
               Disk(mount="/data", total_bytes=100, used_bytes=10, percent=10)],
        services=[Service(name="nginx", running=True), Service(name="mysql", running=False),
                  Service(name="redis", running=None), Service(name="old", running=False)],
        local_url=LocalUrl(url="http://localhost:8080/health", ok=False, status=502),
        windows=WindowsInfo(defender_on=False, updates_pending=3),
    ).model_dump(mode="json")
    found = agents.problems(agent)
    assert set(found) == {"disk:/", "service:mysql", "service:redis", "local_url", "defender",
                          "updates"}
    assert found["service:mysql"].severity == "high"
    assert "502" in found["local_url"].text
    assert "3 Windows updates are waiting" in found["updates"].text


def test_codes_are_readable_and_forgiving() -> None:
    code = agents.new_code()
    assert re.fullmatch(r"[A-Z2-9]{4}-[A-Z2-9]{4}", code)
    assert agents.normalise_code(code.lower().replace("-", " ")) == code


# ------------------------------------------------------------------------------ worker


async def test_problems_offline_and_back(db: Database, settings: CloudSettings) -> None:
    mailer = MemoryMailer()
    worker = make_worker(db, settings, mailer)
    agent_id = await make_agent(db, watch_services=["nginx"])
    t0 = utcnow()
    await web_up(db, since=t0 - timedelta(days=1), seen=t0)

    await send(db, agent_id, report(services=[Service(name="nginx", running=True)]), t0)
    assert await worker.run_agents(t0) == 0  # first report, all fine: no alert
    assert (await get(db, agent_id)).state == "online"

    # A watched service stops and the disk fills up: one email with both.
    t1 = t0 + timedelta(minutes=1)
    await send(db, agent_id, report(
        services=[Service(name="nginx", running=False)],
        disks=[Disk(mount="/", total_bytes=100, used_bytes=97, percent=97)]), t1)
    assert await worker.run_agents(t1) == 1
    assert mailer.outbox[-1].subject == "[WebGuild] Office server: 2 new problems"
    assert "nginx is not running" in mailer.outbox[-1].body
    assert set((await get(db, agent_id)).issues) == {"service:nginx", "disk:/"}

    # The same problems again: no new email.
    t2 = t1 + timedelta(minutes=1)
    await send(db, agent_id, report(
        services=[Service(name="nginx", running=False)],
        disks=[Disk(mount="/", total_bytes=100, used_bytes=97, percent=97)]), t2)
    assert await worker.run_agents(t2) == 0

    # The machine goes quiet.
    t3 = t2 + agents.OFFLINE_AFTER + timedelta(seconds=10)
    await web_up(db, since=t0 - timedelta(days=1), seen=t3)
    assert await worker.run_agents(t3) == 1
    assert mailer.outbox[-1].subject == "[WebGuild] Office server stopped reporting"
    assert await worker.run_agents(t3 + timedelta(minutes=1)) == 0  # alerted once

    # It comes back after a restart, with the problems fixed.
    t4 = t3 + timedelta(minutes=10)
    await send(db, agent_id, report(boot_time=t4 - timedelta(minutes=2),
                                    services=[Service(name="nginx", running=True)]), t4)
    assert await worker.run_agents(t4) == 1
    email = mailer.outbox[-1]
    assert "is reporting again" in email.body
    assert "restarted" in email.body
    assert "Fixed: nginx is not running." in email.body
    agent = await get(db, agent_id)
    assert (agent.state, agent.issues) == ("online", {})


async def test_our_outage_does_not_make_systems_offline(
    db: Database, settings: CloudSettings
) -> None:
    mailer = MemoryMailer()
    worker = make_worker(db, settings, mailer)
    agent_id = await make_agent(db)
    t0 = utcnow()
    await web_up(db, since=t0 - timedelta(days=1), seen=t0)
    await send(db, agent_id, report(), t0)
    await worker.run_agents(t0)

    later = t0 + timedelta(minutes=10)
    await web_up(db, since=t0 - timedelta(days=1), seen=t0 + timedelta(seconds=30))
    assert await worker.run_agents(later) == 0  # our web app is not being seen: hold
    back = later + timedelta(seconds=30)
    await web_up(db, since=back, seen=back)
    assert await worker.run_agents(back) == 0  # we just came back: give agents time
    assert (await get(db, agent_id)).state == "online"

    after = back + agents.OFFLINE_AFTER + timedelta(seconds=10)
    await web_up(db, since=back, seen=after)
    assert await worker.run_agents(after) == 1
    assert (await get(db, agent_id)).state == "offline"


# ------------------------------------------------------------------------------ web + API


async def test_enrol_report_and_settings(app_client: ClientFactory, db: Database,
                                         settings: CloudSettings) -> None:
    client = app_client()
    csrf = await sign_up(client, "ama@example.com")
    r = await client.post("/systems", data={"name": "Office server", "csrf_token": csrf})
    assert r.status_code == 200, r.text
    code = CODE_RE.search(r.text).group(1)
    assert "webguild-agent enroll" in r.text

    agent_api = app_client()
    enrol = {"code": code.lower(), "hostname": "web-1", "os": "linux",
             "os_version": "Ubuntu 24.04", "agent_version": "0.1.0"}
    r = await agent_api.post("/v1/agent/enroll", json=enrol)
    assert r.status_code == 200, r.text
    token = r.json()["token"]
    assert r.json()["name"] == "Office server"
    r = await agent_api.post("/v1/agent/enroll", json=enrol)
    assert r.status_code == 404  # the code works once

    async with db.session() as s:
        agent = (await s.execute(select(Agent))).scalar_one()
    r = await client.post(f"/systems/{agent.id}/settings", data={
        "name": "Office server", "services": "nginx\nmysql", "local_url": "",
        "disk_percent": "85", "csrf_token": csrf})
    assert r.status_code == 303

    auth = {"Authorization": f"Bearer {token}"}
    body = report(services=[Service(name="nginx", running=True),
                            Service(name="mysql", running=False)]).model_dump_json()
    r = await agent_api.post("/v1/agent/report", content=body, headers=auth)
    assert r.status_code == 200, r.text
    assert r.json()["config"] == {"interval_seconds": 60, "services": ["nginx", "mysql"],
                                  "local_url": None, "disk_percent": 85,
                                  "watch_folder": None, "files_baseline": 0}
    assert (await agent_api.post("/v1/agent/report", content=body,
                                 headers={"Authorization": "Bearer wrong"})).status_code == 401
    assert (await agent_api.post("/v1/agent/report", content=b"{}", headers=auth)) \
        .status_code == 400
    assert (await agent_api.post("/v1/agent/report", content=b"x" * 70_000, headers=auth)) \
        .status_code == 413

    mailer = MemoryMailer()
    await make_worker(db, settings, mailer).run_agents(utcnow())
    assert "mysql is not running" in mailer.outbox[0].subject
    page = await client.get(f"/systems/{agent.id}")
    assert "mysql is not running" in page.text
    assert "Ubuntu 24.04" in page.text
    listing = await client.get("/systems")
    assert "Problems" in listing.text

    r = await client.post(f"/systems/{agent.id}/settings", data={
        "name": "x", "services": "", "local_url": "ftp://nope", "disk_percent": "85",
        "csrf_token": csrf})
    assert "must start with http" in (await client.get(r.headers["location"])).text

    # Another organisation can't see or remove it.
    other = app_client()
    other_csrf = await sign_up(other, "kofi@example.com", "Other")
    assert (await other.get(f"/systems/{agent.id}")).status_code == 404
    assert (await other.post(f"/systems/{agent.id}/delete",
                             data={"csrf_token": other_csrf})).status_code == 404

    # Removing it revokes the agent.
    r = await client.post(f"/systems/{agent.id}/delete", data={"csrf_token": csrf})
    assert r.status_code == 303
    assert (await agent_api.post("/v1/agent/report", content=body, headers=auth)) \
        .status_code == 401


async def test_wrong_codes_are_limited(app_client: ClientFactory) -> None:
    client = app_client()
    enrol = {"code": "AAAA-AAAA", "hostname": "h", "os": "linux"}
    codes = [(await client.post("/v1/agent/enroll", json=enrol)).status_code
             for _ in range(11)]
    assert codes == [404] * 10 + [429]


async def test_expired_codes_fail(app_client: ClientFactory, db: Database) -> None:
    client = app_client()
    csrf = await sign_up(client, "ama@example.com")
    code = CODE_RE.search((await client.post(
        "/systems", data={"name": "Box", "csrf_token": csrf})).text).group(1)
    async with db.session() as s:
        agent = (await s.execute(select(Agent))).scalar_one()
        agent.enroll_expires_at = utcnow() - timedelta(seconds=1)
        await s.commit()
    r = await app_client().post("/v1/agent/enroll",
                                json={"code": code, "hostname": "h", "os": "linux"})
    assert r.status_code == 404


async def test_plan_limit(app_client: ClientFactory) -> None:
    client = app_client()
    csrf = await sign_up(client, "ama@example.com")
    assert (await client.post("/systems", data={"name": "One", "csrf_token": csrf})) \
        .status_code == 200
    r = await client.post("/systems", data={"name": "Two", "csrf_token": csrf})
    assert r.status_code == 400
    assert "includes 1 system." in r.text


async def test_export_includes_systems_without_secrets(app_client: ClientFactory,
                                                       db: Database) -> None:
    client = app_client()
    csrf = await sign_up(client, "ama@example.com")
    await client.post("/systems", data={"name": "Box", "csrf_token": csrf})
    export = (await client.get("/account/export")).json()
    assert [s["name"] for s in export["systems"]] == ["Box"]
    async with db.session() as s:
        agent = (await s.execute(select(Agent))).scalar_one()
    assert agent.enroll_code_hash not in str(export)


# ------------------------------------------------------------------------------ the agent


def api(handler) -> httpx.MockTransport:  # type: ignore[no-untyped-def]
    return httpx.MockTransport(handler)


def test_runner_sends_reports_and_saves_new_settings(tmp_path: Path) -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"config": {"services": ["nginx"], "disk_percent": 80}})

    st = agent_state.State(server="https://wg.example.com", agent_id="a1", name="Box",
                           token="secret")
    code = run(st, directory=tmp_path, collector=lambda _cfg: report(),
               transport=api(handler), max_rounds=1)
    assert code == 0
    assert seen[0].headers["authorization"] == "Bearer secret"
    assert seen[0].url.path == "/v1/agent/report"
    saved = agent_state.load(tmp_path)
    assert saved is not None
    assert saved.config.services == ["nginx"] and saved.config.disk_percent == 80


def test_runner_stops_when_removed(tmp_path: Path) -> None:
    st = agent_state.State(server="https://wg.example.com", agent_id="a1", name="Box",
                           token="secret")
    code = run(st, directory=tmp_path, collector=lambda _cfg: report(),
               transport=api(lambda _r: httpx.Response(401, json={"error": "gone"})))
    assert code == 3


def test_runner_survives_network_errors(tmp_path: Path) -> None:
    def down(_r: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no route")

    st = agent_state.State(server="https://wg.example.com", agent_id="a1", name="Box",
                           token="secret")
    stop = threading.Event()
    calls = []

    def collector(_cfg: AgentConfig) -> Report:
        calls.append(1)
        stop.set()  # end after this round, instead of waiting for the retry
        return report()

    assert run(st, directory=tmp_path, stop=stop, collector=collector,
               transport=api(down)) == 0  # an error is logged, not raised
    assert calls == [1]


def test_send_report_raises_revoked() -> None:
    try:
        send_report("https://wg.example.com", "t", report(),
                    transport=api(lambda _r: httpx.Response(401, json={"error": "x"})))
    except Revoked:
        return
    raise AssertionError("expected Revoked")


def test_state_file_round_trip(tmp_path: Path) -> None:
    st = agent_state.State(server="https://wg.example.com", agent_id="a1", name="Box",
                           token="secret", config=AgentConfig(services=["nginx"]))
    path = agent_state.save(st, tmp_path)
    assert path.exists()
    assert agent_state.load(tmp_path) == st
    agent_state.remove(tmp_path)
    assert agent_state.load(tmp_path) is None


def test_collect_real_machine() -> None:
    """A real report from this machine, with the slow Windows probes faked."""
    agent_collect_defender = agent_collect.defender
    agent_collect.defender = lambda: (True, 1)  # type: ignore[assignment]
    try:
        r = agent_collect.collect(AgentConfig(services=["surely-not-a-real-service-xyz"]),
                                  cpu_sample=0.05)
    finally:
        agent_collect.defender = agent_collect_defender  # type: ignore[assignment]
    assert r.hostname and r.disks
    assert r.services[0].running is None
    assert r.boot_time < datetime.now(UTC)


def test_local_url_check_reports_status_only() -> None:
    result = agent_collect.check_local_url("ftp://example.com")
    assert result.ok is False and result.error


def test_service_files() -> None:
    unit = service.systemd_unit(["/usr/bin/webguild-agent", "run"],
                                Path("/var/lib/webguild-agent"))
    assert "User=webguild-agent" in unit
    assert "NoNewPrivileges=yes" in unit and "ProtectSystem=strict" in unit
    assert "RestartPreventExitStatus=3" in unit  # removed from the dashboard: stay stopped

    exe = r"C:\Program Files\WebGuild Agent\webguild-agent.exe"
    xml = service.windows_task_xml([exe, "run"], Path(r"C:\ProgramData\WebGuild\Agent"))
    assert "<UserId>S-1-5-19</UserId>" in xml  # LOCAL SERVICE, not SYSTEM
    assert "<RunLevel>LeastPrivilege</RunLevel>" in xml
    assert "<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>" in xml  # no 3-day limit
    assert f"<Command>{exe}</Command>" in xml and "<Arguments>run</Arguments>" in xml
    token_acl, status_acl = service.windows_acl_commands(Path("C:/a"), Path("C:/s"))
    assert "*S-1-5-32-545:(OI)(CI)RX" not in token_acl  # users can't read the token
    assert "*S-1-5-32-545:(OI)(CI)RX" in status_acl     # but can read the status


def test_runner_writes_status_for_the_tray(tmp_path: Path) -> None:
    from webguild.agent.tray import describe

    def handler(_r: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"config": {}, "problems": ["nginx is not running."]})

    st = agent_state.State(server="https://wg.example.com", agent_id="a1", name="Box",
                           token="secret")
    run(st, directory=tmp_path, collector=lambda _cfg: report(), transport=api(handler),
        max_rounds=1)
    status = agent_state.read_status(tmp_path)
    assert status is not None and status.problems == ["nginx is not running."]
    assert status.dashboard_url == "https://wg.example.com/systems/a1"
    assert "secret" not in (tmp_path / "status.json").read_text()
    assert describe(status) == ("problems", "nginx is not running.")

    later = datetime.now(UTC) + timedelta(minutes=10)
    assert describe(status, later)[0] == "down"  # no report for a while
    assert describe(None)[0] == "unknown"
    run(st, directory=tmp_path, collector=lambda _cfg: report(),
        transport=api(lambda _r: httpx.Response(401, json={"error": "gone"})))
    assert describe(agent_state.read_status(tmp_path))[1].startswith("Removed")


async def test_downloads_and_install_script(app_client: ClientFactory, settings: CloudSettings,
                                            tmp_path: Path) -> None:
    client = app_client()
    assert (await client.get("/install-agent.sh")).status_code == 404  # nothing built yet
    settings.agent_downloads = tmp_path
    (tmp_path / "webguild-agent-linux-x86_64").write_bytes(b"ELF...")
    (tmp_path / "secret.txt").write_text("no")
    r = await client.get("/install-agent.sh")
    assert r.status_code == 200
    assert 'SERVER="http://localhost:8000"' in r.text and "sha256sum -c" in r.text
    r = await client.get("/download/agent/webguild-agent-linux-x86_64")
    assert (r.status_code, r.content) == (200, b"ELF...")
    for name in ("secret.txt", "..%2Fsecret.txt", "WebGuildAgentSetup.exe"):
        assert (await client.get(f"/download/agent/{name}")).status_code == 404

    csrf = await sign_up(client, "ama@example.com")
    page = await client.post("/systems", data={"name": "Box", "csrf_token": csrf})
    assert "install-agent.sh | sudo sh -s --" in page.text
    assert "Download the installer" not in page.text  # no Windows build in the folder


def test_agent_cli_needs_enrolment(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from webguild.agent.main import app

    monkeypatch.setenv("WEBGUILD_AGENT_HOME", str(tmp_path))
    result = CliRunner().invoke(app, ["status"])
    assert result.exit_code == 2
    assert "not enrolled" in result.output
