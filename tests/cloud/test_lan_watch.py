"""Inside the network: new devices on the LAN and connections to botnets or malware ports."""

from __future__ import annotations

import json
from collections import namedtuple
from pathlib import Path
from types import SimpleNamespace

import httpx
import psutil

from tests.cloud.conftest import ClientFactory, SiteHandler
from tests.cloud.test_systems import make_agent, report
from webguild.agent.netguard import DeviceWatch, NetGuard, outbound
from webguild.cloud import agents, blocklist
from webguild.cloud.db import Database
from webguild.cloud.models import Agent
from webguild.core.agent_report import NetworkInfo, Outbound

ROUTER, ROUTER_MAC = "192.168.1.1", "aa:bb:cc:dd:ee:01"
LAPTOP, PHONE, STRANGER = "02:00:00:00:00:01", "02:00:00:00:00:02", "02:00:00:00:00:99"
DAY = 24 * 3600.0
Addr = namedtuple("Addr", "ip port")


def table(*macs: str) -> dict[str, str]:
    return {ROUTER: ROUTER_MAC, **{f"192.168.1.{10 + i}": m for i, m in enumerate(macs)}}


def test_devices_learnt_then_new_ones_counted(tmp_path: Path) -> None:
    path = tmp_path / "devices.json"
    watch = DeviceWatch(path)
    assert watch.check(None, {}, 0) == (None, None)  # no router: unknown
    assert watch.check(ROUTER, table(LAPTOP, PHONE), 0) == (2, 0)  # learning
    assert watch.check(ROUTER, table(LAPTOP), 1800) == (1, 0)
    assert watch.check(ROUTER, table(LAPTOP, STRANGER), 7200) == (2, 1)

    # A restart remembers; nothing raw is stored.
    saved = path.read_text(encoding="utf-8")
    assert STRANGER not in saved and ROUTER_MAC not in saved and "192.168" not in saved
    again = DeviceWatch(path)
    assert again.check(ROUTER, table(LAPTOP, STRANGER), 7300) == (2, 1)
    assert again.check(ROUTER, table(LAPTOP, STRANGER), 7200 + DAY + 1) == (2, 0)  # a day on

    # A different network (a laptop that moved) is learnt, not reported.
    cafe = {"10.0.0.1": "aa:bb:cc:dd:ee:77", "10.0.0.5": "02:00:00:00:00:55"}
    assert again.check("10.0.0.1", cafe, 9000) == (1, 0)
    assert DeviceWatch(tmp_path / "broken.json").check(ROUTER, table(), 0) == (0, 0)
    (tmp_path / "bad.json").write_text("not json", encoding="utf-8")
    assert DeviceWatch(tmp_path / "bad.json").check(ROUTER, table(LAPTOP), 0) == (1, 0)


def conn(remote: str, port: int, *, local: int = 50000,
         status: str = psutil.CONN_ESTABLISHED) -> SimpleNamespace:
    return SimpleNamespace(laddr=Addr("10.0.0.2", local), raddr=Addr(remote, port),
                           status=status, pid=None)


def test_outbound_connections() -> None:
    conns = [
        SimpleNamespace(laddr=Addr("0.0.0.0", 4444), raddr=(), status=psutil.CONN_LISTEN,  # noqa: S104
                        pid=None),
        conn("93.184.216.34", 443),                        # ordinary HTTPS
        conn("45.9.20.17", 443), conn("45.9.20.17", 8080),  # botnet server, twice
        conn("8.8.8.8", 4444),                           # Metasploit's port
        conn("1.1.1.1", 3333, status=psutil.CONN_SYN_SENT),  # mining pool, connecting
        conn("8.8.4.4", 6667),                           # IRC
        conn("192.168.1.50", 4444),                      # local network: not outbound
        conn("8.8.8.8", 51000, local=4444),              # someone connected to us
        conn("::ffff:45.9.20.17", 80),                 # IPv4 inside IPv6
        conn("8.8.8.8", 9001, status=psutil.CONN_TIME_WAIT),  # closed already
    ]
    found = outbound(frozenset({"45.9.20.17"}), conns)
    assert [(o.reason, o.port, o.count) for o in found] == [
        ("botnet", 80, 1), ("botnet", 443, 1), ("botnet", 8080, 1),
        ("backdoor", 4444, 1), ("miner", 3333, 1), ("irc", 6667, 1)]
    assert outbound(frozenset(), [conn("8.8.8.8", 443)]) == []


def test_guard_keeps_blocklist_and_retries() -> None:
    guard = NetGuard()
    assert guard.blocklist_due(0) and guard.bad is None
    guard.set_blocklist(["45.9.20.17", "10.0.0.1", "junk"], 0)
    assert guard.bad == {"45.9.20.17"}  # private and broken entries dropped
    assert not guard.blocklist_due(3600) and guard.blocklist_due(6 * 3600)
    guard.set_blocklist(None, 6 * 3600)  # failed fetch: keep the old list, retry soon
    assert guard.bad == {"45.9.20.17"} and guard.blocklist_due(6 * 3600 + 1800)


def test_parse_feed() -> None:
    text = "# Feodo Tracker\n45.9.20.17\n93.184.216.34 # comment\n10.0.0.1\nnope\n\n"
    assert blocklist.parse(text) == ["45.9.20.17", "93.184.216.34"]  # private dropped
    assert blocklist.parse("8.8.8.8\n1.1.1.1\n8.8.8.8\n") == ["1.1.1.1", "8.8.8.8"]


def test_problems() -> None:
    agent = Agent(name="x", disk_percent=90, reports=0, known_ports=[])
    agent.report = report(network=NetworkInfo(
        devices=4, new_devices=1, blocklist=300,
        outbound=[Outbound(reason="botnet", port=443, program="svchost.exe", count=2),
                  Outbound(reason="miner", port=3333, program=None, count=1),
                  Outbound(reason="tor", port=9001, program="tor", count=1)],
    )).model_dump(mode="json")
    found = agents.problems(agent)
    assert found["new_devices"].severity == "low"
    assert "1 new device joined" in found["new_devices"].text
    bot = found["outbound:botnet:443:svchost.exe"]
    assert bot.severity == "critical" and "svchost.exe has 2 connections" in bot.text
    assert found["outbound:miner:3333:"].severity == "high"
    assert "unknown program" in found["outbound:miner:3333:"].text
    assert found["outbound:tor:9001:tor"].severity == "low"
    agent.report = report(network=NetworkInfo(devices=9, new_devices=6)).model_dump(mode="json")
    assert agents.problems(agent)["new_devices"].severity == "medium"


async def test_agents_fetch_the_list(app_client: ClientFactory, db: Database,
                                     internet: SiteHandler) -> None:
    calls = []

    def feed(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.host)
        return httpx.Response(200, text="# list\n8.8.8.8\n1.1.1.1\n")

    internet.handler = feed
    await make_agent(db)
    client = app_client()
    r = await client.get("/v1/agent/blocklist", headers={"Authorization": "Bearer t"})
    assert r.status_code == 200, r.text
    assert r.json()["ips"] == ["1.1.1.1", "8.8.8.8"] and r.json()["fetched_at"]
    r = await client.get("/v1/agent/blocklist", headers={"Authorization": "Bearer t"})
    assert r.json()["ips"] == ["1.1.1.1", "8.8.8.8"]
    assert calls == ["feodotracker.abuse.ch"]  # cached, fetched once
    assert (await client.get("/v1/agent/blocklist",
                             headers={"Authorization": "Bearer x"})).status_code == 401
    assert json.loads((await client.get("/v1/agent/blocklist")).text)["error"]
