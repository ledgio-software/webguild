"""Network guard: backdoor ports, ARP spoofing and packet sniffing, agent and cloud side."""

from __future__ import annotations

import re

from sqlalchemy import select

from tests.cloud.conftest import ClientFactory, sign_up
from tests.cloud.test_systems import CODE_RE, report
from webguild.agent.netguard import (
    CHANGE_REMEMBERED,
    GatewayWatcher,
    parse_arp_linux,
    parse_arp_windows,
    parse_route_linux,
    parse_route_windows,
)
from webguild.cloud import agents
from webguild.cloud.db import Database
from webguild.cloud.models import Agent
from webguild.core.agent_report import Listener, NetworkInfo

ROUTER = "192.168.1.1"
ROUTER_MAC = "aa:bb:cc:dd:ee:01"

ARP_WINDOWS = """
Interface: 192.168.1.50 --- 0x7
  Internet Address      Physical Address      Type
  192.168.1.1           aa-bb-cc-dd-ee-01     dynamic
  192.168.1.20          10-22-33-44-55-66     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
"""
ROUTE_WINDOWS = """
IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      10.0.0.1      10.0.0.9     55
          0.0.0.0          0.0.0.0      192.168.1.1   192.168.1.50   25
===========================================================================
"""
ARP_LINUX = """IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:01     *        eth0
192.168.1.30     0x1         0x0         00:00:00:00:00:00     *        eth0
"""
ROUTE_LINUX = """Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask
eth0\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF
eth0\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000
"""


def test_parsers() -> None:
    assert parse_arp_windows(ARP_WINDOWS) == {ROUTER: ROUTER_MAC,
                                              "192.168.1.20": "10:22:33:44:55:66"}
    assert parse_route_windows(ROUTE_WINDOWS) == ROUTER  # lowest metric wins
    assert parse_arp_linux(ARP_LINUX) == {ROUTER: ROUTER_MAC}  # incomplete entry skipped
    assert parse_route_linux(ROUTE_LINUX) == ROUTER
    assert parse_route_windows("garbage") is None and parse_route_linux("") is None


def test_router_watcher() -> None:
    w = GatewayWatcher()
    table = {ROUTER: ROUTER_MAC, "192.168.1.20": "10:22:33:44:55:66"}
    assert w.check(ROUTER, table, 0) == (False, 0)
    assert w.check(None, table, 10) == (None, None)  # router unknown: no opinion
    # An attacker answers for the router: its address changes, and two IPs share it.
    spoofed = {ROUTER: "10:22:33:44:55:66", "192.168.1.20": "10:22:33:44:55:66"}
    assert w.check(ROUTER, spoofed, 60) == (True, 1)
    assert w.check(ROUTER, spoofed, 60 + CHANGE_REMEMBERED + 1) == (False, 1)
    # A different network (a laptop that moved) is not suspicious.
    assert w.check("10.0.0.1", {"10.0.0.1": "22:22:22:22:22:22"}, 99_999) == (False, 0)


def listening(*ports: tuple[int, str | None, bool]) -> NetworkInfo:
    return NetworkInfo(listeners=[Listener(port=p, program=n, public=pub) for p, n, pub in ports])


def test_listener_key_survives_windows_port_changes() -> None:
    assert Listener(port=443, program="nginx", public=True).key == "443"
    assert Listener(port=49668, program="spoolsv.exe", public=True).key == "spoolsv.exe:dynamic"


def test_first_report_learns_ports_but_never_backdoor_ports() -> None:
    agent = Agent(name="x", disk_percent=90, reports=0)
    first = report(network=listening((22, "sshd", True), (443, "nginx", True),
                                     (5432, "postgres", False), (4444, "nc", True)))
    agents.record_report(agent, first, None)
    assert agent.known_ports == ["22", "443"]  # local-only and backdoor ports aren't learnt
    found = agents.problems(agent)
    assert set(found) == {"port:4444"} and found["port:4444"].severity == "critical"


def test_new_ports_router_and_sniffing_problems() -> None:
    agent = Agent(name="x", disk_percent=90, reports=0, known_ports=["22"])
    agent.report = report(network=NetworkInfo(
        listeners=[Listener(port=22, program="sshd", public=True),
                   Listener(port=9999, program="python3", public=True),
                   Listener(port=8080, program="node", public=False)],
        gateway_changed=True, gateway_shared=1, sniffing=["eth0"],
    )).model_dump(mode="json")
    found = agents.problems(agent)
    assert set(found) == {"port:9999", "gateway_changed", "gateway_shared", "sniffing:eth0"}
    assert "python3" in found["port:9999"].text
    assert found["gateway_changed"].severity == "high"

    assert agents.allow_port(agent, "9999")
    assert "port:9999" not in agents.problems(agent)
    assert not agents.allow_port(agent, "7777")  # not open: nothing to allow


async def test_allow_button(app_client: ClientFactory, db: Database) -> None:
    client = app_client()
    csrf = await sign_up(client, "ama@example.com")
    code = CODE_RE.search((await client.post(
        "/systems", data={"name": "Box", "csrf_token": csrf})).text).group(1)
    api = app_client()
    token = (await api.post("/v1/agent/enroll", json={
        "code": code, "hostname": "h", "os": "linux"})).json()["token"]
    auth = {"Authorization": f"Bearer {token}"}
    for ports in ([(22, "sshd", True)], [(22, "sshd", True), (9999, "python3", True)]):
        r = await api.post("/v1/agent/report", headers=auth,
                           content=report(network=listening(*ports)).model_dump_json())
        assert r.status_code == 200, r.text
    async with db.session() as s:
        agent = (await s.execute(select(Agent))).scalar_one()
        assert agent.known_ports == ["22"]
    page = (await client.get(f"/systems/{agent.id}")).text
    assert "Network guard" in page and re.search(r"9999</td>", page)

    other = app_client()
    other_csrf = await sign_up(other, "kofi@example.com", "Other")
    assert (await other.post(f"/systems/{agent.id}/ports/allow",
                             data={"key": "9999", "csrf_token": other_csrf})).status_code == 404

    r = await client.post(f"/systems/{agent.id}/ports/allow",
                          data={"key": "9999", "csrf_token": csrf})
    assert r.status_code == 303
    async with db.session() as s:
        assert (await s.get(Agent, agent.id)).known_ports == ["22", "9999"]
