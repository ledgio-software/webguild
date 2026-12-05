"""Software vulnerabilities: the agent's package list, OSV.dev matching, problems, page."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy import select

from tests.cloud.conftest import ClientFactory, sign_up
from tests.cloud.test_systems import CODE_RE, make_worker, report
from webguild.agent import inventory as agent_inventory
from webguild.agent import state as agent_state
from webguild.agent.inventory import (
    InventorySender,
    ecosystem_for,
    parse_apk,
    parse_dpkg,
    parse_os_release,
    parse_rpm,
)
from webguild.agent.runner import run
from webguild.cloud import agents, vulns
from webguild.cloud.alerts import MemoryMailer
from webguild.cloud.db import Database
from webguild.cloud.models import Agent, VulnRecord
from webguild.cloud.settings import CloudSettings
from webguild.core.agent_report import Inventory, Package
from webguild.core.models import utcnow

# ------------------------------------------------------------------------------ agent side


@pytest.mark.parametrize(("release", "ecosystem"), [
    ('ID=ubuntu\nVERSION_ID="24.04"\nVERSION="24.04.1 LTS (Noble Numbat)"', "Ubuntu:24.04:LTS"),
    ('ID=ubuntu\nVERSION_ID="24.10"\nVERSION="24.10 (Oracular Oriole)"', "Ubuntu:24.10"),
    ('ID=debian\nVERSION_ID="12"', "Debian:12"),
    ("ID=alpine\nVERSION_ID=3.19.1", "Alpine:v3.19"),
    ('ID="rocky"\nVERSION_ID="9.4"', "Rocky Linux:9"),
    ('ID="almalinux"\nVERSION_ID="8.10"', "AlmaLinux:8"),
    ('ID="arch"', None),
    ('ID="fedora"\nVERSION_ID=41', None),
], ids=["ubuntu-lts", "ubuntu", "debian", "alpine", "rocky", "alma", "arch", "fedora"])
def test_ecosystems(release: str, ecosystem: str | None) -> None:
    assert ecosystem_for(parse_os_release(release)) == ecosystem


def test_package_list_parsers() -> None:
    dpkg = "openssl\t3.0.11-1~deb12u1\nopenssl\t3.0.11-1~deb12u1\nsudo\t1.9.13p3-1\n"
    assert parse_dpkg(dpkg) == [Package(name="openssl", version="3.0.11-1~deb12u1"),
                                Package(name="sudo", version="1.9.13p3-1")]
    rpm = "openssl\t1\t3.0.7-27.el9\nbash\t(none)\t5.1.8-9.el9\ngpg-pubkey\t(none)\tx-y\n"
    assert parse_rpm(rpm) == [Package(name="openssl", version="1:3.0.7-27.el9"),
                              Package(name="bash", version="5.1.8-9.el9")]
    apk = ("musl-1.2.4-r2 x86_64 {musl} (MIT) [installed]\n"
           "libcrypto3-3.1.4-r5 x86_64 {openssl} (Apache-2.0) [installed]\n")
    assert parse_apk(apk) == [Package(name="musl", version="1.2.4-r2"),
                              Package(name="openssl", version="3.1.4-r5")]


def test_sender_sends_changes_and_daily(monkeypatch: pytest.MonkeyPatch) -> None:
    current = Inventory(os_id="debian", ecosystem="Debian:12",
                        packages=[Package(name="sudo", version="1")])
    monkeypatch.setattr(agent_inventory, "collect_inventory", lambda: current)
    sender = InventorySender()
    first = sender.due(now=1000)
    assert first == current
    sender.sent(first, now=1000)
    assert sender.due(now=1060) is None                           # looked recently
    assert sender.due(now=1000 + agent_inventory.EVERY) is None    # unchanged
    current = current.model_copy(update={"packages": [Package(name="sudo", version="2")]})
    assert sender.due(now=1000 + 2 * agent_inventory.EVERY) == current  # changed
    sender.failed()
    assert sender.due(now=1000 + 2 * agent_inventory.EVERY + 60) == current  # retried


def test_runner_sends_the_package_list(tmp_path: Path) -> None:
    paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        paths.append(request.url.path)
        return httpx.Response(200, json={})

    class Once(InventorySender):
        def due(self, now: float | None = None) -> Inventory | None:
            return Inventory(ecosystem="Debian:12", packages=[Package(name="a", version="1")])

    st = agent_state.State(server="https://wg.example.com", agent_id="a1", name="Box",
                           token="secret")
    run(st, directory=tmp_path, collector=lambda _cfg: report(),
        transport=httpx.MockTransport(handler), max_rounds=1, inventory=Once())
    assert paths == ["/v1/agent/report", "/v1/agent/inventory"]


# ------------------------------------------------------------------------------ severity


@pytest.mark.parametrize(("vector", "score"), [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    ("CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H", 5.5),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ("not a vector", None),
])
def test_cvss3(vector: str, score: float | None) -> None:
    assert vulns.cvss3_score(vector) == score


def test_severity_words_and_scores() -> None:
    assert vulns.severity_of({"severity": [{"type": "Ubuntu", "score": "medium"}]}) == "medium"
    assert vulns.severity_of({"severity": [
        {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
        {"type": "Ubuntu", "score": "low"}]}) == "critical"
    assert vulns.severity_of({"affected": [
        {"ecosystem_specific": {"urgency": "not yet assigned"}}]}) == "unknown"
    assert vulns.natural("3.0.14-1~deb12u2") > vulns.natural("3.0.9-1")


# ------------------------------------------------------------------------------ OSV matching


def debian(vuln_id: str, package: str, fixed: str | None, cve: str) -> dict[str, Any]:
    events: list[dict[str, str]] = [{"introduced": "0"}]
    if fixed:
        events.append({"fixed": fixed})
    return {"id": vuln_id, "details": f"Problem in {package}. More text.", "upstream": [cve],
            "affected": [{"package": {"name": package, "ecosystem": "Debian:12"},
                          "ranges": [{"type": "ECOSYSTEM", "events": events}],
                          "ecosystem_specific": {"urgency": "not yet assigned"}}]}


RECORDS = {
    "DEBIAN-CVE-2024-0001": debian("DEBIAN-CVE-2024-0001", "openssl", "3.0.14-1~deb12u2",
                                   "CVE-2024-0001"),
    "DEBIAN-CVE-2024-0002": debian("DEBIAN-CVE-2024-0002", "openssl", None, "CVE-2024-0002"),
    "DEBIAN-CVE-2024-0003": debian("DEBIAN-CVE-2024-0003", "curl", "7.88.1-10+deb12u8",
                                   "CVE-2024-0003"),
    "CVE-2024-0001": {"id": "CVE-2024-0001", "severity": [
        {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}]},
    "CVE-2024-0003": {"id": "CVE-2024-0003", "severity": [
        {"type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"}]},
}
AFFECTS = {("openssl", "3.0.11-1~deb12u1"): ["DEBIAN-CVE-2024-0001", "DEBIAN-CVE-2024-0002"],
           ("curl", "7.88.1-10"): ["DEBIAN-CVE-2024-0003"]}
INVENTORY = Inventory(os_id="debian", ecosystem="Debian:12", packages=[
    Package(name="curl", version="7.88.1-10"), Package(name="openssl", version="3.0.11-1~deb12u1"),
    Package(name="zlib", version="1:1.2.13")])


class FakeOsv:
    def __init__(self) -> None:
        self.record_calls = 0

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/querybatch":
            queries = json.loads(request.content)["queries"]
            assert all(q["package"]["ecosystem"] == "Debian:12" for q in queries)
            return httpx.Response(200, json={"results": [
                {"vulns": [{"id": i} for i in AFFECTS.get(
                    (q["package"]["name"], q["version"]), [])]} for q in queries]})
        vuln_id = request.url.path.rsplit("/", 1)[-1]
        self.record_calls += 1
        if vuln_id in RECORDS:
            return httpx.Response(200, json=RECORDS[vuln_id])
        return httpx.Response(404, json={})


async def test_matching_fixable_holes_with_borrowed_severity(db: Database) -> None:
    fake = FakeOsv()
    async with httpx.AsyncClient(transport=httpx.MockTransport(fake)) as client:
        osv = vulns.Osv(client)
        async with db.session() as s:
            found = await vulns.check(s, osv, INVENTORY, utcnow())
            await s.commit()
        calls = fake.record_calls
        async with db.session() as s:  # second time: records come from the cache
            assert await vulns.check(s, osv, INVENTORY, utcnow()) == found
        assert fake.record_calls == calls
    assert [v["package"] for v in found] == ["openssl", "curl"]  # worst first
    openssl = found[0]
    assert openssl["severity"] == "high"          # from CVE-2024-0001's CVSS 7.5
    assert openssl["fixed"] == "3.0.14-1~deb12u2"
    assert openssl["count"] == 1 and openssl["unfixed"] == 1
    assert openssl["summary"] == "Problem in openssl"
    assert found[1]["severity"] == "medium"       # CVSS 5.5
    async with db.session() as s:
        assert len((await s.execute(select(VulnRecord))).scalars().all()) == 6  # with the unknown CVE


def test_problems_from_vulns() -> None:
    agent = Agent(name="x", disk_percent=90, vulns=[
        {"package": "openssl", "version": "3.0.11", "fixed": "3.0.14", "severity": "high",
         "ids": ["DEBIAN-CVE-2024-0001"], "count": 1, "summary": "", "unfixed": 0},
        {"package": "curl", "version": "7.88", "fixed": "7.89", "severity": "medium",
         "ids": ["X"], "count": 2, "summary": "", "unfixed": 0},
    ])
    found = agents.vuln_problems(agent)
    assert set(found) == {"vuln:openssl", "vulns"}
    assert "Update it to 3.0.14" in found["vuln:openssl"].text
    assert found["vulns"].severity == "medium" and "curl" in found["vulns"].text


# ------------------------------------------------------------------------------ end to end


async def test_agent_to_alert(app_client: ClientFactory, db: Database,
                              settings: CloudSettings) -> None:
    client = app_client()
    csrf = await sign_up(client, "ama@example.com")
    code = CODE_RE.search((await client.post(
        "/systems", data={"name": "Web server", "csrf_token": csrf})).text).group(1)
    api = app_client()
    token = (await api.post("/v1/agent/enroll", json={
        "code": code, "hostname": "web-1", "os": "linux"})).json()["token"]
    auth = {"Authorization": f"Bearer {token}"}
    assert (await api.post("/v1/agent/report", headers=auth,
                           content=report().model_dump_json())).status_code == 200
    r = await api.post("/v1/agent/inventory", headers=auth, content=INVENTORY.model_dump_json())
    assert r.status_code == 200 and r.json()["packages"] == 3
    assert (await api.post("/v1/agent/inventory", content=INVENTORY.model_dump_json(),
                           headers={"Authorization": "Bearer nope"})).status_code == 401
    assert (await api.post("/v1/agent/inventory", headers=auth,
                           content=b"{")).status_code == 400

    async with db.session() as s:
        agent_id = (await s.execute(select(Agent.id))).scalar_one()
    page = (await client.get(f"/systems/{agent_id}")).text
    assert "checking them against OSV.dev shortly" in page

    mailer = MemoryMailer()
    worker = make_worker(db, settings, mailer)
    worker.net.client = httpx.AsyncClient(transport=httpx.MockTransport(FakeOsv()))
    assert await worker.run_vulns(utcnow()) == 1
    assert await worker.run_vulns(utcnow()) == 0  # checked today
    await worker.run_agents(utcnow())
    assert "openssl" in mailer.outbox[-1].body and "3.0.14-1~deb12u2" in mailer.outbox[-1].body

    page = (await client.get(f"/systems/{agent_id}")).text
    assert "2 packages with security updates waiting, out of 3" in page
    assert "https://osv.dev/vulnerability/DEBIAN-CVE-2024-0001" in page
    assert "sudo apt update" in page
