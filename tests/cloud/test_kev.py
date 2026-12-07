"""CISA's known exploited vulnerabilities: urgent above everything else."""

from __future__ import annotations

from datetime import timedelta

import httpx
import pytest

from tests.cloud import test_vulns
from tests.cloud.test_vulns import INVENTORY, FakeOsv
from webguild.cloud import agents, kev, vulns
from webguild.cloud.db import Database
from webguild.cloud.models import Agent
from webguild.core.models import utcnow

FEED = {"vulnerabilities": [
    {"cveID": "CVE-2024-0003", "vendorProject": "curl", "product": "curl",
     "dateAdded": "2024-05-01", "knownRansomwareCampaignUse": "Known"},
    {"cveID": "CVE-2024-0002", "vendorProject": "OpenSSL", "product": "OpenSSL",
     "dateAdded": "2024-06-01", "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "not-a-cve"},
]}


def test_parse() -> None:
    cves = kev.parse(FEED)
    assert set(cves) == {"CVE-2024-0003", "CVE-2024-0002"}
    assert cves["CVE-2024-0003"] == {"product": "curl curl", "added": "2024-05-01",
                                     "ransomware": "yes"}
    assert cves["CVE-2024-0002"]["ransomware"] == ""
    assert kev.parse([]) == {} and kev.parse({"vulnerabilities": None}) == {}


async def test_catalog_is_cached_and_survives_outages(db: Database) -> None:
    calls: list[int] = []
    down = False

    def cisa(_request: httpx.Request) -> httpx.Response:
        calls.append(1)
        return httpx.Response(503) if down else httpx.Response(200, json=FEED)

    now = utcnow()
    async with httpx.AsyncClient(transport=httpx.MockTransport(cisa)) as client:
        async with db.session() as s:
            assert len(await kev.catalog(s, client, "https://cisa.test/kev.json", now)) == 2
            await s.commit()
        async with db.session() as s:  # within a day: from the cache
            assert len(await kev.catalog(s, client, "https://cisa.test/kev.json", now)) == 2
        assert len(calls) == 1
        down = True
        async with db.session() as s:  # a day later CISA is down: the old list is used
            later = now + timedelta(hours=25)
            assert len(await kev.catalog(s, client, "https://cisa.test/kev.json", later)) == 2
            await s.commit()
        async with db.session() as s:
            assert await kev.catalog(s, client, "", now) == {}  # switched off


async def test_exploited_holes_come_first_as_critical(db: Database) -> None:
    exploited = kev.parse(FEED)
    async with (httpx.AsyncClient(transport=httpx.MockTransport(FakeOsv())) as client,
                db.session() as s):
        found = await vulns.check(s, vulns.Osv(client), INVENTORY, utcnow(), exploited)
    curl, openssl = found
    # curl's hole (CVSS 5.5, "medium") is being exploited: critical, and first.
    assert (curl["package"], curl["severity"], curl["exploited"]) == (
        "curl", "critical", ["CVE-2024-0003"])
    assert curl["ransomware"] is True and curl["fixed"] == "7.88.1-10+deb12u8"
    # openssl's exploited hole has no update yet: still listed.
    assert openssl["exploited"] == ["CVE-2024-0002"] and openssl["severity"] == "critical"
    assert openssl["fixed"] == "3.0.14-1~deb12u2"  # the other hole has one

    agent = Agent(org_id="x", name="web1", vulns=found)
    problems = agents.vuln_problems(agent)
    text = problems["vuln:curl"].text
    assert problems["vuln:curl"].severity == "critical"
    assert "attackers are using right now" in text and "Ransomware" in text
    assert "Update it to 7.88.1-10+deb12u8 now." in text


async def test_exploited_without_any_update(db: Database,
                                            monkeypatch: pytest.MonkeyPatch) -> None:
    # openssl only has the hole with no fix released.
    monkeypatch.setattr(test_vulns, "AFFECTS",
                        {("openssl", "3.0.11-1~deb12u1"): ["DEBIAN-CVE-2024-0002"]})
    async with (httpx.AsyncClient(transport=httpx.MockTransport(FakeOsv())) as client,
                db.session() as s):
        plain = await vulns.check(s, vulns.Osv(client), INVENTORY, utcnow())
        assert plain == []  # nothing to install, nothing urgent: no line
        found = await vulns.check(s, vulns.Osv(client), INVENTORY, utcnow(), kev.parse(FEED))
    assert [(v["package"], v["fixed"], v["count"], v["unfixed"]) for v in found] == [
        ("openssl", None, 0, 1)]
    text = agents.vuln_problems(Agent(org_id="x", name="w", vulns=found))["vuln:openssl"].text
    assert "No update yet" in text
