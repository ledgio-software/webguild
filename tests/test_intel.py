"""Threat intelligence checks: domain expiry and lock, Google's lists, DNS changes."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import httpx

from tests.conftest import FakeNetwork
from tests.test_scan import good_site
from webguild.core.config import ScannerConfig, SiteConfig
from webguild.core.models import CheckOutcome, Severity, SiteReport
from webguild.scanner.engine import scan

NS = ["ns1.host.example", "ns2.host.example"]
MX = ["mx.mail.example"]


def rdap(days: int, status: list[str]) -> dict[str, object]:
    when = (datetime.now(UTC) + timedelta(days=days, hours=2)).isoformat()
    return {"events": [{"eventAction": "expiration", "eventDate": when}], "status": status}


async def run(handler, *, only: list[str], expected=None, dns=None,
              key: str | None = None) -> SiteReport:
    net = FakeNetwork(handler, dns=dns)
    try:
        report = await scan(
            [SiteConfig(name="shop", url="https://shop.example.com/", expected_dns=expected)],
            ScannerConfig(timeout_seconds=5, web_risk_key=key), network=net, only=only)
    finally:
        await net.aclose()
    return report.sites[0]


def with_rdap(data: object, status: int = 200):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "rdap.org":
            assert request.url.path == "/domain/example.com"
            return httpx.Response(status, json=data)
        return good_site(request)
    return handler


async def test_domain_expiring_and_unlocked() -> None:
    site = await run(with_rdap(rdap(5, ["active"])), only=["domain"])
    by_id = {f.check_id: f for f in site.findings}
    assert by_id["INT-1"].severity is Severity.CRITICAL and "5 days" in by_id["INT-1"].detail
    assert by_id["INT-2"].severity is Severity.LOW


async def test_domain_fine() -> None:
    site = await run(with_rdap(rdap(200, ["client transfer prohibited"])), only=["domain"])
    assert site.findings == [] and site.checks[0].outcome is CheckOutcome.PASSED
    soon = await run(with_rdap(rdap(20, ["client transfer prohibited"])), only=["domain"])
    assert soon.findings[0].severity is Severity.HIGH


async def test_domain_without_rdap_is_skipped() -> None:
    site = await run(with_rdap({}, status=404), only=["domain"])
    assert site.checks[0].outcome is CheckOutcome.SKIPPED and site.findings == []


async def test_blocklist() -> None:
    seen: list[httpx.URL] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "webrisk.googleapis.com":
            seen.append(request.url)
            return httpx.Response(200, json={"threat": {"threatTypes": ["SOCIAL_ENGINEERING"]}})
        return good_site(request)

    site = await run(handler, only=["blocklist"], key="k-123")
    [finding] = site.findings
    assert finding.check_id == "INT-3" and finding.severity is Severity.CRITICAL
    assert "phishing" in finding.detail and "k-123" not in json.dumps(finding.evidence)
    assert seen[0].params["uri"] == "https://shop.example.com/"
    skipped = await run(handler, only=["blocklist"])
    assert skipped.checks[0].outcome is CheckOutcome.SKIPPED


async def test_dns_changes() -> None:
    dns = {("example.com", "NS"): NS, ("example.com", "MX"): MX}
    first = await run(good_site, only=["dns-changes"], dns=dns)
    assert first.facts["dns"] == {"ns": NS, "mx": MX} and first.findings == []

    same = await run(good_site, only=["dns-changes"], dns=dns, expected={"ns": NS, "mx": MX})
    assert same.findings == []

    hijacked = {**dns, ("example.com", "NS"): ["ns1.evil.example"]}
    site = await run(good_site, only=["dns-changes"], dns=hijacked,
                     expected={"ns": NS, "mx": MX})
    [finding] = site.findings
    assert finding.check_id == "INT-4" and "ns1.evil.example" in finding.detail
