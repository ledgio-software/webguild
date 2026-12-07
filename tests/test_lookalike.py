"""Look-alike domains: the names we try, and the INT-5 check."""

from __future__ import annotations

import httpx

from tests.conftest import FakeNetwork
from tests.test_scan import good_site
from webguild.core.config import ScannerConfig, SiteConfig
from webguild.core.lookalike import lookalikes
from webguild.core.models import CheckOutcome, Severity, SiteReport
from webguild.scanner.engine import scan


def test_names() -> None:
    names = lookalikes("example.com")
    assert "example.com" not in names and len(names) == len(set(names)) <= 300
    for expected in ("example.net", "examp1e.com", "exarnple.com", "exmple.com",
                     "exapmle.com", "exaample.com", "example-login.com", "secure-example.com",
                     "exa-mple.com", "wxample.com", "exumple.com"):
        assert expected in names, expected
    assert names.index("example.net") < names.index("examp1e.com") < names.index("exmple.com")
    assert all(not n.startswith("-") and "--" not in n.split(".")[0][:1] for n in names)
    assert "bbc.uk" in lookalikes("bbc.co.uk") and "8bc.co.uk" in lookalikes("bbc.co.uk")
    assert lookalikes("localhost") == []
    assert len(lookalikes("example.com", limit=10)) == 10


async def run(dns: dict[tuple[str, str], list[str]], known: list[str] | None = None,
              url: str = "https://shop.example.com/") -> SiteReport:
    net = FakeNetwork(good_site, dns=dns)
    expected = {"lookalikes": known} if known is not None else None
    try:
        report = await scan([SiteConfig(name="shop", url=url, expected_dns=expected)],
                            ScannerConfig(timeout_seconds=5), network=net, only=["lookalikes"])
    finally:
        await net.aclose()
    return report.sites[0]


async def test_registered_lookalikes_are_reported() -> None:
    dns = {("examp1e.com", "NS"): ["ns1.cheap-host.example"],
           ("examp1e.com", "MX"): ["mx.cheap-host.example"],
           ("example-login.com", "NS"): ["ns1.other.example"]}
    site = await run(dns)
    [finding] = site.findings
    assert finding.check_id == "INT-5" and finding.severity == Severity.MEDIUM  # takes email
    assert finding.evidence["lookalikes"] == ["examp1e.com", "example-login.com"]
    assert finding.evidence["email"] == ["examp1e.com"]
    assert "2 domains that look like example.com are registered" in finding.detail
    assert site.facts["lookalikes"] == ["examp1e.com", "example-login.com"]  # sorted

    # Known ones are quiet; a newly registered one is reported on its own (no email: low).
    site = await run({**dns, ("exarnple.com", "NS"): ["ns.x.example"]},
                     known=["examp1e.com", "example-login.com"])
    [finding] = site.findings
    assert finding.evidence["lookalikes"] == ["exarnple.com"]
    assert finding.severity == Severity.LOW


async def test_nothing_registered_and_platform_domains() -> None:
    site = await run({})
    assert site.findings == [] and site.checks[0].outcome == CheckOutcome.PASSED
    site = await run({}, url="https://someone.github.io/")
    assert site.checks[0].outcome == CheckOutcome.SKIPPED


async def test_dns_down_skips() -> None:
    class NoDns(FakeNetwork):
        async def domain_status(self, name: str) -> tuple[bool, bool] | None:
            return None

    net = NoDns(lambda _r: httpx.Response(200))
    try:
        report = await scan([SiteConfig(name="s", url="https://shop.example.com/")],
                            ScannerConfig(timeout_seconds=5), network=net, only=["lookalikes"])
    finally:
        await net.aclose()
    assert report.sites[0].checks[0].outcome == CheckOutcome.SKIPPED
