"""Subdomain takeover (INT-6): dangling CNAMEs and hosting services' "no such site" pages."""

from __future__ import annotations

import httpx

from tests.conftest import FakeNetwork
from tests.test_scan import good_site
from webguild.core.config import ScannerConfig, SiteConfig
from webguild.core.models import CheckOutcome, Severity, SiteReport
from webguild.scanner.checks.takeover import service_for
from webguild.scanner.engine import scan

NS = ["ns1.host.example"]


async def run(*, subdomains: list[str] | None, cnames: dict[str, tuple[str | None, bool]],
              dns: dict[tuple[str, str], list[str]] | None = None, deep: bool = False,
              handler=good_site) -> SiteReport:
    net = FakeNetwork(handler, dns=dns or {}, subdomains=subdomains, cnames=cnames)
    try:
        report = await scan([SiteConfig(name="shop", url="https://www.example.com/", deep=deep)],
                            ScannerConfig(timeout_seconds=5), network=net,
                            only=["subdomain-takeover"])
    finally:
        await net.aclose()
    return report.sites[0]


def int6(site: SiteReport) -> dict[str, Severity]:
    return {f.evidence["subdomain"]: f.severity for f in site.findings if f.check_id == "INT-6"}


def test_service_for() -> None:
    assert service_for("old-blog.github.io") == ("GitHub Pages",
                                                 "There isn't a GitHub Pages site here")
    assert service_for("app.azurewebsites.net")[0] == "Azure"
    assert service_for("bucket.s3-website-eu-west-1.amazonaws.com")[0] == "Amazon S3"
    assert service_for("cdn.example.net") is None


async def test_dangling_records() -> None:
    cnames = {
        "blog.example.com": ("gone.github.io", False),        # service, target gone
        "old.example.com": ("www.lapsed-agency.com", False),  # its domain is unregistered
        "x.example.com": ("host.taken.example", False),       # dangling, nothing more known
        "ok.example.com": ("live.netlify.app", True),         # fine (passive scan)
        "a.example.com": (None, True),                        # no CNAME
    }
    dns = {("taken.example", "NS"): NS}
    site = await run(subdomains=[*cnames, "gone.example.com"], cnames=cnames, dns=dns)
    assert int6(site) == {"blog.example.com": Severity.HIGH,
                          "old.example.com": Severity.CRITICAL,
                          "x.example.com": Severity.MEDIUM}
    [crit] = [f for f in site.findings if f.severity is Severity.CRITICAL]
    assert crit.evidence["unregistered"] == "lapsed-agency.com"


async def test_no_such_site_page_only_on_deep() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "docs.example.com":
            return httpx.Response(404, text="<h1>404</h1> There isn't a GitHub Pages site here.")
        return good_site(request)

    cnames = {"docs.example.com": ("acme.github.io", True)}
    passive = await run(subdomains=["docs.example.com"], cnames=cnames, handler=handler)
    assert int6(passive) == {}
    deep = await run(subdomains=["docs.example.com"], cnames=cnames, handler=handler, deep=True)
    assert int6(deep) == {"docs.example.com": Severity.HIGH}


async def test_logs_down_is_skipped() -> None:
    site = await run(subdomains=None, cnames={})
    assert site.checks[0].outcome == CheckOutcome.SKIPPED
