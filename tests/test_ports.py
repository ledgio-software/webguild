"""Open services on the site's server (deep check)."""

from __future__ import annotations

import asyncio

from tests.conftest import FakeNetwork
from tests.test_scan import good_site
from webguild.core.config import ScannerConfig, SiteConfig
from webguild.core.models import CheckOutcome, Severity, SiteReport
from webguild.scanner.engine import scan
from webguild.scanner.network import Network


async def run(ports: dict[str, list[int]] | None, *, deep: bool = True) -> SiteReport:
    net = FakeNetwork(good_site, ports=ports)
    try:
        report = await scan([SiteConfig(name="shop", url="https://shop.example.com/", deep=deep)],
                            ScannerConfig(timeout_seconds=5), network=net,
                            only=["open-services"])
    finally:
        await net.aclose()
    return report.sites[0]


async def test_risky_services_are_findings() -> None:
    site = await run({"203.0.113.10": [22, 443, 3389, 6379, 2375],
                      "2001:db8::10": [6379]})
    got = {(f.check_id, f.severity, f.evidence["port"]) for f in site.findings}
    assert got == {("NET-1", Severity.HIGH, 3389), ("NET-2", Severity.HIGH, 6379),
                   ("NET-3", Severity.CRITICAL, 2375), ("NET-5", Severity.INFO, 22)}
    redis = next(f for f in site.findings if f.evidence["port"] == 6379)
    assert redis.evidence["addresses"] == ["203.0.113.10", "2001:db8::10"]
    assert "Redis (port 6379) accepts connections" in redis.detail
    assert redis.fix and redis.why  # plain-language text from the catalog


async def test_nothing_open_passes_and_shallow_sites_skip() -> None:
    site = await run({"203.0.113.10": [80, 443]})
    assert site.findings == []
    assert site.checks[0].outcome == CheckOutcome.PASSED
    site = await run({"203.0.113.10": [3389]}, deep=False)
    assert site.findings == [] and site.checks[0].outcome == CheckOutcome.SKIPPED


async def test_real_probe_connects_and_closes() -> None:
    """Against a listener on this machine: open is found, closed is not, nothing is sent."""
    received: list[bytes] = []

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        received.append(await reader.read(100))
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    probe = asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
    closed_server = await probe
    closed = closed_server.sockets[0].getsockname()[1]
    closed_server.close()
    await closed_server.wait_closed()
    net = Network(ScannerConfig(public_only=False, timeout_seconds=3))
    try:
        found = await net.open_ports("127.0.0.1", [port, closed])
        await asyncio.sleep(0.1)
    finally:
        server.close()
        await server.wait_closed()
        await net.aclose()
    assert found == {"127.0.0.1": [port]}
    assert received == [b""]  # connected and closed, nothing sent


async def test_public_only_refuses_private_hosts() -> None:
    net = Network(ScannerConfig(public_only=True, timeout_seconds=3))
    try:
        assert await net.open_ports("127.0.0.1", [22]) is None
    finally:
        await net.aclose()
