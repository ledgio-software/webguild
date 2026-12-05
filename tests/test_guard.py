"""The cloud must never be usable to reach private networks (SSRF)."""

from __future__ import annotations

from typing import Any

import httpcore
import pytest

from webguild.core.config import ScannerConfig
from webguild.scanner import guard
from webguild.scanner.guard import BlockedAddress, GuardedBackend, is_public_ip, resolve_public
from webguild.scanner.network import Network

DNS = {
    "good.test": ["93.184.216.34"],
    "metadata.test": ["169.254.169.254"],
    "mixed.test": ["93.184.216.34", "10.0.0.5"],  # one public, one private: refused
    "mapped.test": ["::ffff:127.0.0.1"],
}


@pytest.fixture(autouse=True)
def fake_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    async def lookup(host: str, port: int) -> list[str]:
        if host in DNS:
            return DNS[host]
        if is_ip(host):
            return [host]
        raise OSError(f"unknown host {host}")

    monkeypatch.setattr(guard, "lookup", lookup)


def is_ip(host: str) -> bool:
    try:
        is_public_ip(host)
    except ValueError:
        return False
    return True


@pytest.mark.parametrize(("ip", "public"), [
    ("93.184.216.34", True),
    ("2606:4700::1111", True),
    ("127.0.0.1", False),
    ("10.1.2.3", False),
    ("172.16.0.1", False),
    ("192.168.1.1", False),
    ("169.254.169.254", False),  # cloud metadata
    ("100.64.0.1", False),       # carrier-grade NAT
    ("0.0.0.0", False),  # noqa: S104
    ("::1", False),
    ("fe80::1%eth0", False),
    ("fd00::1", False),
    ("::ffff:10.0.0.1", False),  # IPv4-mapped private
    ("224.0.0.1", False),        # multicast
])
def test_is_public_ip(ip: str, public: bool) -> None:
    assert is_public_ip(ip) is public


async def test_resolve_public() -> None:
    assert await resolve_public("good.test", 443) == ["93.184.216.34"]
    for host in ("metadata.test", "mixed.test", "mapped.test", "127.0.0.1"):
        with pytest.raises(BlockedAddress):
            await resolve_public(host, 443)
    with pytest.raises(BlockedAddress, match="port 22"):
        await resolve_public("good.test", 22)


class RecordingBackend(httpcore.AsyncNetworkBackend):
    def __init__(self) -> None:
        self.connected: list[tuple[str, int]] = []

    async def connect_tcp(self, host: str, port: int, *args: Any, **kwargs: Any) -> Any:
        self.connected.append((host, port))
        raise httpcore.ConnectError("test backend does not really connect")


async def test_backend_connects_only_to_the_checked_address() -> None:
    inner = RecordingBackend()
    backend = GuardedBackend(inner)
    with pytest.raises(httpcore.ConnectError):
        await backend.connect_tcp("good.test", 443)
    assert inner.connected == [("93.184.216.34", 443)]  # the IP we checked, not the name

    with pytest.raises(httpcore.ConnectError, match="not a public internet address"):
        await backend.connect_tcp("metadata.test", 80)
    assert inner.connected == [("93.184.216.34", 443)]  # never reached


async def test_network_refuses_private_targets() -> None:
    net = Network(ScannerConfig(public_only=True, timeout_seconds=2))
    try:
        for url in ("http://metadata.test/latest/meta-data/", "http://127.0.0.1:8080/",
                    "https://good.test:22/"):
            result = await net.fetch(url)
            assert result.error_kind == "blocked", (url, result.error)
        tls = await net.tls_probe("metadata.test")
        assert not tls.verified and "not a public internet address" in (tls.error or "")
    finally:
        await net.aclose()


async def test_form_message() -> None:
    assert "private network" in (await guard.check_url_target("metadata.test", 443) or "")
    assert "ports 80, 443" in (await guard.check_url_target("good.test", 25) or "")
    assert await guard.check_url_target("good.test", 443) is None
    assert await guard.check_url_target("does-not-exist.test", 443) is None
