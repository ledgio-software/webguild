"""Test helpers: a fake network so tests never touch the internet."""

from __future__ import annotations

import base64
import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from webguild.core.config import ScannerConfig
from webguild.scanner.network import CertInfo, Network, TlsInfo
from webguild.scanner.pqtls import PqAnswer

Handler = Callable[[httpx.Request], httpx.Response]


def make_cert(days_left: int = 90) -> CertInfo:
    return CertInfo(
        subject_cn="shop.example.com",
        issuer="Let's Encrypt",
        not_after=datetime.now(UTC) + timedelta(days=days_left, hours=1),
        names=["shop.example.com"],
        signature_algorithm="sha256WithRSAEncryption",
        key_type="RSA",
        key_size=2048,
    )


class FakeNetwork(Network):
    """A Network whose HTTP goes to a handler function and whose TLS/DNS are canned."""

    def __init__(
        self,
        handler: Handler,
        *,
        tls: TlsInfo | None = None,
        txt: dict[str, list[str]] | None = None,
        pq: PqAnswer | None = None,
        dns: dict[tuple[str, str], list[str]] | None = None,
        ports: dict[str, list[int]] | None = None,
        subdomains: list[str] | None = None,
        cnames: dict[str, tuple[str | None, bool]] | None = None,
    ):
        settings = ScannerConfig(timeout_seconds=5)
        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        super().__init__(settings, client)
        self._tls = tls or TlsInfo(verified=True, version="TLSv1.3", cert=make_cert())
        self._txt = txt or {}
        self._pq = pq or PqAnswer("pq", group="X25519MLKEM768")
        self._dns = dns
        self._ports = ports or {"203.0.113.10": []}
        self._subdomains = subdomains
        self._cnames = cnames or {}

    async def tls_probe(self, host: str, port: int = 443) -> TlsInfo:
        return self._tls

    async def pq_probe(self, host: str, port: int = 443) -> PqAnswer:
        return self._pq

    async def open_ports(self, host: str, ports: list[int]) -> dict[str, list[int]] | None:
        return {ip: [p for p in found if p in ports] for ip, found in self._ports.items()}

    async def subdomains(self, domain: str) -> list[str] | None:
        return self._subdomains

    async def cname_status(self, name: str) -> tuple[str | None, bool] | None:
        return self._cnames.get(name, (None, True))

    async def domain_status(self, name: str) -> tuple[bool, bool] | None:
        dns = self._dns or {}
        if (name, "NS") not in dns:
            return False, False
        return True, bool(dns.get((name, "MX")))

    async def records(self, name: str, rtype: str) -> list[str] | None:
        if self._dns is None:
            return None  # "DNS could not be queried": the check skips
        return sorted(self._dns.get((name, rtype), []))

    async def txt(self, name: str) -> list[str] | None:
        return self._txt.get(name, [])


def fake_jwt(claims: dict[str, object]) -> str:
    def enc(obj: dict[str, object]) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

    return f"{enc({'alg': 'HS256', 'typ': 'JWT'})}.{enc(claims)}.c2lnbmF0dXJlLXBsYWNlaG9sZGVy"


STRICT_HEADERS = {
    "content-type": "text/html",
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "content-security-policy": (
        "script-src 'nonce-{nonce}' 'strict-dynamic'; object-src 'none'; base-uri 'none'; "
        "frame-ancestors 'self'; require-trusted-types-for 'script'"
    ),
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "camera=()",
    "server": "nginx",
}

GOOD_SECURITY_TXT = (
    "Contact: mailto:security@example.com\n"
    f"Expires: {(datetime.now(UTC) + timedelta(days=200)).strftime('%Y-%m-%dT%H:%M:%SZ')}\n"
)

GOOD_DNS = {
    "example.com": ["v=spf1 include:_spf.google.com -all"],
    "_dmarc.example.com": ["v=DMARC1; p=reject; rua=mailto:d@example.com"],
}


@pytest.fixture
def scanner_config() -> ScannerConfig:
    return ScannerConfig(timeout_seconds=5)
