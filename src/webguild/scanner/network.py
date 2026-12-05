"""All network access the scanner does goes through Network.

Keeping HTTP, TLS and DNS behind one small class means tests can swap in fakes,
and the cloud workers can later add rate limiting or proxies in one place.
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import ssl
import time
from dataclasses import dataclass, field
from datetime import datetime

import certifi
import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import NameOID

from webguild.core.config import ScannerConfig
from webguild.scanner.guard import (
    BLOCKED_MESSAGE,
    BlockedAddress,
    guarded_transport,
    resolve_public,
)

# --------------------------------------------------------------------------- HTTP


@dataclass
class Fetch:
    """The result of one HTTP request (after redirects if they were followed)."""

    url: str
    status: int | None = None
    headers: httpx.Headers = field(default_factory=httpx.Headers)
    body: bytes = b""
    elapsed: float = 0.0
    final_url: str = ""
    redirects: list[tuple[int, str]] = field(default_factory=list)
    set_cookies: list[str] = field(default_factory=list)
    error: str | None = None
    # "tls" | "timeout" | "connect" | "protocol" | "blocked" (private address) | "other"
    error_kind: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def looks_like_html(self) -> bool:
        head = self.body[:2048].lstrip().lower()
        return head.startswith((b"<!doctype html", b"<html")) or b"<body" in head


def classify_error(exc: Exception) -> str:
    if isinstance(exc, httpx.TimeoutException):
        return "timeout"
    text = str(exc)
    if BLOCKED_MESSAGE in text:
        return "blocked"
    if "CERTIFICATE_VERIFY_FAILED" in text or "certificate" in text.lower():
        return "tls"
    if isinstance(exc, httpx.ConnectError):
        return "tls" if "SSL" in text else "connect"
    if isinstance(exc, httpx.RemoteProtocolError | httpx.LocalProtocolError):
        return "protocol"
    return "other"


# --------------------------------------------------------------------------- TLS


@dataclass
class CertInfo:
    subject_cn: str | None
    issuer: str
    not_after: datetime
    names: list[str]
    signature_algorithm: str
    key_type: str
    key_size: int | None


@dataclass
class TlsInfo:
    verified: bool
    error: str | None = None
    error_kind: str | None = None  # "verify" | "connect" | "timeout"
    version: str | None = None
    cipher: str | None = None
    group: str | None = None  # negotiated key-exchange group, if the runtime can tell
    cert: CertInfo | None = None


def client_supports_pq() -> bool:
    """True when this Python can both offer and report post-quantum key exchange."""
    return ssl.OPENSSL_VERSION_INFO >= (3, 5) and hasattr(ssl.SSLObject, "group")


def parse_certificate(der: bytes) -> CertInfo:
    cert = x509.load_der_x509_certificate(der)
    cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    issuer_attrs = cert.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME) or (
        cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
    )
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        names = san.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        names = []

    key = cert.public_key()
    key_type, key_size = "unknown", None
    if isinstance(key, rsa.RSAPublicKey):
        key_type, key_size = "RSA", key.key_size
    elif isinstance(key, ec.EllipticCurvePublicKey):
        key_type, key_size = f"EC {key.curve.name}", key.curve.key_size
    elif isinstance(key, ed25519.Ed25519PublicKey):
        key_type = "Ed25519"
    elif isinstance(key, ed448.Ed448PublicKey):
        key_type = "Ed448"
    elif isinstance(key, dsa.DSAPublicKey):
        key_type, key_size = "DSA", key.key_size

    return CertInfo(
        subject_cn=str(cn_attrs[0].value) if cn_attrs else None,
        issuer=str(issuer_attrs[0].value) if issuer_attrs else cert.issuer.rfc4514_string(),
        not_after=cert.not_valid_after_utc,
        names=list(names),
        signature_algorithm=getattr(cert.signature_algorithm_oid, "_name", "unknown"),
        key_type=key_type,
        key_size=key_size,
    )


# --------------------------------------------------------------------------- Network


class Network:
    """HTTP, TLS and DNS access for one scan run."""

    def __init__(self, settings: ScannerConfig, client: httpx.AsyncClient | None = None):
        self.settings = settings
        limits = httpx.Limits(max_connections=100, max_keepalive_connections=20)
        self.client = client or httpx.AsyncClient(
            http2=True,
            transport=guarded_transport(http2=True, limits=limits) if settings.public_only
            else None,
            timeout=httpx.Timeout(settings.timeout_seconds),
            headers={
                "User-Agent": settings.user_agent,
                "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
            },
            limits=limits,
        )
        self._resolver = dns.asyncresolver.Resolver()
        self._resolver.lifetime = min(settings.timeout_seconds, 4.0)
        self._system_dns_broken = False

    async def aclose(self) -> None:
        await self.client.aclose()

    async def fetch(
        self,
        url: str,
        *,
        follow: bool = True,
        max_bytes: int | None = None,
        headers: dict[str, str] | None = None,
    ) -> Fetch:
        limit = max_bytes or self.settings.max_body_bytes
        result = Fetch(url=url, final_url=url)
        started = time.perf_counter()
        try:
            async with self.client.stream(
                "GET", url, follow_redirects=follow, headers=headers
            ) as resp:
                body = bytearray()
                async for chunk in resp.aiter_bytes():
                    body += chunk
                    if len(body) >= limit:
                        del body[limit:]
                        break
                result.status = resp.status_code
                result.headers = resp.headers
                result.body = bytes(body)
                result.final_url = str(resp.url)
                result.redirects = [(r.status_code, str(r.url)) for r in resp.history]
                for r in [*resp.history, resp]:
                    result.set_cookies.extend(r.headers.get_list("set-cookie"))
        except httpx.HTTPError as exc:
            result.error = str(exc) or exc.__class__.__name__
            result.error_kind = classify_error(exc)
        result.elapsed = time.perf_counter() - started
        return result

    async def tls_probe(self, host: str, port: int = 443) -> TlsInfo:
        """Handshake with the server: first verified, then (on failure) unverified for details."""
        try:
            return await self._handshake(host, port, verify=True)
        except ssl.SSLCertVerificationError as exc:
            info = TlsInfo(
                verified=False,
                error=exc.verify_message or str(exc),
                error_kind="verify",
            )
            with contextlib.suppress(OSError, TimeoutError, ssl.SSLError):
                raw = await self._handshake(host, port, verify=False)
                info.version, info.cipher, info.cert = raw.version, raw.cipher, raw.cert
            return info
        except TimeoutError:
            return TlsInfo(verified=False, error="connection timed out", error_kind="timeout")
        except (OSError, ssl.SSLError) as exc:
            return TlsInfo(verified=False, error=str(exc), error_kind="connect")

    async def _handshake(self, host: str, port: int, *, verify: bool) -> TlsInfo:
        # Same trust store as httpx (Mozilla's, via certifi), so both always agree, and results
        # don't depend on the scanning machine's OS certificate store.
        ctx = ssl.create_default_context(cafile=certifi.where())
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        address = host
        if self.settings.public_only:
            try:
                address = (await resolve_public(host, port, self.settings.timeout_seconds))[0]
            except BlockedAddress as exc:
                raise OSError(str(exc)) from exc
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(address, port, ssl=ctx, server_hostname=host),
            timeout=self.settings.timeout_seconds,
        )
        try:
            sslobj = writer.get_extra_info("ssl_object")
            der = sslobj.getpeercert(binary_form=True)
            group_fn = getattr(sslobj, "group", None)
            cipher = sslobj.cipher()
            return TlsInfo(
                verified=verify,
                version=sslobj.version(),
                cipher=cipher[0] if cipher else None,
                group=group_fn() if callable(group_fn) else None,
                cert=parse_certificate(der) if der else None,
            )
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await asyncio.wait_for(writer.wait_closed(), timeout=2)

    async def txt(self, name: str) -> list[str] | None:
        """TXT records for a name; [] if none exist, None if DNS could not be queried.

        Uses the system's DNS server first. Some networks block or break direct DNS
        queries, so after the first failure we switch to DNS over HTTPS for the run.
        """
        if not self._system_dns_broken:
            try:
                answer = await self._resolver.resolve(name, "TXT")
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                return []
            except dns.exception.DNSException:
                self._system_dns_broken = True
            else:
                return [b"".join(r.strings).decode("utf-8", errors="replace") for r in answer]
        if not self.settings.dns_over_https:
            return None
        return await self._txt_over_https(name)

    async def _txt_over_https(self, name: str) -> list[str] | None:
        try:
            resp = await self.client.get(
                self.settings.dns_over_https,
                params={"name": name, "type": "TXT"},
                headers={"Accept": "application/dns-json"},
            )
            data = resp.json()
        except (httpx.HTTPError, ValueError):
            return None
        status = data.get("Status")
        if status == 3:  # NXDOMAIN
            return []
        if status != 0:
            return None
        records = []
        for answer in data.get("Answer", []):
            if answer.get("type") != 16:  # TXT
                continue
            raw = answer.get("data", "")
            parts = _QUOTED.findall(raw)
            records.append("".join(p.replace('\\"', '"') for p in parts) if parts else raw)
        return records


_QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"')
