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
from webguild.scanner.pqtls import NeedMore, PqAnswer, client_hello, parse_reply

PORT_PROBES_AT_ONCE = 10
CT_LOGS = ("https://crt.sh/?q=%25.{domain}&output=json",
           "https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true"
           "&expand=dns_names")
CT_TIMEOUT = 45.0  # certificate log searches are slow
CT_MAX_BYTES = 20_000_000
MAX_SUBDOMAINS = 150
PORT_PROBE_TIMEOUT = 3.0  # seconds; a filtered port just times out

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

    async def pq_probe(self, host: str, port: int = 443) -> PqAnswer:
        """Ask the server whether it accepts post-quantum key exchange (see pqtls)."""
        address = host
        try:
            if self.settings.public_only:
                address = (await resolve_public(host, port, self.settings.timeout_seconds))[0]
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(address, port), timeout=self.settings.timeout_seconds)
        except (BlockedAddress, OSError, TimeoutError) as exc:
            return PqAnswer("error", detail=f"could not connect: {exc}")
        try:
            writer.write(client_hello(host))
            await writer.drain()
            data = b""
            deadline = asyncio.get_running_loop().time() + self.settings.timeout_seconds
            while len(data) < 65_536:
                left = deadline - asyncio.get_running_loop().time()
                chunk = await asyncio.wait_for(reader.read(16_384), timeout=max(left, 0.1))
                if not chunk:
                    break
                data += chunk
                try:
                    return parse_reply(data)
                except NeedMore:
                    continue
            return PqAnswer("error", detail="the server closed the connection")
        except (OSError, TimeoutError) as exc:
            return PqAnswer("error", detail=f"no answer: {exc or 'timed out'}")
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await asyncio.wait_for(writer.wait_closed(), timeout=2)

    async def open_ports(self, host: str, ports: list[int]) -> dict[str, list[int]] | None:
        """Which of these ports accept a connection, per address of the host (at most 2).

        Only for deep checks of verified sites. A TCP connect and an immediate close: nothing
        is sent, so no service sees a login attempt. Public addresses only (as everywhere),
        a few connections at a time. None if the host can't be resolved.
        """
        try:
            if self.settings.public_only:
                ips = await resolve_public(host, 443, self.settings.timeout_seconds)
            else:
                infos = await asyncio.get_running_loop().getaddrinfo(host, 443)
                ips = list(dict.fromkeys(str(i[4][0]) for i in infos))
        except (BlockedAddress, OSError, TimeoutError):
            return None
        limit = asyncio.Semaphore(PORT_PROBES_AT_ONCE)

        async def probe(ip: str, port: int) -> tuple[str, int, bool]:
            async with limit:
                try:
                    _reader, writer = await asyncio.wait_for(
                        asyncio.open_connection(ip, port), timeout=PORT_PROBE_TIMEOUT)
                except (OSError, TimeoutError):
                    return ip, port, False
                writer.close()
                with contextlib.suppress(Exception):
                    await writer.wait_closed()
                return ip, port, True

        results = await asyncio.gather(*(probe(ip, port) for ip in ips[:2] for port in ports))
        out: dict[str, list[int]] = {ip: [] for ip in ips[:2]}
        for ip, port, is_open in results:
            if is_open:
                out[ip].append(port)
        return {ip: sorted(found) for ip, found in out.items()}

    async def domain_status(self, name: str) -> tuple[bool, bool] | None:
        """(registered, can receive email) for a domain that may belong to someone else;
        None if DNS gave no answer. Unlike records(), a broken answer from that domain's own
        servers means "registered", and never switches the scanner to DNS over HTTPS."""
        if self._system_dns_broken:
            ns = await self.records(name, "NS")
            if ns is None:
                return None
            if not ns:
                return False, False
            mx = await self.records(name, "MX")
            return True, any(h not in ("", ".") for h in mx or [])
        try:
            await self._resolver.resolve(name, "NS")
        except dns.resolver.NXDOMAIN:
            return False, False
        except (dns.resolver.NoAnswer, dns.resolver.NoNameservers):
            pass  # the name exists (or is delegated with broken servers): registered
        except dns.exception.DNSException:
            return None
        try:
            answer = await self._resolver.resolve(name, "MX")
            mail = any(_host(r.to_text()) not in ("", ".") for r in answer)
        except dns.exception.DNSException:
            mail = False
        return True, mail

    async def subdomains(self, domain: str) -> list[str] | None:
        """Names under the domain that appear in public certificate logs (crt.sh, then
        CertSpotter), without wildcards; None if neither answered."""
        for template in CT_LOGS:
            try:
                r = await self.client.get(template.format(domain=domain), timeout=CT_TIMEOUT,
                                          headers={"Accept": "application/json"})
                if r.status_code != 200 or len(r.content) > CT_MAX_BYTES:
                    continue
                data = r.json()
            except (httpx.HTTPError, ValueError):
                continue
            names: set[str] = set()
            for item in data if isinstance(data, list) else []:
                raw = item.get("name_value") or " ".join(item.get("dns_names") or [])
                for name in str(raw).lower().split():
                    name = name.strip().rstrip(".")
                    if name.endswith("." + domain) and "*" not in name:
                        names.add(name)
            return sorted(names)[:MAX_SUBDOMAINS]
        return None

    async def cname_status(self, name: str) -> tuple[str | None, bool] | None:
        """(where the name points with CNAME, whether that target exists) for a subdomain;
        (None, True) without a CNAME; None if the name itself is gone or DNS didn't answer.
        A target that doesn't exist is a dangling record: a takeover risk."""
        if self._system_dns_broken:
            return None
        try:
            answer = await self._resolver.resolve(name, "CNAME")
            target = _host(answer[0].to_text())
        except dns.resolver.NoAnswer:
            return None, True
        except dns.exception.DNSException:  # NXDOMAIN (stale log entry), timeouts
            return None
        for rtype in ("A", "AAAA"):
            try:
                await self._resolver.resolve(target, rtype)
                return target, True
            except dns.resolver.NXDOMAIN:
                return target, False
            except dns.resolver.NoAnswer:
                continue
            except dns.exception.DNSException:
                return None
        return target, False

    async def records(self, name: str, rtype: str) -> list[str] | None:
        """NS or MX records as host names (lower case, no trailing dot), sorted; [] if none
        exist, None if DNS could not be queried. Falls back to DNS over HTTPS like txt()."""
        if not self._system_dns_broken:
            try:
                answer = await self._resolver.resolve(name, rtype)
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                return []
            except dns.exception.DNSException:
                self._system_dns_broken = True
            else:
                return sorted({_host(r.to_text()) for r in answer})
        if not self.settings.dns_over_https:
            return None
        try:
            resp = await self.client.get(
                self.settings.dns_over_https, params={"name": name, "type": rtype},
                headers={"Accept": "application/dns-json"})
            data = resp.json()
        except (httpx.HTTPError, ValueError):
            return None
        if data.get("Status") == 3:
            return []
        if data.get("Status") != 0:
            return None
        wanted = {"NS": 2, "MX": 15}.get(rtype)
        return sorted({_host(a.get("data", "")) for a in data.get("Answer", [])
                       if wanted is None or a.get("type") == wanted})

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


def _host(record: str) -> str:
    """"10 mx1.example.com." or "ns1.example.com." -> the host name."""
    return record.split()[-1].rstrip(".").lower() if record.split() else ""
