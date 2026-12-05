from __future__ import annotations

from datetime import UTC, datetime
from urllib.parse import urlsplit, urlunsplit

from webguild.core.models import Severity
from webguild.scanner.context import ScanContext
from webguild.scanner.registry import CheckSkipped, check


@check("https", ids=("TLS-1", "TLS-2"), description="Site uses HTTPS and redirects HTTP to it")
async def https(ctx: ScanContext) -> None:
    if ctx.scheme == "http":
        ctx.add("TLS-1", Severity.HIGH, f"The site is configured as {ctx.site.url} (no HTTPS).")
        return

    main = await ctx.main()
    if main.ok and urlsplit(main.final_url).scheme == "http":
        ctx.add("TLS-1", Severity.HIGH,
                f"{ctx.site.url} redirects visitors to {main.final_url}, which is not encrypted.",
                final_url=main.final_url, redirects=main.redirects)
        return

    parts = urlsplit(ctx.site.url)
    plain = urlunsplit(("http", parts.hostname or "", parts.path or "/", parts.query, ""))
    r = await ctx.fetch(plain, follow=True, max_bytes=65_536)
    if not r.ok:
        if r.error_kind == "tls" and r.redirects:
            return  # it did redirect to HTTPS; the certificate check reports the TLS problem
        raise CheckSkipped("port 80 not reachable (that is fine)")
    if urlsplit(r.final_url).scheme != "https" and (r.status or 0) < 400:
        ctx.add("TLS-2", Severity.MEDIUM,
                f"{plain} serves the page over plain HTTP instead of redirecting to HTTPS.",
                final_url=r.final_url, status=r.status)


@check("certificate", ids=("TLS-3", "TLS-4", "TLS-5"),
       description="Certificate is valid and not expiring; TLS 1.3 supported")
async def certificate(ctx: ScanContext) -> None:
    if ctx.scheme != "https":
        raise CheckSkipped("site is not on HTTPS")
    info = await ctx.tls()
    if info.error_kind in ("connect", "timeout"):
        raise CheckSkipped(f"could not connect: {info.error}")

    cert = info.cert
    cert_facts = {}
    if cert:
        cert_facts = {
            "issuer": cert.issuer,
            "expires": cert.not_after.isoformat(),
            "names": cert.names[:20],
            "key": f"{cert.key_type} {cert.key_size or ''}".strip(),
            "signature_algorithm": cert.signature_algorithm,
        }

    if not info.verified:
        ctx.add("TLS-3", Severity.CRITICAL, f"Browsers will reject the certificate: {info.error}.",
                **cert_facts)
    elif cert:
        days = (cert.not_after - datetime.now(UTC)).days
        if days < 7:
            ctx.add("TLS-4", Severity.CRITICAL,
                    f"The certificate expires in {days} days ({cert.not_after:%Y-%m-%d}).",
                    days_left=days, **cert_facts)
        elif days < ctx.settings.ssl_warn_days:
            ctx.add("TLS-4", Severity.HIGH,
                    f"The certificate expires in {days} days ({cert.not_after:%Y-%m-%d}).",
                    days_left=days, **cert_facts)

    if info.version and info.version != "TLSv1.3":
        ctx.add("TLS-5", Severity.LOW,
                f"The server negotiated {info.version}; TLS 1.3 was not offered.",
                version=info.version)


@check("post-quantum", ids=("PQ-1",), description="Connections use post-quantum key exchange")
async def post_quantum(ctx: ScanContext) -> None:
    """Offer X25519MLKEM768 the way current browsers do, and see whether the server takes it."""
    if ctx.scheme != "https":
        raise CheckSkipped("site is not on HTTPS")
    answer = await ctx.pq()
    if answer.outcome == "error":
        raise CheckSkipped(f"could not ask the server: {answer.detail}")
    if answer.outcome == "no-tls13":
        ctx.add("PQ-1", Severity.LOW,
                "The server doesn't offer TLS 1.3, which post-quantum key exchange needs.",
                answer=answer.detail)
        return
    if not answer.ready:
        ctx.add("PQ-1", Severity.LOW,
                f"We offered post-quantum key exchange (X25519MLKEM768); the server chose "
                f"classical {answer.group or 'key exchange'} instead.",
                group=answer.group)
