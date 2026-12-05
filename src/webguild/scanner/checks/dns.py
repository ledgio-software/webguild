"""Email spoofing protection: SPF and DMARC on the site's registrable domain."""

from __future__ import annotations

import ipaddress
import re
from functools import lru_cache

import tldextract

from webguild.core.models import Severity
from webguild.scanner.context import ScanContext
from webguild.scanner.registry import CheckSkipped, check

# Offline: uses the Public Suffix List snapshot bundled with tldextract, no network fetch.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None,
                                 include_psl_private_domains=True)


@lru_cache(maxsize=1024)
def registrable_domain(host: str) -> tuple[str, bool] | None:
    """(registrable domain, is_platform_domain), or None for IPs and bare suffixes."""
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    parts = _EXTRACT(host)
    domain = parts.top_domain_under_public_suffix
    if not domain:
        return None
    return domain, bool(parts.is_private)


def spf_problem(records: list[str]) -> tuple[Severity, str] | None:
    spf = [r for r in records if r.lower().startswith("v=spf1")]
    if not spf:
        return Severity.MEDIUM, "no SPF record"
    if len(spf) > 1:
        return Severity.MEDIUM, f"{len(spf)} SPF records (receivers treat this as an error)"
    terms = spf[0].lower().split()
    if "+all" in terms or "all" in terms:
        return Severity.HIGH, "the SPF record ends in '+all', which allows any server to send"
    if "?all" in terms:
        return Severity.LOW, "the SPF record ends in '?all', which gives no protection"
    if not any(t.endswith("all") for t in terms) and not any(
        t.startswith("redirect=") for t in terms
    ):
        return Severity.LOW, "the SPF record has no 'all' rule at the end"
    return None


def dmarc_problem(records: list[str]) -> tuple[Severity, str] | None:
    dmarc = [r for r in records if r.lower().replace(" ", "").startswith("v=dmarc1")]
    if not dmarc:
        return Severity.MEDIUM, "no DMARC record"
    match = re.search(r"(?:^|;)\s*p\s*=\s*(\w+)", dmarc[0], re.IGNORECASE)
    policy = match.group(1).lower() if match else ""
    if policy not in ("quarantine", "reject"):
        return Severity.LOW, f"DMARC policy is p={policy or 'missing'}, so fake emails still arrive"
    return None


async def _domain(ctx: ScanContext) -> str:
    result = registrable_domain(ctx.host)
    if result is None:
        raise CheckSkipped("host is an IP address or has no registrable domain")
    domain, platform = result
    if platform:
        raise CheckSkipped(f"{domain} is on a shared platform domain; DNS is not yours to set")
    return domain


@check("spf", ids=("DNS-1",), description="SPF record protects the domain from email spoofing")
async def spf(ctx: ScanContext) -> None:
    domain = await _domain(ctx)
    records = await ctx.txt(domain)
    if records is None:
        raise CheckSkipped("DNS lookup failed")
    problem = spf_problem(records)
    if problem:
        severity, text = problem
        ctx.add("DNS-1", severity, f"{domain}: {text}.", domain=domain)


@check("dmarc", ids=("DNS-2",), description="DMARC policy is enforced")
async def dmarc(ctx: ScanContext) -> None:
    domain = await _domain(ctx)
    records = await ctx.txt(f"_dmarc.{domain}")
    if records is None:
        raise CheckSkipped("DNS lookup failed")
    problem = dmarc_problem(records)
    if problem:
        severity, text = problem
        ctx.add("DNS-2", severity, f"{domain}: {text}.", domain=domain)
