"""Threat intelligence about the site's domain: expiry and transfer lock (RDAP), Google's
malware and phishing lists (Web Risk), and nameserver or mail server changes (hijacking)."""

from __future__ import annotations

import contextlib
import json
from datetime import UTC, datetime
from urllib.parse import quote

from webguild.core.models import Severity
from webguild.scanner.checks.dns import registrable_domain
from webguild.scanner.context import ScanContext
from webguild.scanner.registry import CheckSkipped, check

RDAP = "https://rdap.org/domain/"
WEB_RISK = "https://webrisk.googleapis.com/v1/uris:search"
THREAT_NAMES = {"MALWARE": "malware", "SOCIAL_ENGINEERING": "phishing or scams",
                "UNWANTED_SOFTWARE": "unwanted software"}


def _domain(ctx: ScanContext) -> str:
    found = registrable_domain(ctx.host)
    if found is None:
        raise CheckSkipped("host is an IP address or has no registrable domain")
    domain, platform = found
    if platform:
        raise CheckSkipped(f"{domain} belongs to a hosting platform, not to the site")
    return domain


@check("domain", ids=("INT-1", "INT-2"),
       description="Domain registration: not about to expire, transfer lock on")
async def domain_registration(ctx: ScanContext) -> None:
    domain = _domain(ctx)
    r = await ctx.fetch(RDAP + quote(domain), follow=True, max_bytes=500_000,
                        headers={"Accept": "application/rdap+json, application/json"})
    if not r.ok or r.status != 200:
        raise CheckSkipped(f"no registration data for {domain} (its registry may not "
                           "offer RDAP)")
    try:
        data = json.loads(r.body)
    except ValueError as exc:
        raise CheckSkipped("registration data was not readable") from exc

    expires = None
    for event in data.get("events") or []:
        if event.get("eventAction") == "expiration":
            with contextlib.suppress(KeyError, ValueError):
                expires = datetime.fromisoformat(str(event["eventDate"]).replace("Z", "+00:00"))
    if expires is not None:
        days = (expires - datetime.now(UTC)).days
        if days < 30:
            ctx.add("INT-1", Severity.CRITICAL if days < 7 else Severity.HIGH,
                    f"{domain} expires in {max(days, 0)} days ({expires:%Y-%m-%d}).",
                    domain=domain, expires=expires.isoformat(), days_left=days)

    status = [str(s).lower() for s in data.get("status") or []]
    if status and not any("transfer prohibited" in s for s in status):
        ctx.add("INT-2", Severity.LOW,
                f"{domain} has no transfer lock (registry status: {', '.join(status)}).",
                domain=domain, status=status)


@check("blocklist", ids=("INT-3",), description="Not on Google's malware or phishing lists")
async def blocklist(ctx: ScanContext) -> None:
    key = ctx.settings.web_risk_key
    if not key:
        raise CheckSkipped("no Google Web Risk key configured")
    query = "&".join(f"threatTypes={t}" for t in THREAT_NAMES)
    r = await ctx.fetch(f"{WEB_RISK}?{query}&uri={quote(ctx.site.url, safe='')}&key={key}",
                        follow=False, max_bytes=100_000, headers={"Accept": "application/json"})
    if not r.ok or r.status != 200:
        raise CheckSkipped(f"Web Risk lookup failed ({r.status or r.error_kind})")
    try:
        threat = json.loads(r.body or b"{}").get("threat") or {}
    except ValueError as exc:
        raise CheckSkipped("Web Risk answer was not readable") from exc
    kinds = [THREAT_NAMES.get(t, t.lower()) for t in threat.get("threatTypes") or []]
    if kinds:
        ctx.add("INT-3", Severity.CRITICAL,
                f"Google lists {ctx.site.url} as dangerous ({', '.join(kinds)}). Browsers show "
                "visitors a red warning page.", threats=threat.get("threatTypes"))


@check("dns-changes", ids=("INT-4",), description="Nameservers and mail servers unchanged")
async def dns_changes(ctx: ScanContext) -> None:
    domain = _domain(ctx)
    ns = await ctx.records(domain, "NS")
    mx = await ctx.records(domain, "MX")
    if ns is None or mx is None:
        raise CheckSkipped("DNS could not be queried")
    if not ns:
        raise CheckSkipped(f"no nameservers found for {domain}")
    current = {"ns": ns, "mx": mx}
    ctx.facts["dns"] = current
    expected = ctx.site.expected_dns
    if not expected:
        raise CheckSkipped("first look: these records become the ones we compare with")
    for kind, label in (("ns", "nameservers"), ("mx", "mail servers")):
        before = expected.get(kind)
        if before is not None and sorted(before) != current[kind]:
            ctx.add("INT-4", Severity.HIGH,
                    f"The {label} of {domain} changed from {', '.join(before) or 'none'} to "
                    f"{', '.join(current[kind]) or 'none'}.",
                    domain=domain, kind=kind, before=before, now=current[kind])
