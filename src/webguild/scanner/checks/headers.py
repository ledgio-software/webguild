from __future__ import annotations

import re
from urllib.parse import urlsplit

from webguild.core.models import Severity
from webguild.scanner.context import ScanContext
from webguild.scanner.network import Fetch
from webguild.scanner.registry import CheckSkipped, check

SIX_MONTHS = 15_552_000
_NONCE = re.compile(r"'nonce-([^']+)'")
_HASH_PREFIXES = ("'sha256-", "'sha384-", "'sha512-")
_WILDCARD_SOURCES = {"*", "http:", "https:", "data:", "blob:"}


async def _page(ctx: ScanContext) -> Fetch:
    r = await ctx.main()
    if not r.ok or (r.status or 0) >= 400:
        raise CheckSkipped("home page did not load successfully")
    return r


# ----------------------------------------------------------------------- CSP parsing


def parse_csp(value: str) -> dict[str, list[str]]:
    """Parse one CSP header value into {directive: [sources]}. First occurrence wins."""
    policy: dict[str, list[str]] = {}
    for part in value.split(";"):
        tokens = part.split()
        if not tokens:
            continue
        name = tokens[0].lower()
        policy.setdefault(name, tokens[1:])
    return policy


def csp_weaknesses(policy: dict[str, list[str]]) -> list[str]:
    """Reasons a policy fails to stop injected scripts. Empty list = strict enough."""
    issues: list[str] = []
    script = policy.get("script-src", policy.get("default-src"))
    if script is None:
        issues.append("no script-src or default-src, so scripts are not restricted")
    else:
        lower = [t.lower() for t in script]
        has_nonce_or_hash = any(t.startswith(("'nonce-", *_HASH_PREFIXES)) for t in lower)
        strict_dynamic = "'strict-dynamic'" in lower
        if "'unsafe-inline'" in lower and not has_nonce_or_hash:
            issues.append("'unsafe-inline' lets injected inline scripts run")
        if not strict_dynamic:
            wild = sorted({t for t in lower if t in _WILDCARD_SOURCES or t.startswith("*")})
            if wild:
                issues.append(f"scripts may load from {', '.join(wild)}")
            elif not has_nonce_or_hash:
                issues.append("relies on a list of allowed hosts instead of nonces or hashes, "
                              "which is easy to bypass")
        if "'unsafe-eval'" in lower:
            issues.append("'unsafe-eval' allows eval()")

    obj = policy.get("object-src", policy.get("default-src"))
    if obj is None or [t.lower() for t in obj] != ["'none'"]:
        issues.append("object-src is not 'none'")
    if "base-uri" not in policy:
        issues.append("base-uri is not set")
    return issues


def csp_nonces(value: str) -> set[str]:
    return set(_NONCE.findall(value))


# ----------------------------------------------------------------------- checks


@check("hsts", ids=("HDR-1",), description="Strict-Transport-Security is set")
async def hsts(ctx: ScanContext) -> None:
    r = await _page(ctx)
    if urlsplit(r.final_url).scheme != "https":
        raise CheckSkipped("site is not served over HTTPS")
    value = r.headers.get("strict-transport-security")
    if not value:
        ctx.add("HDR-1", Severity.MEDIUM, "The Strict-Transport-Security header is missing.")
        return
    match = re.search(r"max-age\s*=\s*\"?(\d+)", value, re.IGNORECASE)
    max_age = int(match.group(1)) if match else 0
    if max_age < SIX_MONTHS:
        ctx.add("HDR-1", Severity.LOW,
                f"HSTS max-age is {max_age} seconds; use at least 6 months (15552000).",
                header=value)


@check("csp", ids=("HDR-2", "CSP-1", "CSP-2"), description="Content Security Policy is strict")
async def csp(ctx: ScanContext) -> None:
    r = await _page(ctx)
    enforced = r.headers.get_list("content-security-policy")
    report_only = r.headers.get_list("content-security-policy-report-only")

    if not enforced:
        if report_only:
            ctx.add("HDR-2", Severity.LOW,
                    "A Content Security Policy exists only in report-only mode, so nothing is "
                    "blocked yet.")
        else:
            ctx.add("HDR-2", Severity.MEDIUM, "The Content-Security-Policy header is missing.")
        return

    # Several enforced policies all apply, so the strictest one decides.
    analysed = [(v, parse_csp(v)) for v in enforced]
    value, policy = min(analysed, key=lambda item: len(csp_weaknesses(item[1])))
    issues = csp_weaknesses(policy)

    nonces = csp_nonces(value)
    if nonces:
        again = await ctx.fetch(ctx.site.url, fresh=True)
        repeated = nonces & {n for v in again.headers.get_list("content-security-policy")
                             for n in csp_nonces(v)}
        if again.ok and repeated:
            issues.append("the same nonce is sent on every request (probably a cached page), "
                          "so it gives no protection")

    if issues:
        ctx.add("CSP-1", Severity.MEDIUM, "The policy is weak: " + "; ".join(issues) + ".",
                issues=issues)

    if not any("require-trusted-types-for" in p for _, p in analysed):
        ctx.add("CSP-2", Severity.INFO,
                "The policy does not use `require-trusted-types-for 'script'`.")


@check("basic-headers", ids=("HDR-3", "HDR-4", "HDR-5", "HDR-6"),
       description="nosniff, clickjacking, referrer/permissions policy, version leaks")
async def basic_headers(ctx: ScanContext) -> None:
    r = await _page(ctx)
    h = r.headers

    if h.get("x-content-type-options", "").strip().lower() != "nosniff":
        ctx.add("HDR-3", Severity.LOW, "X-Content-Type-Options is not set to nosniff.")

    xfo = h.get("x-frame-options", "").strip().upper()
    has_frame_ancestors = any(
        "frame-ancestors" in parse_csp(v) for v in h.get_list("content-security-policy")
    )
    if xfo not in ("DENY", "SAMEORIGIN") and not has_frame_ancestors:
        ctx.add("HDR-4", Severity.MEDIUM,
                "Neither X-Frame-Options nor CSP frame-ancestors is set.")

    missing = [n for n in ("Referrer-Policy", "Permissions-Policy") if n.lower() not in h]
    if missing:
        severity = Severity.LOW if "Referrer-Policy" in missing else Severity.INFO
        ctx.add("HDR-5", severity, f"Missing: {', '.join(missing)}.", missing=missing)

    leaks = []
    server = h.get("server", "")
    if re.search(r"\d", server):
        leaks.append(f"Server: {server}")
    for name in ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"):
        if name in h:
            leaks.append(f"{name.title()}: {h[name]}")
    if leaks:
        ctx.add("HDR-6", Severity.LOW, "Headers reveal: " + "; ".join(leaks) + ".", headers=leaks)
