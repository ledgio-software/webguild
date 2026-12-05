"""End-to-end scans of fake sites through the real engine and checks."""

from __future__ import annotations

import itertools
import json

import httpx

from tests.conftest import (
    GOOD_DNS,
    GOOD_SECURITY_TXT,
    STRICT_HEADERS,
    FakeNetwork,
    Handler,
    fake_jwt,
    make_cert,
)
from webguild.core.config import ScannerConfig, SiteConfig
from webguild.core.models import CheckOutcome, ScanReport, Severity
from webguild.scanner.engine import scan
from webguild.scanner.network import TlsInfo
from webguild.scanner.pqtls import PqAnswer

HOME = "<!DOCTYPE html><html><body>Welcome</body></html>"
SITE = "https://shop.example.com/"


async def run(
    handler: Handler,
    *,
    deep: bool = False,
    tls: TlsInfo | None = None,
    txt: dict[str, list[str]] | None = None,
    pq: PqAnswer | None = None,
    only: list[str] | None = None,
) -> ScanReport:
    net = FakeNetwork(handler, tls=tls, txt=GOOD_DNS if txt is None else txt, pq=pq)
    try:
        return await scan([SiteConfig(name="shop", url=SITE, deep=deep)],
                          ScannerConfig(timeout_seconds=5), network=net, only=only)
    finally:
        await net.aclose()


def ids(report: ScanReport) -> set[str]:
    return {f.check_id for f in report.findings()}


_nonces = itertools.count()


def good_site(request: httpx.Request) -> httpx.Response:
    """A well-configured site: HTTPS redirect, strict headers, security.txt."""
    if request.url.scheme == "http":
        return httpx.Response(301, headers={"location": str(request.url.copy_with(scheme="https"))})
    path = request.url.path
    if path == "/":
        headers = dict(STRICT_HEADERS)
        headers["content-security-policy"] = headers["content-security-policy"].format(
            nonce=f"n{next(_nonces)}"
        )
        headers["set-cookie"] = "sessionid=x; Secure; HttpOnly; SameSite=Lax"
        return httpx.Response(200, headers=headers, text=HOME)
    if path == "/.well-known/security.txt":
        return httpx.Response(200, text=GOOD_SECURITY_TXT, headers={"content-type": "text/plain"})
    return httpx.Response(404, text="not found")


def bad_site(request: httpx.Request) -> httpx.Response:
    """No security headers, HTTP not redirected, a soft-404, and an exposed .env."""
    path = request.url.path
    if path == "/.env":
        return httpx.Response(200, text="APP_KEY=base64:abc\nDB_PASSWORD=hunter2\n")
    return httpx.Response(
        200,
        headers={"server": "Apache/2.4.41 (Ubuntu)", "x-powered-by": "PHP/7.4.3",
                 "set-cookie": "PHPSESSID=abc; path=/"},
        text=HOME,  # every unknown path returns the home page (soft 404)
    )


# ----------------------------------------------------------------------------- tests


async def test_good_site_has_no_findings_above_info() -> None:
    report = await run(good_site, deep=True)
    problems = [f for f in report.findings() if f.severity is not Severity.INFO]
    assert problems == [], [f"{f.check_id}: {f.detail}" for f in problems]
    errors = [c for c in report.sites[0].checks if c.outcome is CheckOutcome.ERROR]
    assert errors == []


async def test_bad_site_findings() -> None:
    report = await run(bad_site, deep=True, txt={})
    found = ids(report)
    assert {"TLS-2", "HDR-1", "HDR-2", "HDR-3", "HDR-4", "HDR-5", "HDR-6", "CK-1",
            "SEC-1", "DNS-1", "DNS-2", "EXP-1"} <= found

    exposed = [f for f in report.findings() if f.check_id == "EXP-1"]
    # Only .env: the soft-404 home page must not be reported as .git, backups, etc.
    assert [f.evidence["path"] for f in exposed] == ["/.env"]
    assert exposed[0].severity is Severity.CRITICAL
    # The secret itself must never end up in the report.
    assert "hunter2" not in report.model_dump_json()
    assert report.sites[0].worst is Severity.CRITICAL


async def test_deep_checks_skipped_unless_enabled() -> None:
    report = await run(bad_site, deep=False)
    assert "EXP-1" not in ids(report)
    skipped = {c.check: c.outcome for c in report.sites[0].checks}
    assert skipped["exposed-files"] is CheckOutcome.SKIPPED
    assert skipped["supabase"] is CheckOutcome.SKIPPED


async def test_site_down() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    report = await run(handler, only=["availability"])
    [finding] = report.findings()
    assert finding.check_id == "UP-1" and finding.severity is Severity.CRITICAL


async def test_server_error_and_blocked_scanner() -> None:
    report = await run(lambda r: httpx.Response(503), only=["availability"])
    assert report.findings()[0].severity is Severity.CRITICAL
    report = await run(lambda r: httpx.Response(403), only=["availability"])
    assert report.findings()[0].severity is Severity.MEDIUM


async def test_certificate_expiring_and_old_tls() -> None:
    tls = TlsInfo(verified=True, version="TLSv1.2", cert=make_cert(days_left=5))
    report = await run(good_site, tls=tls, pq=PqAnswer("no-tls13"),
                       only=["certificate", "post-quantum"])
    by_id = {f.check_id: f for f in report.findings()}
    assert by_id["TLS-4"].severity is Severity.CRITICAL
    assert by_id["TLS-5"].severity is Severity.LOW
    assert by_id["PQ-1"].severity is Severity.LOW


async def test_invalid_certificate() -> None:
    tls = TlsInfo(verified=False, error="certificate has expired", error_kind="verify",
                  version="TLSv1.3", cert=make_cert(days_left=-3))
    report = await run(good_site, tls=tls, only=["certificate"])
    [finding] = report.findings()
    assert finding.check_id == "TLS-3" and finding.severity is Severity.CRITICAL


async def test_repeated_csp_nonce_is_reported() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        headers = dict(STRICT_HEADERS)
        headers["content-security-policy"] = headers["content-security-policy"].format(
            nonce="static123")
        return httpx.Response(200, headers=headers, text=HOME)

    report = await run(handler, only=["csp"])
    [finding] = report.findings()
    assert finding.check_id == "CSP-1" and "same nonce" in finding.detail


async def test_https_downgrade_to_http_is_high() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "shop.example.com":
            return httpx.Response(301, headers={"location": "http://shop-custom.example/"})
        return httpx.Response(200, text=HOME)

    report = await run(handler, only=["https"])
    [finding] = report.findings()
    assert finding.check_id == "TLS-1" and finding.severity is Severity.HIGH
    assert "http://shop-custom.example/" in finding.detail


async def test_platform_domain_skips_dns_checks() -> None:
    net = FakeNetwork(good_site)
    try:
        report = await scan([SiteConfig(name="gh", url="https://me.github.io/")],
                            network=net, only=["spf", "dmarc"])
    finally:
        await net.aclose()
    assert report.findings() == []
    assert {c.outcome for c in report.sites[0].checks} == {CheckOutcome.SKIPPED}


# ----------------------------------------------------------------------------- Supabase

REF = "abcdefghijklmnopqrst"
ANON = fake_jwt({"iss": "supabase", "role": "anon", "ref": REF})


def supabase_site(*, leak_service_role: bool = False) -> Handler:
    service = fake_jwt({"iss": "supabase", "role": "service_role", "ref": REF})
    bundle = f'const sb = createClient("https://{REF}.supabase.co", "{ANON}");'
    if leak_service_role:
        bundle += f'const admin = "{service}";'
    tables = {
        "profiles": [{"id": 1, "email": "a@example.com", "full_name": "Ama"}],
        "products": [{"id": 1, "name": "Kente", "price": 100}],
        "orders": [],  # protected by RLS: returns an empty list
    }

    def handler(request: httpx.Request) -> httpx.Response:
        host, path = request.url.host, request.url.path
        if host == f"{REF}.supabase.co":
            assert request.method == "GET"  # read-only, always
            assert request.headers["apikey"] == ANON
            if path == "/rest/v1/":
                spec = {"paths": {"/": {}, **{f"/{t}": {} for t in tables}, "/rpc/fn": {}}}
                return httpx.Response(200, json=spec)
            table = path.removeprefix("/rest/v1/")
            assert request.url.params["limit"] == "1"
            return httpx.Response(200, json=tables[table])
        if path == "/assets/app.js":
            return httpx.Response(200, text=bundle)
        return httpx.Response(200, text='<html><script src="/assets/app.js"></script></html>')

    return handler


async def test_supabase_open_tables() -> None:
    report = await run(supabase_site(), deep=True, only=["supabase"])
    findings = report.findings()
    profiles = next(f for f in findings if f.evidence.get("table") == "profiles")
    assert profiles.severity is Severity.HIGH
    grouped = next(f for f in findings if "tables" in f.evidence)
    assert grouped.severity is Severity.LOW and grouped.evidence["tables"] == ["products"]
    assert "orders" not in json.dumps([f.evidence for f in findings])
    # Values never stored, only column names.
    assert "a@example.com" not in report.model_dump_json()
    assert ANON not in report.model_dump_json()


async def test_supabase_service_role_leak() -> None:
    report = await run(supabase_site(leak_service_role=True), deep=True, only=["supabase"])
    leak = [f for f in report.findings() if f.check_id == "SUPA-2"]
    assert len(leak) == 1 and leak[0].severity is Severity.CRITICAL


async def test_no_supabase_is_skipped() -> None:
    report = await run(good_site, deep=True, only=["supabase"])
    assert report.findings() == []
    assert report.sites[0].checks[0].outcome is CheckOutcome.SKIPPED
