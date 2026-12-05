"""Pure-function tests: parsing and classification logic, no network."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from tests.conftest import fake_jwt
from webguild.core.models import Severity
from webguild.scanner.checks.cookies import cookie_problems
from webguild.scanner.checks.dns import dmarc_problem, registrable_domain, spf_problem
from webguild.scanner.checks.exposure import ENV_FILE, SQL_DUMP
from webguild.scanner.checks.headers import csp_nonces, csp_weaknesses, parse_csp
from webguild.scanner.checks.securitytxt import security_txt_problems
from webguild.scanner.checks.supabase import (
    Discovery,
    classify_columns,
    jwt_claims,
    script_urls,
    table_names,
)

# ----------------------------------------------------------------------------- CSP


def test_strict_csp_has_no_weaknesses() -> None:
    policy = parse_csp(
        "script-src 'nonce-abc' 'strict-dynamic'; object-src 'none'; base-uri 'none'"
    )
    assert csp_weaknesses(policy) == []


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("default-src 'self'; script-src 'self' 'unsafe-inline'", "'unsafe-inline'"),
        ("script-src https: ; object-src 'none'; base-uri 'self'", "https:"),
        ("script-src 'self' cdn.example.com; object-src 'none'; base-uri 'self'", "allowed hosts"),
        ("img-src 'self'", "not restricted"),
        ("script-src 'nonce-a' 'strict-dynamic'; base-uri 'none'", "object-src"),
    ],
)
def test_weak_csp_is_explained(value: str, expected: str) -> None:
    assert any(expected in issue for issue in csp_weaknesses(parse_csp(value)))


def test_unsafe_inline_ignored_when_nonce_present() -> None:
    policy = parse_csp(
        "script-src 'nonce-x' 'unsafe-inline' 'strict-dynamic'; object-src 'none'; base-uri 'none'"
    )
    assert csp_weaknesses(policy) == []


def test_csp_nonces() -> None:
    assert csp_nonces("script-src 'nonce-r4nd0m' 'nonce-two'") == {"r4nd0m", "two"}


# ----------------------------------------------------------------------------- cookies


def test_cookie_flags() -> None:
    name, problems = cookie_problems("sessionid=abc; Path=/", https=True)
    assert name == "sessionid"
    assert set(problems) == {"Secure", "SameSite", "HttpOnly"}

    _, problems = cookie_problems("sessionid=abc; Secure; HttpOnly; SameSite=Lax", https=True)
    assert problems == []


def test_non_session_and_csrf_cookies_do_not_need_httponly() -> None:
    assert cookie_problems("theme=dark; Secure; SameSite=Lax", https=True)[1] == []
    assert cookie_problems("csrftoken=x; Secure; SameSite=Lax", https=True)[1] == []


def test_secure_not_required_on_plain_http() -> None:
    assert "Secure" not in cookie_problems("theme=dark; SameSite=Lax", https=False)[1]


# ----------------------------------------------------------------------------- security.txt


def test_security_txt() -> None:
    now = datetime(2026, 12, 5, tzinfo=UTC)
    good = "Contact: mailto:s@example.com\nExpires: 2027-06-01T00:00:00Z\n"
    assert security_txt_problems(good, now) == []
    assert "no Contact field" in security_txt_problems("Expires: 2027-06-01T00:00:00Z", now)
    expired = security_txt_problems("Contact: x\nExpires: 2025-01-01T00:00:00Z", now)
    assert any("expired" in p for p in expired)
    far = security_txt_problems("Contact: x\nExpires: 2030-01-01T00:00:00Z", now)
    assert any("more than a year" in p for p in far)


# ----------------------------------------------------------------------------- DNS


@pytest.mark.parametrize(
    ("records", "severity"),
    [
        ([], Severity.MEDIUM),
        (["v=spf1 -all", "v=spf1 ~all"], Severity.MEDIUM),
        (["v=spf1 +all"], Severity.HIGH),
        (["v=spf1 include:x.com ?all"], Severity.LOW),
        (["v=spf1 include:x.com"], Severity.LOW),
        (["v=spf1 include:_spf.google.com ~all"], None),
        (["v=spf1 redirect=_spf.example.com"], None),
    ],
)
def test_spf(records: list[str], severity: Severity | None) -> None:
    result = spf_problem(records)
    assert (result[0] if result else None) == severity


@pytest.mark.parametrize(
    ("records", "severity"),
    [
        ([], Severity.MEDIUM),
        (["v=DMARC1; p=none; rua=mailto:x@example.com"], Severity.LOW),
        (["v=DMARC1; sp=reject; p=none"], Severity.LOW),
        (["v=DMARC1; p=quarantine"], None),
        (["v=DMARC1;p=reject"], None),
    ],
)
def test_dmarc(records: list[str], severity: Severity | None) -> None:
    result = dmarc_problem(records)
    assert (result[0] if result else None) == severity


def test_registrable_domain() -> None:
    assert registrable_domain("shop.example.co.uk") == ("example.co.uk", False)
    assert registrable_domain("www.example.com.gh") == ("example.com.gh", False)
    assert registrable_domain("mysite.github.io") == ("mysite.github.io", True)
    assert registrable_domain("mysite.vercel.app") == ("mysite.vercel.app", True)
    assert registrable_domain("192.0.2.1") is None


# ----------------------------------------------------------------------------- exposure


def test_env_matcher() -> None:
    assert ENV_FILE(b"APP_KEY=base64:abc\nDB_PASSWORD=secret\n")
    assert not ENV_FILE(b"<!DOCTYPE html><html><body>APP_KEY=1\nDB=2</body></html>")
    assert not ENV_FILE(b"just one LINE=1")


def test_sql_matcher() -> None:
    assert SQL_DUMP(b"-- MySQL dump 10.13\nCREATE TABLE users (id int);")
    assert not SQL_DUMP(b"<html>CREATE TABLE</html>")


# ----------------------------------------------------------------------------- Supabase


def test_jwt_claims() -> None:
    token = fake_jwt({"iss": "supabase", "role": "anon", "ref": "a" * 20})
    assert jwt_claims(token) == {"iss": "supabase", "role": "anon", "ref": "a" * 20}
    assert jwt_claims("not.a.jwt!") is None


def test_discovery_finds_project_key_and_leaked_service_role() -> None:
    ref = "abcdefghijklmnopqrst"
    anon = fake_jwt({"iss": "supabase", "role": "anon", "ref": ref})
    service = fake_jwt({"iss": "supabase", "role": "service_role", "ref": ref})
    found = Discovery()
    found.scan(f'createClient("https://{ref}.supabase.co", "{anon}")'.encode(), "app.js")
    found.scan(f'const admin = "{service}"'.encode(), "admin.js")
    assert found.projects == {ref}
    assert found.key_for(ref) == anon
    assert found.leaked_secrets == [("service_role key", "admin.js")]


def test_script_urls_same_host_only() -> None:
    html = (b'<script src="/assets/app.js"></script>'
            b'<script src="https://cdn.other.com/x.js"></script>'
            b'<link rel="modulepreload" href="/assets/chunk.js">')
    assert script_urls(html, "https://shop.example.com/") == [
        "https://shop.example.com/assets/app.js",
        "https://shop.example.com/assets/chunk.js",
    ]


def test_table_names_skip_rpc() -> None:
    spec = {"paths": {"/": {}, "/profiles": {}, "/rpc/do_thing": {}, "/products": {}}}
    assert table_names(spec) == ["products", "profiles"]


def test_classify_columns() -> None:
    assert classify_columns(["id", "password_hash"])[0] is Severity.CRITICAL
    assert classify_columns(["id", "email", "full_name"]) == (Severity.HIGH, ["email"])
    assert classify_columns(["id", "name", "price"]) == (Severity.LOW, [])
