"""Dashboard: accounts, CSRF, plan limits, customer data separation, security headers."""

from __future__ import annotations

import re

import httpx

from tests.cloud.conftest import (
    PASSWORD,
    ClientFactory,
    SiteHandler,
    add_site,
    form_csrf,
    sign_up,
)
from webguild.cloud.db import Database
from webguild.cloud.models import Site
from webguild.core.config import ScannerConfig, SiteConfig
from webguild.core.models import Severity
from webguild.scanner.engine import scan
from webguild.scanner.network import Network

# ----------------------------------------------------------------------------- accounts


async def test_signup_logs_in_and_shows_empty_dashboard(app_client: ClientFactory) -> None:
    client = app_client()
    await sign_up(client, "ama@example.com")
    r = await client.get("/sites")
    assert r.status_code == 200
    assert "0 of 1 site on the Free plan" in r.text


async def test_signup_validation(app_client: ClientFactory) -> None:
    client = app_client()
    token = await form_csrf(client, "/signup")
    r = await client.post("/signup", data={"org_name": "Acme", "name": "", "email": "not-an-email",
                                           "password": "short", "csrf_token": token})
    assert r.status_code == 400
    assert "valid email" in r.text and "at least 10 characters" in r.text


async def test_duplicate_email_rejected(app_client: ClientFactory) -> None:
    await sign_up(app_client(), "ama@example.com")
    client = app_client()
    token = await form_csrf(client, "/signup")
    r = await client.post("/signup", data={"org_name": "B", "name": "", "password": PASSWORD,
                                           "email": "AMA@example.com", "csrf_token": token})
    assert r.status_code == 400 and "already exists" in r.text


async def test_login_logout(app_client: ClientFactory) -> None:
    csrf = await sign_up(app_client(), "ama@example.com")
    assert csrf

    client = app_client()
    token = await form_csrf(client, "/login")
    bad = await client.post("/login", data={"email": "ama@example.com", "password": "wrong-pass",
                                            "csrf_token": token})
    assert bad.status_code == 400 and "Wrong email or password" in bad.text

    ok = await client.post("/login", data={"email": "ama@example.com", "password": PASSWORD,
                                           "csrf_token": token})
    assert ok.status_code == 303
    session_csrf = await form_csrf(client, "/sites")
    out = await client.post("/logout", data={"csrf_token": session_csrf})
    assert out.status_code == 303
    assert (await client.get("/sites")).headers["location"] == "/login"


async def test_login_rate_limited(app_client: ClientFactory) -> None:
    await sign_up(app_client(), "ama@example.com")
    client = app_client()
    token = await form_csrf(client, "/login")
    for _ in range(10):
        await client.post("/login", data={"email": "ama@example.com", "password": "wrong-pass",
                                          "csrf_token": token})
    r = await client.post("/login", data={"email": "ama@example.com", "password": PASSWORD,
                                          "csrf_token": token})
    assert r.status_code == 429


async def test_pages_require_login(app_client: ClientFactory) -> None:
    r = await app_client().get("/sites")
    assert r.status_code == 303 and r.headers["location"] == "/login"


# ----------------------------------------------------------------------------- CSRF


async def test_post_without_csrf_is_rejected(app_client: ClientFactory) -> None:
    client = app_client()
    await sign_up(client, "ama@example.com")
    r = await client.post("/sites", data={"name": "x", "url": "https://example.com"})
    assert r.status_code == 403
    r = await client.post("/sites", data={"name": "x", "url": "https://example.com",
                                          "csrf_token": "forged"})
    assert r.status_code == 403


async def test_login_form_without_csrf_is_rejected(app_client: ClientFactory) -> None:
    r = await app_client().post("/login", data={"email": "a@example.com", "password": PASSWORD})
    assert r.status_code == 403


# ----------------------------------------------------------------------------- sites


async def test_add_site_and_plan_limit(app_client: ClientFactory) -> None:
    client = app_client()
    csrf = await sign_up(client, "ama@example.com")
    site_id = await add_site(client, csrf, "shop.example.com")
    r = await client.get(f"/sites/{site_id}")
    assert r.status_code == 200 and "https://shop.example.com" in r.text

    r = await client.post("/sites", data={"name": "Blog", "url": "https://blog.example.com",
                                          "csrf_token": csrf})
    assert r.status_code == 400 and "Free plan includes 1 site" in r.text


async def test_invalid_url_rejected(app_client: ClientFactory) -> None:
    client = app_client()
    csrf = await sign_up(client, "ama@example.com")
    r = await client.post("/sites", data={"name": "x", "url": "ftp://nope", "csrf_token": csrf})
    assert r.status_code == 400 and "valid website address" in r.text


async def test_customers_cannot_touch_each_others_sites(
    app_client: ClientFactory, db: Database
) -> None:
    alice = app_client()
    alice_csrf = await sign_up(alice, "alice@example.com", org="Alice Ltd")
    site_id = await add_site(alice, alice_csrf, "https://alice.example.com")

    bob = app_client()
    bob_csrf = await sign_up(bob, "bob@example.com", org="Bob Ltd")

    assert (await bob.get(f"/sites/{site_id}")).status_code == 404
    assert (await bob.get(f"/sites/{site_id}/status")).status_code == 404
    for action, data in [("scan", {}), ("verify", {}), ("pause", {"hours": "24"}),
                         ("delete", {})]:
        r = await bob.post(f"/sites/{site_id}/{action}", data={**data, "csrf_token": bob_csrf})
        assert r.status_code == 404, action
    assert "alice.example.com" not in (await bob.get("/sites")).text

    async with db.session() as s:
        site = await s.get(Site, site_id)
        assert site is not None and site.paused_until is None and site.last_scan_requested_at is None


async def test_scan_now_and_cooldown(app_client: ClientFactory) -> None:
    client = app_client()
    csrf = await sign_up(client, "ama@example.com")
    site_id = await add_site(client, csrf, "https://shop.example.com")
    headers = {"HX-Request": "true", "X-CSRF-Token": csrf}
    first = await client.post(f"/sites/{site_id}/scan", headers=headers)
    assert first.status_code == 200 and "queued" in first.text
    second = await client.post(f"/sites/{site_id}/scan", headers=headers)
    assert "You can start a new scan" in second.text


async def test_pause_and_delete(app_client: ClientFactory, db: Database) -> None:
    client = app_client()
    csrf = await sign_up(client, "ama@example.com")
    site_id = await add_site(client, csrf, "https://shop.example.com")
    r = await client.post(f"/sites/{site_id}/pause", data={"hours": "4", "csrf_token": csrf})
    assert r.status_code == 303
    assert "Alerts paused" in (await client.get(f"/sites/{site_id}")).text

    r = await client.post(f"/sites/{site_id}/delete", headers={"HX-Request": "true",
                                                               "X-CSRF-Token": csrf})
    assert r.headers["HX-Redirect"] == "/sites"
    async with db.session() as s:
        assert await s.get(Site, site_id) is None


# ----------------------------------------------------------------------------- verification


async def test_verify_with_file(
    app_client: ClientFactory, db: Database, internet: SiteHandler
) -> None:
    client = app_client()
    csrf = await sign_up(client, "ama@example.com")
    site_id = await add_site(client, csrf, "https://shop.example.com")
    async with db.session() as s:
        token = (await s.get(Site, site_id)).verify_token

    r = await client.post(f"/sites/{site_id}/verify", data={"csrf_token": csrf})
    assert r.status_code == 303
    page = await client.get(f"/sites/{site_id}")
    assert "Not verified yet" in page.text

    def serves_token(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.well-known/webguild-verification.txt":
            return httpx.Response(200, text=f"{token}\n")
        return httpx.Response(404)

    internet.handler = serves_token
    await client.post(f"/sites/{site_id}/verify", data={"csrf_token": csrf})
    async with db.session() as s:
        site = await s.get(Site, site_id)
        assert site.verified_at is not None and site.verify_method == "file"


# ----------------------------------------------------------------------------- our own security


async def test_security_headers_and_nonce(app_client: ClientFactory) -> None:
    r = await app_client().get("/login")
    csp = r.headers["content-security-policy"]
    nonce = re.search(r"'nonce-([^']+)'", csp).group(1)
    assert f'nonce="{nonce}"' in r.text
    assert "frame-ancestors 'none'" in csp and "object-src 'none'" in csp
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["cache-control"] == "no-store"
    assert "httponly" in r.headers["set-cookie"].lower()


async def test_dashboard_passes_our_own_scanner(app_client: ClientFactory) -> None:
    """WebGuild on WebGuild: the login page has no header, CSP or cookie findings."""
    client = app_client()
    net = Network(ScannerConfig(), client=client)
    report = await scan([SiteConfig(name="webguild", url="http://test/login")],
                        network=net, only=["csp", "basic-headers", "cookies"])
    problems = [f"{f.check_id}: {f.detail}" for f in report.findings(Severity.LOW)]
    assert problems == []
    page = (await client.get("/login")).text
    assert "<script>" not in page  # no inline scripts
