"""Confirming the email address and resetting a forgotten password."""

from __future__ import annotations

import re
from datetime import timedelta

from sqlalchemy import update

from tests.cloud.conftest import PASSWORD, ClientFactory, form_csrf, make_site, sign_up
from webguild.cloud.alerts import MemoryMailer, raise_alert
from webguild.cloud.db import Database
from webguild.cloud.models import EmailToken, Site, User
from webguild.cloud.settings import CloudSettings
from webguild.core.models import utcnow

NEW_PASSWORD = "a brand new passphrase"


async def log_in(client, email: str, password: str) -> int:
    token = await form_csrf(client, "/login")
    r = await client.post("/login", data={"email": email, "password": password,
                                          "csrf_token": token})
    return r.status_code


async def ask_reset(client, email: str) -> int:
    token = await form_csrf(client, "/forgot-password")
    r = await client.post("/forgot-password", data={"email": email, "csrf_token": token})
    return r.status_code


# ------------------------------------------------------------------------------ confirm email


async def test_new_account_must_confirm_email_before_adding_sites(app_client: ClientFactory) -> None:
    client = app_client()
    csrf = await sign_up(client, "ama@example.com", confirm=False)

    page = (await client.get("/sites")).text
    assert "Confirm your email" in page and "Send the link again" in page
    r = await client.post("/sites", data={"url": "https://shop.example.com", "csrf_token": csrf})
    assert r.status_code == 400 and "Confirm your email" in r.text

    link = client.link_for("ama@example.com", "Confirm your email")
    r = await client.get(link)
    assert r.status_code == 303 and r.headers["location"] == "/sites"
    page = (await client.get("/sites")).text
    assert "Send the link again" not in page
    r = await client.post("/sites", data={"url": "https://shop.example.com", "csrf_token": csrf})
    assert r.status_code == 303

    # The link works only once.
    assert (await client.get(link)).status_code == 400


async def test_resend_link_has_cooldown_and_cancels_old_link(
    app_client: ClientFactory, db: Database
) -> None:
    client = app_client()
    csrf = await sign_up(client, "ama@example.com", confirm=False)
    first = client.link_for("ama@example.com", "Confirm your email")

    r = await client.post("/verify-email/resend", data={"csrf_token": csrf})
    assert r.status_code == 303 and len(client.outbox) == 1  # too soon: nothing sent

    async with db.session() as s:  # pretend the first email was sent 3 minutes ago
        await s.execute(update(EmailToken).values(created_at=utcnow() - timedelta(minutes=3)))
        await s.commit()
    await client.post("/verify-email/resend", data={"csrf_token": csrf})
    assert len(client.outbox) == 2
    second = client.link_for("ama@example.com", "Confirm your email")
    assert second != first
    assert (await client.get(first)).status_code == 400
    assert (await client.get(second)).status_code == 303


async def test_alerts_only_go_to_confirmed_addresses(
    db: Database, settings: CloudSettings, mailer: MemoryMailer
) -> None:
    _, site_id = await make_site(db)
    async with db.session() as s:
        await s.execute(update(User).values(email_verified_at=None))
        await s.commit()
        site = await s.get(Site, site_id)
        assert site is not None
        await raise_alert(s, mailer, settings, site=site, kind="down", severity="high",
                          subject="Shop is down", body="...")
    assert mailer.outbox == []


# ------------------------------------------------------------------------------ reset password


async def test_password_reset(app_client: ClientFactory) -> None:
    other_device = app_client()
    await sign_up(other_device, "ama@example.com")

    client = app_client()
    assert await ask_reset(client, "ama@example.com") == 200
    link = client.link_for("ama@example.com", "Reset your WebGuild password")
    page = await client.get(link)
    assert page.status_code == 200 and "Choose a new password" in page.text

    token = link.split("token=", 1)[1]
    csrf = await form_csrf(client, link)
    r = await client.post("/reset-password", data={"token": token, "password": "short",
                                                   "csrf_token": csrf})
    assert r.status_code == 400  # too short, and the link still works
    r = await client.post("/reset-password", data={"token": token, "password": NEW_PASSWORD,
                                                   "csrf_token": csrf})
    assert r.status_code == 303 and r.headers["location"] == "/sites"
    assert (await client.get("/sites")).status_code == 200  # logged in

    # Logged out everywhere else; old password no longer works, new one does.
    assert (await other_device.get("/sites")).status_code == 303
    assert await log_in(app_client(), "ama@example.com", PASSWORD) == 400
    assert await log_in(app_client(), "ama@example.com", NEW_PASSWORD) == 303

    # The link works only once.
    assert (await client.get(link)).status_code == 400
    r = await client.post("/reset-password", data={"token": token, "password": NEW_PASSWORD,
                                                   "csrf_token": csrf})
    assert r.status_code == 400


async def test_reset_does_not_reveal_who_has_an_account(app_client: ClientFactory) -> None:
    await sign_up(app_client(), "ama@example.com")
    client = app_client()
    sent_before = len(client.outbox)

    known = await client.post("/forgot-password", data={
        "email": "ama@example.com", "csrf_token": await form_csrf(client, "/forgot-password")})
    unknown = await client.post("/forgot-password", data={
        "email": "nobody@example.com", "csrf_token": await form_csrf(client, "/forgot-password")})
    assert known.status_code == unknown.status_code == 200
    def same(text: str, email: str) -> str:
        return re.sub(r'nonce="[^"]+"', "", text.replace(email, "X"))

    assert same(known.text, "ama@example.com") == same(unknown.text, "nobody@example.com")
    assert len(client.outbox) == sent_before + 1  # only the real account got an email


async def test_expired_reset_link_is_refused(app_client: ClientFactory, db: Database) -> None:
    await sign_up(app_client(), "ama@example.com")
    client = app_client()
    await ask_reset(client, "ama@example.com")
    link = client.link_for("ama@example.com", "Reset your WebGuild password")
    async with db.session() as s:
        await s.execute(update(EmailToken).values(expires_at=utcnow() - timedelta(seconds=1)))
        await s.commit()
    r = await client.get(link)
    assert r.status_code == 400 and "expired" in r.text


async def test_reset_requests_are_rate_limited(app_client: ClientFactory) -> None:
    client = app_client()
    codes = [await ask_reset(client, "ama@example.com") for _ in range(6)]
    assert codes == [200] * 5 + [429]
