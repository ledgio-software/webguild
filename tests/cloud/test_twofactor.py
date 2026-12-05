"""Two-factor login: setup, login, no replays, recovery codes, staff must use it."""

from __future__ import annotations

import re
import time

import pyotp
import pytest
from sqlalchemy import select, update

from tests.cloud.conftest import PASSWORD, ClientFactory, form_csrf, sign_up
from webguild.cloud import twofactor
from webguild.cloud.db import Database
from webguild.cloud.models import User
from webguild.cloud.settings import CloudSettings
from webguild.cloud.web.app import create_app

KEY_RE = re.compile(r'<code class="key">([A-Z2-7]+)</code>')
CODES_RE = re.compile(r"<li><code>([0-9a-f]{5}-[0-9a-f]{5})</code></li>")


def code_at(secret: str, steps_ahead: int = 0) -> str:
    return pyotp.TOTP(secret).generate_otp(int(time.time() // 30) + steps_ahead)


async def enable(client, csrf: str) -> tuple[str, list[str]]:
    """Turn two-factor on through the pages. Returns (secret, recovery codes)."""
    await client.post("/account/2fa/start", data={"csrf_token": csrf})
    page = (await client.get("/account")).text
    assert "<svg" in page  # the QR code
    secret = KEY_RE.search(page).group(1)
    r = await client.post("/account/2fa/confirm", data={"code": "000000", "csrf_token": csrf})
    assert r.status_code == 303  # wrong code: back to the page with a message
    r = await client.post("/account/2fa/confirm", data={"code": code_at(secret),
                                                       "csrf_token": csrf})
    assert r.status_code == 200 and "Save these recovery codes" in r.text
    codes = CODES_RE.findall(r.text)
    assert len(codes) == 10
    return secret, codes


async def password_step(client, email: str = "ama@example.com") -> None:
    token = await form_csrf(client, "/login")
    r = await client.post("/login", data={"email": email, "password": PASSWORD,
                                          "csrf_token": token})
    assert r.status_code == 303 and r.headers["location"] == "/login/2fa"


async def code_step(client, code: str) -> int:
    token = await form_csrf(client, "/login/2fa")
    r = await client.post("/login/2fa", data={"code": code, "csrf_token": token})
    return r.status_code


async def test_setup_and_login(app_client: ClientFactory, db: Database) -> None:
    client = app_client()
    csrf = await sign_up(client, "ama@example.com")
    secret, codes = await enable(client, csrf)

    async with db.session() as s:
        user = (await s.execute(select(User))).scalar_one()
    assert user.totp_secret and secret not in user.totp_secret  # stored encrypted
    assert codes[0] not in user.recovery_codes  # stored hashed

    other = app_client()
    await password_step(other)
    assert (await other.get("/sites")).status_code == 303  # password alone: not logged in
    assert await code_step(other, "123456") == 400
    used, older = code_at(secret, 1), code_at(secret)
    assert await code_step(other, used) == 303  # next step: clock drift is ok
    assert (await other.get("/sites")).status_code == 200

    # The same code cannot be used again (replay), nor an older one.
    third = app_client()
    await password_step(third)
    assert await code_step(third, used) == 400
    assert await code_step(third, older) == 400

    # A recovery code works once.
    assert await code_step(third, codes[0].upper()) == 303
    fourth = app_client()
    await password_step(fourth)
    assert await code_step(fourth, codes[0]) == 400


async def test_too_many_wrong_codes_end_the_attempt(app_client: ClientFactory) -> None:
    client = app_client()
    await enable(client, await sign_up(client, "ama@example.com"))
    attacker = app_client()
    await password_step(attacker)
    statuses = [await code_step(attacker, f"{i:06d}") for i in range(10)]
    assert statuses[:10].count(400) == 10
    token = await form_csrf(attacker, "/login")  # any page; then try the code page again
    r = await attacker.post("/login/2fa", data={"code": "000000", "csrf_token": token})
    assert r.status_code == 303 and r.headers["location"] == "/login"


async def test_password_reset_still_needs_the_code(app_client: ClientFactory) -> None:
    client = app_client()
    await enable(client, await sign_up(client, "ama@example.com"))
    visitor = app_client()
    token = await form_csrf(visitor, "/forgot-password")
    await visitor.post("/forgot-password", data={"email": "ama@example.com",
                                                 "csrf_token": token})
    link = visitor.link_for("ama@example.com", "Reset your WebGuild password")
    csrf = await form_csrf(visitor, link)
    r = await visitor.post("/reset-password", data={
        "token": link.split("token=", 1)[1], "password": "another long password",
        "csrf_token": csrf})
    assert r.status_code == 303 and r.headers["location"] == "/login/2fa"
    assert (await visitor.get("/sites")).status_code == 303


async def test_turning_off_needs_a_code(app_client: ClientFactory, db: Database) -> None:
    client = app_client()
    csrf = await sign_up(client, "ama@example.com")
    secret, _ = await enable(client, csrf)
    await client.post("/account/2fa/disable", data={"code": "111111", "csrf_token": csrf})
    async with db.session() as s:
        assert (await s.execute(select(User))).scalar_one().totp_enabled_at is not None
    await client.post("/account/2fa/disable", data={"code": code_at(secret, 1),
                                                    "csrf_token": csrf})
    async with db.session() as s:
        user = (await s.execute(select(User))).scalar_one()
    assert user.totp_enabled_at is None and user.totp_secret is None


async def test_staff_need_two_factor(app_client: ClientFactory, db: Database) -> None:
    client = app_client()
    csrf = await sign_up(client, "staff@webguild.example.com")
    async with db.session() as s:
        await s.execute(update(User).values(is_admin=True))
        await s.commit()
    r = await client.get("/admin")
    assert r.status_code == 303 and r.headers["location"] == "/account"

    secret, _ = await enable(client, csrf)
    assert (await client.get("/admin")).status_code == 200
    # Staff cannot switch it off.
    await client.post("/account/2fa/disable", data={"code": code_at(secret, 1),
                                                    "csrf_token": csrf})
    async with db.session() as s:
        assert (await s.execute(select(User))).scalar_one().totp_enabled_at is not None


def test_production_needs_a_secret_key(settings: CloudSettings) -> None:
    settings.secure_cookies = True
    settings.secret_key = None
    with pytest.raises(twofactor.SecretKeyMissing):
        create_app(settings)
