"""Team members, data export and account deletion."""

from __future__ import annotations

import json

from sqlalchemy import func, select, update

from tests.cloud.conftest import PASSWORD, Client, ClientFactory, add_site, form_csrf, sign_up
from webguild.cloud import audit
from webguild.cloud.db import Database
from webguild.cloud.models import AuditLog, Invite, Organization, Site, User

BOB = "bob@example.com"


async def set_plan(db: Database, plan: str) -> None:
    async with db.session() as s:
        await s.execute(update(Organization).values(plan=plan))
        await s.commit()


async def invite(client: Client, csrf: str, email: str) -> str:
    r = await client.post("/team/invite", data={"email": email, "csrf_token": csrf})
    assert r.status_code == 303
    return (await client.get("/team")).text


async def accept(client: Client, link: str) -> int:
    csrf = await form_csrf(client, link)
    r = await client.post("/invite", data={"token": link.split("token=", 1)[1], "name": "Bob",
                                           "password": PASSWORD, "csrf_token": csrf})
    return r.status_code


async def count(db: Database, model) -> int:
    async with db.session() as s:
        return (await s.execute(select(func.count()).select_from(model))).scalar_one()


async def test_free_plan_is_one_person(app_client: ClientFactory) -> None:
    owner = app_client()
    csrf = await sign_up(owner, "ama@example.com")
    await owner.post("/team/invite", data={"email": BOB, "csrf_token": csrf})
    assert not [e for e in owner.outbox if e.to == BOB]
    assert "includes 1 team member" in (await owner.get("/team")).text


async def test_invite_accept_and_remove(app_client: ClientFactory, db: Database) -> None:
    owner = app_client()
    csrf = await sign_up(owner, "ama@example.com", org="Ama Bakery")
    await add_site(owner, csrf, "https://bakery.example.com")
    await set_plan(db, "pro")

    page = await invite(owner, csrf, BOB)
    assert BOB in page and "Invited" in page
    link = owner.link_for(BOB, "invited you to Ama Bakery")

    bob = app_client()
    assert "Join Ama Bakery" in (await bob.get(link)).text
    assert await accept(bob, link) == 303
    assert "bakery.example.com" in (await bob.get("/sites")).text  # sees the team's sites
    # The link works once.
    late = app_client()
    assert (await late.get(link)).status_code == 400
    r = await late.post("/invite", data={"token": link.split("token=", 1)[1],
                                         "password": PASSWORD,
                                         "csrf_token": await form_csrf(late, "/login")})
    assert r.status_code == 400

    # Members can't change the team or delete the account.
    bob_csrf = await form_csrf(bob, "/team")
    await bob.post("/team/invite", data={"email": "eve@example.com", "csrf_token": bob_csrf})
    assert not [e for e in bob.outbox if e.to == "eve@example.com"]
    r = await bob.post("/account/delete", data={"confirm": "Ama Bakery", "password": PASSWORD,
                                                "csrf_token": bob_csrf})
    assert r.status_code == 303 and await count(db, Organization) == 1

    async with db.session() as s:
        bob_id = (await s.execute(select(User.id).where(User.email == BOB))).scalar_one()
    r = await owner.post(f"/team/members/{bob_id}/remove", data={"csrf_token": csrf})
    assert r.status_code == 303
    assert (await bob.get("/sites")).status_code == 303  # logged out, login gone
    assert await count(db, User) == 1


async def test_team_size_follows_the_plan(app_client: ClientFactory, db: Database) -> None:
    owner = app_client()
    csrf = await sign_up(owner, "ama@example.com")
    await set_plan(db, "pro")  # 3 people
    await invite(owner, csrf, "one@example.com")
    await invite(owner, csrf, "two@example.com")
    page = await invite(owner, csrf, "three@example.com")
    assert "three@example.com" not in page

    # Cancelling an invitation frees the seat.
    async with db.session() as s:
        invite_id = (await s.execute(
            select(Invite.id).where(Invite.email == "two@example.com"))).scalar_one()
    await owner.post(f"/team/invites/{invite_id}/cancel", data={"csrf_token": csrf})
    assert "three@example.com" in await invite(owner, csrf, "three@example.com")


async def test_other_accounts_cannot_touch_the_team(
    app_client: ClientFactory, db: Database
) -> None:
    alice = app_client()
    alice_csrf = await sign_up(alice, "alice@example.com", org="Alice Ltd")
    await set_plan(db, "pro")
    await invite(alice, alice_csrf, BOB)
    mallory = app_client()
    m_csrf = await sign_up(mallory, "mallory@example.com", org="Mallory Ltd")
    async with db.session() as s:
        invite_id = (await s.execute(select(Invite.id))).scalar_one()
        alice_id = (await s.execute(
            select(User.id).where(User.email == "alice@example.com"))).scalar_one()
    r = await mallory.post(f"/team/invites/{invite_id}/cancel", data={"csrf_token": m_csrf})
    assert r.status_code == 404
    r = await mallory.post(f"/team/members/{alice_id}/remove", data={"csrf_token": m_csrf})
    assert r.status_code == 404
    # An email that already has an account can't be invited elsewhere.
    await set_plan(db, "pro")
    await mallory.post("/team/invite", data={"email": "alice@example.com",
                                             "csrf_token": m_csrf})
    assert "already has a WebGuild account" in (await mallory.get("/team")).text


async def test_member_can_leave(app_client: ClientFactory, db: Database) -> None:
    owner = app_client()
    csrf = await sign_up(owner, "ama@example.com")
    await set_plan(db, "pro")
    await invite(owner, csrf, BOB)
    bob = app_client()
    await accept(bob, owner.link_for(BOB, "invited you"))
    r = await bob.post("/team/leave", data={"csrf_token": await form_csrf(bob, "/team")})
    assert r.status_code == 303 and await count(db, User) == 1
    r = await owner.post("/team/leave", data={"csrf_token": csrf})  # the owner can't
    assert await count(db, User) == 1


# ------------------------------------------------------------------------------ data rights


async def test_export_has_the_data_and_no_secrets(app_client: ClientFactory) -> None:
    client = app_client()
    csrf = await sign_up(client, "ama@example.com", org="Ama Bakery")
    await add_site(client, csrf, "https://bakery.example.com")
    r = await client.get("/account/export")
    assert r.status_code == 200
    assert "attachment" in r.headers["content-disposition"]
    assert "webguild-ama-bakery-" in r.headers["content-disposition"]
    data = json.loads(r.text)
    assert data["organization"]["name"] == "Ama Bakery"
    assert data["users"][0]["email"] == "ama@example.com"
    assert data["sites"][0]["url"] == "https://bakery.example.com"
    for secret_field in ("password", "hash", "totp", "recovery", "token", "csrf", "argon"):
        assert secret_field not in r.text.lower(), secret_field


async def test_owner_deletes_everything(app_client: ClientFactory, db: Database) -> None:
    owner = app_client()
    csrf = await sign_up(owner, "ama@example.com", org="Ama Bakery")
    await add_site(owner, csrf, "https://bakery.example.com")
    await set_plan(db, "pro")
    await invite(owner, csrf, BOB)
    bob = app_client()
    await accept(bob, owner.link_for(BOB, "invited you"))
    async with db.session() as s:  # a staff action on this account, naming the customer
        org_id = (await s.execute(select(Organization.id))).scalar_one()
        audit.record(s, "staff@webguild.example.com", "confirm_email", org_id=org_id,
                     user="ama@example.com")
        await s.commit()

    for wrong in ({"confirm": "Ama", "password": PASSWORD},
                  {"confirm": "Ama Bakery", "password": "wrong password"}):
        r = await owner.post("/account/delete", data={**wrong, "csrf_token": csrf})
        assert r.status_code == 303 and await count(db, Organization) == 1

    sent_before = len(owner.outbox)
    r = await owner.post("/account/delete", data={"confirm": "Ama Bakery", "password": PASSWORD,
                                                  "csrf_token": csrf})
    assert r.status_code == 303 and r.headers["location"] == "/scan"
    for model in (Organization, User, Site):
        assert await count(db, model) == 0, model
    assert (await owner.get("/sites")).status_code == 303
    assert (await bob.get("/sites")).status_code == 303
    goodbye = {e.to for e in owner.outbox[sent_before:] if "was deleted" in e.subject}
    assert goodbye == {"ama@example.com", BOB}

    async with db.session() as s:  # the audit log stays, without the customer's details
        entries = (await s.execute(select(AuditLog))).scalars().all()
    assert {e.action for e in entries} == {"confirm_email", "account_deleted"}
    assert all(e.detail == {} for e in entries)
