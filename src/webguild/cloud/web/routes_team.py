"""Team members: the owner invites people by email; members can leave.

Roles: the owner manages the team and can delete the account; members manage sites.
Team size comes from the plan (owner included). An email address belongs to one account.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Annotated
from urllib.parse import urlencode

from fastapi import APIRouter, BackgroundTasks, Depends, Form, Request, Response
from sqlalchemy import func, select

from webguild.cloud import accounts
from webguild.cloud.alerts import Email
from webguild.cloud.models import Invite, Organization, User
from webguild.cloud.plans import get_plan
from webguild.cloud.security import (
    SESSION_COOKIE,
    CurrentUser,
    create_session,
    hash_password,
    new_token,
    password_problem,
    token_hash,
)
from webguild.cloud.tenancy import get_owned, owned
from webguild.cloud.web.deps import DB, CsrfUser, MaybeUser, anon_csrf, app_state
from webguild.cloud.web.deps import User as LoggedIn
from webguild.cloud.web.render import redirect, render
from webguild.cloud.web.routes_auth import _login_response, _normalise_email
from webguild.core.models import utcnow

router = APIRouter()

INVITE_LIFETIME = timedelta(days=7)


async def _team(db: DB, org_id: str) -> tuple[list[User], list[Invite]]:
    members = list((await db.execute(
        owned(User, org_id).order_by(User.created_at))).scalars())
    invites = list((await db.execute(
        owned(Invite, org_id).where(Invite.expires_at > utcnow())
        .order_by(Invite.created_at))).scalars())
    return members, invites


async def _seats_left(db: DB, org: Organization) -> int:
    members, invites = await _team(db, org.id)
    return get_plan(org.plan).max_members - len(members) - len(invites)


def _owner_only(request: Request, current: CurrentUser) -> Response | None:
    if current.user.role != "owner":
        return redirect(request, "/team", flash="Only the account owner can change the team.",
                        kind="error")
    return None


@router.get("/team")
async def team(request: Request, db: DB, current: LoggedIn) -> Response:
    members, invites = await _team(db, current.org.id)
    plan = get_plan(current.org.plan)
    return render(request, "team.html", {
        "members": members, "invites": invites, "max_members": plan.max_members,
        "seats_left": plan.max_members - len(members) - len(invites),
        "is_owner": current.user.role == "owner", "form": {},
    })


@router.post("/team/invite")
async def invite(
    request: Request, db: DB, current: CsrfUser, background: BackgroundTasks,
    email: Annotated[str, Form(max_length=320)] = "",
) -> Response:
    if denied := _owner_only(request, current):
        return denied
    clean = _normalise_email(email)
    if not clean:
        return redirect(request, "/team", flash="Enter a valid email address.", kind="error")
    if (await db.execute(select(User.id).where(User.email == clean))).first():
        return redirect(request, "/team", kind="error",
                        flash=f"{clean} already has a WebGuild account. For now, an email "
                              "address can belong to one account only.")
    existing = (await db.execute(
        owned(Invite, current.org.id).where(Invite.email == clean))).scalar_one_or_none()
    if existing is None and await _seats_left(db, current.org) <= 0:
        plan = get_plan(current.org.plan)
        return redirect(request, "/team", kind="error",
                        flash=f"The {plan.label} plan includes {plan.max_members} "
                              f"team member{'s' if plan.max_members != 1 else ''}.")

    token = new_token()
    if existing is None:
        existing = Invite(org_id=current.org.id, email=clean)
        db.add(existing)
    existing.token_hash = token_hash(token)
    existing.invited_by = current.user.email
    existing.created_at = utcnow()
    existing.expires_at = utcnow() + INVITE_LIFETIME
    await db.commit()

    settings = app_state(request).settings
    link = f"{settings.base_url.rstrip('/')}/invite?{urlencode({'token': token})}"
    inviter = current.user.name or current.user.email
    background.add_task(accounts.send_quietly, app_state(request).mailer, Email(
        to=clean, subject=f"{inviter} invited you to {current.org.name} on WebGuild",
        body=(f"{inviter} invited you to join {current.org.name} on WebGuild, which watches "
              "websites for downtime and security problems.\n\n"
              f"Open this link to accept and choose a password:\n\n{link}\n\n"
              "The link works for 7 days. If you were not expecting this, ignore it.\n"),
    ))
    return redirect(request, "/team", flash=f"Invitation sent to {clean}.", kind="success")


@router.post("/team/invites/{invite_id}/cancel")
async def cancel_invite(
    request: Request, db: DB, current: CsrfUser, invite_id: str
) -> Response:
    if denied := _owner_only(request, current):
        return denied
    row = await get_owned(db, Invite, current.org.id, invite_id)
    await db.delete(row)
    await db.commit()
    return redirect(request, "/team", flash=f"Invitation to {row.email} cancelled.",
                    kind="success")


@router.post("/team/members/{user_id}/remove")
async def remove_member(
    request: Request, db: DB, current: CsrfUser, user_id: str
) -> Response:
    if denied := _owner_only(request, current):
        return denied
    member = await get_owned(db, User, current.org.id, user_id)
    if member.id == current.user.id:
        return redirect(request, "/team", kind="error",
                        flash="You can't remove yourself. To close the account, delete it "
                              "on the Account page.")
    await db.delete(member)  # their sessions go with them
    await db.commit()
    return redirect(request, "/team", flash=f"{member.email} was removed from the team.",
                    kind="success")


@router.post("/team/leave")
async def leave(request: Request, db: DB, current: CsrfUser) -> Response:
    if current.user.role == "owner":
        return redirect(request, "/team", kind="error",
                        flash="The owner can't leave. Delete the account instead.")
    if current.user.is_admin:
        return redirect(request, "/team", kind="error", flash="Remove staff access first.")
    await db.delete(current.user)
    await db.commit()
    response = redirect(request, "/scan", kind="success",
                        flash=f"You left {current.org.name}. Your login was deleted.")
    response.delete_cookie(SESSION_COOKIE)
    return response


# ------------------------------------------------------------------------------ accepting


async def _find_invite(db: DB, token: str) -> tuple[Invite, Organization] | None:
    if not token or len(token) > 100:
        return None
    row = (await db.execute(
        select(Invite, Organization).join(Organization, Organization.id == Invite.org_id)
        .where(Invite.token_hash == token_hash(token), Invite.expires_at > utcnow())
    )).first()
    return (row[0], row[1]) if row else None


@router.get("/invite")
async def invite_page(request: Request, db: DB, current: MaybeUser, token: str = "") -> Response:
    found = await _find_invite(db, token)
    if found is None:
        return render(request, "error.html", {
            "message": "This invitation has expired or was cancelled. Ask for a new one."},
            status_code=400)
    invite_row, org = found
    if current:
        return render(request, "error.html", {
            "message": f"You are logged in as {current.user.email}. Log out, then open the "
                       "invitation link again."}, status_code=400)
    return render(request, "invite.html", {"invite": invite_row, "org": org, "token": token})


@router.post("/invite", dependencies=[Depends(anon_csrf)])
async def accept_invite(
    request: Request, db: DB,
    token: Annotated[str, Form(max_length=100)] = "",
    name: Annotated[str, Form(max_length=200)] = "",
    password: Annotated[str, Form(max_length=256)] = "",
) -> Response:
    found = await _find_invite(db, token)
    if found is None:
        return render(request, "error.html", {
            "message": "This invitation has expired or was cancelled. Ask for a new one."},
            status_code=400)
    invite_row, org = found
    if problem := password_problem(password):
        return render(request, "invite.html", {
            "invite": invite_row, "org": org, "token": token, "error": problem,
            "name": name}, status_code=400)
    if (await db.execute(select(User.id).where(User.email == invite_row.email))).first():
        return render(request, "error.html", {
            "message": f"{invite_row.email} already has a WebGuild account."}, status_code=400)
    members = (await db.execute(
        select(func.count()).select_from(User).where(User.org_id == org.id))).scalar_one()
    if members >= get_plan(org.plan).max_members:
        return render(request, "error.html", {
            "message": f"{org.name}'s team is full. Ask the owner for room."}, status_code=400)

    user = User(org_id=org.id, email=invite_row.email, name=name.strip(), role="member",
                password_hash=hash_password(password),
                email_verified_at=utcnow())  # they opened the link we emailed
    db.add(user)
    await db.delete(invite_row)
    await db.flush()
    session_token = await create_session(db, user, app_state(request).settings.session_days)
    return _login_response(request, session_token, flash=f"Welcome to {org.name}!")
