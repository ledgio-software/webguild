"""Admin back office: staff only, every action audited."""

from __future__ import annotations

from sqlalchemy import select, update

from tests.cloud.conftest import ClientFactory, add_site, form_csrf, sign_up
from webguild.cloud.db import Database
from webguild.cloud.models import AuditLog, Organization, User
from webguild.core.models import utcnow

PAGES = ["/admin", "/admin/orgs", "/admin/problems", "/admin/audit"]


async def make_staff(db: Database, email: str, *, two_factor: bool = True) -> None:
    async with db.session() as s:
        await s.execute(update(User).where(User.email == email).values(
            is_admin=True, totp_enabled_at=utcnow() if two_factor else None))
        await s.commit()


async def org_of(db: Database, email: str) -> Organization:
    async with db.session() as s:
        return (await s.execute(
            select(Organization).join(User, User.org_id == Organization.id)
            .where(User.email == email))).scalar_one()


async def audit_actions(db: Database) -> list[str]:
    async with db.session() as s:
        return [a.action for a in (await s.execute(
            select(AuditLog).order_by(AuditLog.created_at))).scalars()]


async def test_customers_cannot_see_admin_pages(app_client: ClientFactory, db: Database) -> None:
    anonymous = app_client()
    for page in PAGES:
        assert (await anonymous.get(page)).status_code == 303  # to login

    customer = app_client()
    await sign_up(customer, "ama@example.com")
    org = await org_of(db, "ama@example.com")
    for page in [*PAGES, f"/admin/orgs/{org.id}"]:
        assert (await customer.get(page)).status_code == 404, page
    csrf = await form_csrf(customer, "/sites")
    r = await customer.post(f"/admin/orgs/{org.id}/plan", data={"plan": "agency",
                                                               "csrf_token": csrf})
    assert r.status_code == 404
    assert (await org_of(db, "ama@example.com")).plan == "free"


async def test_staff_can_find_and_help_customers(app_client: ClientFactory, db: Database) -> None:
    customer = app_client()
    csrf = await sign_up(customer, "ama@example.com", org="Ama Bakery")
    await add_site(customer, csrf, "https://bakery.example.com")
    org = await org_of(db, "ama@example.com")

    staff = app_client()
    await sign_up(staff, "staff@webguild.example.com", org="WebGuild")
    await make_staff(db, "staff@webguild.example.com")

    for page in PAGES:
        assert (await staff.get(page)).status_code == 200, page
    overview = await staff.get("/admin")
    assert "Customers" in overview.text
    for q in ("bakery", "ama@example", "bakery.example.com"):
        page = (await staff.get("/admin/orgs", params={"q": q})).text
        assert "Ama Bakery" in page, q
    assert "Ama Bakery" not in (await staff.get("/admin/orgs", params={"q": "zzz"})).text

    detail = await staff.get(f"/admin/orgs/{org.id}")
    assert detail.status_code == 200 and "bakery.example.com" in detail.text
    staff_csrf = await form_csrf(staff, f"/admin/orgs/{org.id}")

    # Change plan: needs the CSRF token, then works and is audited.
    r = await staff.post(f"/admin/orgs/{org.id}/plan", data={"plan": "pro"})
    assert r.status_code == 403
    r = await staff.post(f"/admin/orgs/{org.id}/plan", data={"plan": "pro",
                                                            "csrf_token": staff_csrf})
    assert r.status_code == 303 and (await org_of(db, "ama@example.com")).plan == "pro"

    # Log the customer out everywhere.
    async with db.session() as s:
        user_id = (await s.execute(
            select(User.id).where(User.email == "ama@example.com"))).scalar_one()
    r = await staff.post(f"/admin/orgs/{org.id}/users/{user_id}/logout",
                         data={"csrf_token": staff_csrf})
    assert r.status_code == 303
    assert (await customer.get("/sites")).status_code == 303  # logged out

    actions = await audit_actions(db)
    assert actions.count("view_org") == 2
    assert "change_plan" in actions and "logout_everywhere" in actions
    assert "change_plan" in (await staff.get("/admin/audit")).text.replace(" ", "_")


async def test_staff_can_confirm_an_email(app_client: ClientFactory, db: Database) -> None:
    await sign_up(app_client(), "ama@example.com", confirm=False)
    org = await org_of(db, "ama@example.com")
    staff = app_client()
    await sign_up(staff, "staff@webguild.example.com", org="WebGuild")
    await make_staff(db, "staff@webguild.example.com")
    csrf = await form_csrf(staff, f"/admin/orgs/{org.id}")
    async with db.session() as s:
        user_id = (await s.execute(
            select(User.id).where(User.email == "ama@example.com"))).scalar_one()

    # A user ID from another organisation is refused.
    staff_org = await org_of(db, "staff@webguild.example.com")
    r = await staff.post(f"/admin/orgs/{staff_org.id}/users/{user_id}/confirm-email",
                         data={"csrf_token": csrf})
    assert r.status_code == 404

    r = await staff.post(f"/admin/orgs/{org.id}/users/{user_id}/confirm-email",
                         data={"csrf_token": csrf})
    assert r.status_code == 303
    async with db.session() as s:
        user = await s.get(User, user_id)
        assert user is not None and user.email_verified_at is not None
    assert "confirm_email" in await audit_actions(db)
