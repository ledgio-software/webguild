"""`webguild-cloud` command: run the web app and the worker, and admin tasks."""

from __future__ import annotations

import asyncio
import contextlib
import logging
from typing import Annotated

import typer
from rich.console import Console
from sqlalchemy import select

from webguild.cloud import audit, billing, twofactor
from webguild.cloud import migrate as migrations
from webguild.cloud.alerts import Email, make_mailer
from webguild.cloud.db import Database
from webguild.cloud.models import Organization, User
from webguild.cloud.plans import PLANS
from webguild.cloud.security import end_all_sessions
from webguild.cloud.settings import get_settings
from webguild.cloud.worker import Worker

app = typer.Typer(name="webguild-cloud", help="WebGuild cloud service.", no_args_is_help=True)
console = Console()


@app.command()
def web(
    host: Annotated[str, typer.Option(help="Interface to listen on.")] = "127.0.0.1",
    port: Annotated[int, typer.Option(help="Port.")] = 8000,
    reload: Annotated[bool, typer.Option(help="Reload on code changes (development).")] = False,
    forwarded_allow_ips: Annotated[str, typer.Option(
        envvar="FORWARDED_ALLOW_IPS",
        help="Proxies whose X-Forwarded-For is trusted (comma-separated, or * when only the "
             "proxy can reach this port, as in the Docker setup).")] = "127.0.0.1",
) -> None:
    """Run the web dashboard."""
    import uvicorn

    uvicorn.run("webguild.cloud.web.app:create_app", factory=True, host=host, port=port,
                reload=reload, proxy_headers=True, forwarded_allow_ips=forwarded_allow_ips)


@app.command()
def worker() -> None:
    """Run the background worker (scheduled scans, uptime checks, alerts)."""
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)  # don't log every customer request
    settings = get_settings()

    async def main() -> None:
        db = Database(settings.database_url)
        if settings.auto_migrate:
            await db.migrate()
        w = Worker(db, settings, make_mailer(settings))
        stop = asyncio.Event()
        try:
            await w.run_forever(stop)
        finally:
            await w.aclose()
            await db.dispose()

    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(main())


@app.command()
def migrate() -> None:
    """Bring the database up to date. Run once per deploy, before starting the new version."""
    async def main() -> tuple[str | None, str | None, int]:
        settings = get_settings()
        db = Database(settings.database_url)
        try:
            before, _ = await migrations.status(db)
            await db.migrate()
            after, _ = await migrations.status(db)
            async with db.session() as s:
                upgraded = await twofactor.upgrade_stored(s, settings)
                await s.commit()
            return before, after, upgraded
        finally:
            await db.dispose()

    before, after, upgraded = asyncio.run(main())
    if before == after:
        console.print(f"Database already up to date ({after}).")
    else:
        console.print(f"Database migrated from {before or 'empty'} to {after}.")
    if upgraded:
        console.print(f"Re-encrypted {upgraded} stored secret(s) with AES-256-GCM.")


@app.command("make-migration")
def make_migration(
    message: Annotated[str, typer.Argument(help="Short description, e.g. 'add team invites'.")],
) -> None:
    """Development: write a migration for changes made in models.py."""
    async def main() -> None:
        db = Database(get_settings().database_url)
        try:
            await db.migrate()  # compare against an up-to-date database
            await migrations.make_migration(db, message)
        finally:
            await db.dispose()

    asyncio.run(main())
    console.print("Review the new file in src/webguild/cloud/migrations/versions/ before "
                  "committing it.")


@app.command("set-plan")
def set_plan(
    email: Annotated[str, typer.Argument(help="Email of any user in the organisation.")],
    plan: Annotated[str, typer.Argument(help=f"One of: {', '.join(PLANS)}")],
) -> None:
    """Set an organisation's plan by hand (e.g. our own accounts). It is never changed
    automatically by billing; pausing what is over the plan's limits still applies."""
    if plan not in PLANS:
        console.print(f"[red]Unknown plan {plan!r}.[/] Choose from {', '.join(PLANS)}.")
        raise typer.Exit(2)

    async def main() -> str | None:
        db = Database(get_settings().database_url)
        try:
            async with db.session() as s:
                row = (await s.execute(
                    select(Organization).join(User, User.org_id == Organization.id)
                    .where(User.email == email.strip().lower())
                )).scalar_one_or_none()
                if row is None:
                    return None
                await billing.set_plan(s, row, plan, actor="cli", reason="staff")
                row.billing_status = "manual" if plan != "free" else "none"
                row.renews = False
                await s.commit()
                return row.name
        finally:
            await db.dispose()

    name = asyncio.run(main())
    if name is None:
        console.print(f"[red]No user with email {email}.[/]")
        raise typer.Exit(1)
    console.print(f"{name} is now on the {PLANS[plan].label} plan.")


@app.command("make-admin")
def make_admin(
    email: Annotated[str, typer.Argument(help="Email of an existing account.")],
    remove: Annotated[bool, typer.Option("--remove", help="Take staff access away.")] = False,
) -> None:
    """Give an account access to the admin back office (WebGuild staff only)."""
    async def main() -> bool:
        db = Database(get_settings().database_url)
        try:
            async with db.session() as s:
                user = (await s.execute(
                    select(User).where(User.email == email.strip().lower())
                )).scalar_one_or_none()
                if user is None:
                    return False
                user.is_admin = not remove
                audit.record(s, "cli", "remove_admin" if remove else "make_admin",
                             org_id=user.org_id, user=user.email)
                await end_all_sessions(s, user)  # log in again with the new access
                await s.commit()
                return True
        finally:
            await db.dispose()

    if not asyncio.run(main()):
        console.print(f"[red]No user with email {email}.[/]")
        raise typer.Exit(1)
    console.print(f"{email} {'no longer has' if remove else 'now has'} admin access. "
                  "They need to log in again.")


@app.command("send-test-email")
def send_test_email(
    to: Annotated[str, typer.Argument(help="Address to send the test email to.")],
) -> None:
    """Check the SMTP settings by sending one email."""
    settings = get_settings()
    if not settings.smtp_host:
        console.print("[yellow]WEBGUILD_SMTP_HOST is not set:[/] emails only go to the log.")
        raise typer.Exit(1)
    email = Email(to=to, subject="WebGuild test email",
                  body="If you can read this, WebGuild can send emails.\n")
    try:
        asyncio.run(make_mailer(settings).send(email))
    except Exception as exc:
        console.print(f"[red]Sending failed:[/] {exc}")
        raise typer.Exit(1) from exc
    console.print(f"Sent to {to} through {settings.smtp_host}:{settings.smtp_port}.")


if __name__ == "__main__":
    app()
