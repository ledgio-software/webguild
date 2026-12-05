"""`webguild-cloud` command: run the web app and the worker, and admin tasks."""

from __future__ import annotations

import asyncio
import contextlib
import logging
from typing import Annotated

import typer
from rich.console import Console
from sqlalchemy import select

from webguild.cloud.alerts import make_mailer
from webguild.cloud.db import Database
from webguild.cloud.models import Organization, User
from webguild.cloud.plans import PLANS
from webguild.cloud.settings import get_settings
from webguild.cloud.worker import Worker

app = typer.Typer(name="webguild-cloud", help="WebGuild cloud service.", no_args_is_help=True)
console = Console()


@app.command()
def web(
    host: Annotated[str, typer.Option(help="Interface to listen on.")] = "127.0.0.1",
    port: Annotated[int, typer.Option(help="Port.")] = 8000,
    reload: Annotated[bool, typer.Option(help="Reload on code changes (development).")] = False,
) -> None:
    """Run the web dashboard."""
    import uvicorn

    uvicorn.run("webguild.cloud.web.app:create_app", factory=True, host=host, port=port,
                reload=reload, proxy_headers=True)


@app.command()
def worker() -> None:
    """Run the background worker (scheduled scans, uptime checks, alerts)."""
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)  # don't log every customer request
    settings = get_settings()

    async def main() -> None:
        db = Database(settings.database_url)
        if settings.auto_create_tables:
            await db.create_all()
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
def initdb() -> None:
    """Create the database tables."""
    async def main() -> None:
        db = Database(get_settings().database_url)
        await db.create_all()
        await db.dispose()

    asyncio.run(main())
    console.print("Tables created.")


@app.command("set-plan")
def set_plan(
    email: Annotated[str, typer.Argument(help="Email of any user in the organisation.")],
    plan: Annotated[str, typer.Argument(help=f"One of: {', '.join(PLANS)}")],
) -> None:
    """Change an organisation's plan (until billing exists)."""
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
                row.plan = plan
                await s.commit()
                return row.name
        finally:
            await db.dispose()

    name = asyncio.run(main())
    if name is None:
        console.print(f"[red]No user with email {email}.[/]")
        raise typer.Exit(1)
    console.print(f"{name} is now on the {PLANS[plan].label} plan.")


if __name__ == "__main__":
    app()
