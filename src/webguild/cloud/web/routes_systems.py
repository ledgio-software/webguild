"""Systems (servers and computers with the WebGuild Agent): list, add, detail, settings."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Form, Request, Response
from fastapi.responses import FileResponse
from sqlalchemy import func, select

from webguild.cloud import agents
from webguild.cloud.models import Agent, Alert
from webguild.cloud.plans import get_plan
from webguild.cloud.tenancy import NotFound, get_owned, owned
from webguild.cloud.web.deps import DB, CsrfUser, User, app_state
from webguild.cloud.web.render import redirect, render, templates
from webguild.core.models import utcnow

router = APIRouter(prefix="/systems")
downloads = APIRouter()  # the agent's installers, for anyone (no secrets in them)

AGENT_FILES = {
    "webguild-agent-linux-x86_64": "application/octet-stream",
    "webguild-agent-linux-x86_64.sha256": "text/plain; charset=utf-8",
    "webguild-agent-linux-aarch64": "application/octet-stream",
    "webguild-agent-linux-aarch64.sha256": "text/plain; charset=utf-8",
    "WebGuildAgentSetup.exe": "application/vnd.microsoft.portable-executable",
}


def available_downloads(request: Request) -> set[str]:
    folder = app_state(request).settings.agent_downloads
    if folder is None:
        return set()
    return {name for name in AGENT_FILES if (folder / name).is_file()}


@downloads.get("/install-agent.sh", include_in_schema=False)
async def install_script(request: Request) -> Response:
    if "webguild-agent-linux-x86_64" not in available_downloads(request):
        raise NotFound
    script = templates.get_template("install-agent.sh").render(
        server=app_state(request).settings.base_url.rstrip("/"))
    return Response(script, media_type="text/plain; charset=utf-8")


@downloads.get("/download/agent/{name}", include_in_schema=False)
async def download(request: Request, name: str) -> Response:
    if name not in available_downloads(request):  # only known names: no path tricks
        raise NotFound
    folder = app_state(request).settings.agent_downloads
    assert folder is not None
    return FileResponse(folder / name, media_type=AGENT_FILES[name], filename=name)


async def _list(db: DB, org_id: str) -> list[Agent]:
    return list((await db.execute(owned(Agent, org_id).order_by(Agent.name))).scalars().all())


@router.get("")
async def list_systems(request: Request, db: DB, current: User) -> Response:
    systems = await _list(db, current.org.id)
    plan = get_plan(current.org.plan)
    return render(request, "systems.html", {
        "systems": systems, "can_add": len(systems) < plan.max_agents, "form": {},
    })


async def _detail(request: Request, db: DB, current: User, agent: Agent,
                  code: str | None = None, status_code: int = 200) -> Response:
    alerts = (await db.execute(
        owned(Alert, current.org.id).where(Alert.agent_id == agent.id)
        .order_by(Alert.created_at.desc()).limit(8))).scalars().all()
    return render(request, "system.html", {
        "agent": agent, "code": code, "alerts": alerts, "info": agents.summary(agent),
        "server": app_state(request).settings.base_url.rstrip("/"),
        "disk_choices": agents.DISK_CHOICES,
        "downloads": available_downloads(request),
    }, status_code=status_code)


@router.post("")
async def add_system(
    request: Request, db: DB, current: CsrfUser,
    name: Annotated[str, Form(max_length=200)] = "",
) -> Response:
    plan = get_plan(current.org.plan)

    async def error(message: str) -> Response:
        systems = await _list(db, current.org.id)
        return render(request, "systems.html", {
            "systems": systems, "can_add": len(systems) < plan.max_agents,
            "form": {"name": name}, "add_error": message,
        }, status_code=400)

    if not current.user.email_verified_at:
        return await error("Confirm your email before adding systems.")
    count = (await db.execute(select(func.count()).select_from(Agent)
                              .where(Agent.org_id == current.org.id))).scalar_one()
    if count >= plan.max_agents:
        return await error(f"The {plan.label} plan includes {plan.max_agents} "
                           f"system{'s' if plan.max_agents != 1 else ''}.")
    if not name.strip():
        return await error("Give the system a name, for example “Office server”.")
    agent = Agent(org_id=current.org.id, name=name.strip()[:200])
    code = agents.set_code(agent, utcnow())
    db.add(agent)
    await db.commit()
    return await _detail(request, db, current, agent, code)


@router.get("/{agent_id}")
async def system_detail(request: Request, db: DB, current: User, agent_id: str) -> Response:
    agent = await get_owned(db, Agent, current.org.id, agent_id)
    return await _detail(request, db, current, agent)


@router.post("/{agent_id}/code")
async def new_code(request: Request, db: DB, current: CsrfUser, agent_id: str) -> Response:
    """A fresh one-time code: to install for the first time, or to move to a new machine."""
    agent = await get_owned(db, Agent, current.org.id, agent_id)
    code = agents.set_code(agent, utcnow())
    await db.commit()
    return await _detail(request, db, current, agent, code)


@router.post("/{agent_id}/settings")
async def save_settings(
    request: Request, db: DB, current: CsrfUser, agent_id: str,
    name: Annotated[str, Form(max_length=200)] = "",
    services: Annotated[str, Form(max_length=5000)] = "",
    local_url: Annotated[str, Form(max_length=2048)] = "",
    disk_percent: Annotated[int, Form()] = 90,
) -> Response:
    agent = await get_owned(db, Agent, current.org.id, agent_id)
    names = [s.strip() for s in services.replace(",", "\n").splitlines() if s.strip()]
    local_url = local_url.strip()
    problem = None
    if not name.strip():
        problem = "Enter a name."
    elif len(names) > 50 or any(len(n) > 200 for n in names):
        problem = "Watch at most 50 services, with names under 200 characters."
    elif local_url and not local_url.startswith(("http://", "https://")):
        problem = "The local address must start with http:// or https://."
    elif disk_percent not in agents.DISK_CHOICES:
        problem = "Choose a disk warning level."
    if problem:
        return redirect(request, f"/systems/{agent.id}", flash=problem, kind="error")
    agent.name = name.strip()[:200]
    agent.watch_services = list(dict.fromkeys(names))
    agent.local_url = local_url or None
    agent.disk_percent = disk_percent
    agent.dirty = agent.last_seen_at is not None  # recheck problems with the new settings
    await db.commit()
    return redirect(request, f"/systems/{agent.id}", kind="success",
                    flash="Saved. The agent picks up the new settings within a minute.")


@router.post("/{agent_id}/delete")
async def delete_system(request: Request, db: DB, current: CsrfUser, agent_id: str) -> Response:
    agent = await get_owned(db, Agent, current.org.id, agent_id)
    await db.delete(agent)
    await db.commit()
    return redirect(request, "/systems", kind="success",
                    flash=f"{agent.name} was removed. Its agent can no longer send reports; "
                          "uninstall it from the machine.")
