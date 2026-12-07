"""The public /v1 API: Pulse check-ins and the WebGuild Agent.

A check-in URL needs no login: the secret token in the path is the credential. Jobs run
curl, wget, PowerShell or our Python helper, so the answers are plain text, every method
works (GET, POST, HEAD), and a wrong token gets the same 404 as an unknown path.
"""

from __future__ import annotations

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse
from pydantic import ValidationError
from sqlalchemy import select

from webguild.cloud import agents, audit, blocklist, pulse
from webguild.cloud.models import Agent, Heartbeat
from webguild.cloud.security import LoginLimiter, new_token, token_hash
from webguild.cloud.web.deps import DB, app_state, client_ip
from webguild.core.agent_report import (
    EnrollRequest,
    EnrollResponse,
    Inventory,
    Report,
    ReportAnswer,
)
from webguild.core.models import utcnow

router = APIRouter(prefix="/v1")

BODY_LIMIT = 10_000
# Limits: (count, seconds). One set per app, kept in the app's state.
LIMITS = {
    "ping": (60, 60),             # check-ins per heartbeat: more is a broken job
    "enroll": (10, 60 * 60),      # wrong enrolment codes per IP
    "report": (30, 60),           # reports per agent
    "inventory": (10, 60 * 60),   # package lists per agent
    "blocklist": (10, 60 * 60),   # botnet address lists per agent
}


def _limiter(request: Request, name: str) -> LoginLimiter:
    limiters: dict[str, LoginLimiter] = request.app.state.wg.api_limiters
    if name not in limiters:
        limiters[name] = LoginLimiter(*LIMITS[name])
    return limiters[name]

TEXT = "text/plain; charset=utf-8"


def _plain(text: str, status: int = 200) -> Response:
    return Response(text, status_code=status, media_type=TEXT,
                    headers={"Access-Control-Allow-Origin": "*"})


async def _message(request: Request) -> str:
    if request.method != "POST":
        return request.query_params.get("msg", "")[:pulse.MESSAGE_LIMIT]
    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) >= BODY_LIMIT:
            break
    return body[:BODY_LIMIT].decode("utf-8", errors="replace").strip()


async def _check_in(request: Request, db: DB, token: str, kind: str) -> Response:
    if len(token) > 64:
        return _plain("not found\n", 404)
    hb = (await db.execute(select(Heartbeat).where(Heartbeat.token == token))) \
        .scalar_one_or_none()
    if hb is None:
        return _plain("not found\n", 404)
    limiter = _limiter(request, "ping")
    if limiter.blocked(hb.id):  # keyed by real heartbeats only, so memory stays bounded
        return _plain("too many check-ins, slow down\n", 429)
    limiter.failed(hb.id)  # counts every check-in
    await pulse.record_ping(db, hb, kind, await _message(request), utcnow())
    await db.commit()
    return _plain("OK\n")


@router.api_route("/ping/{token}", methods=["GET", "POST", "HEAD"], include_in_schema=False)
async def ping(request: Request, db: DB, token: str) -> Response:
    return await _check_in(request, db, token, "ok")


@router.api_route("/ping/{token}/{kind}", methods=["GET", "POST", "HEAD"],
                  include_in_schema=False)
async def ping_kind(request: Request, db: DB, token: str, kind: str) -> Response:
    if kind not in ("fail", "start"):
        return _plain("not found\n", 404)
    return await _check_in(request, db, token, kind)


# ------------------------------------------------------------------------------ agents
#
# The agent sends JSON and gets JSON back. It enrols once with a one-time code, then sends
# a report every minute with its own token. The answer carries the customer's settings,
# as data: the cloud never tells an agent to run anything.

AGENT_BODY_LIMIT = 64_000
INVENTORY_BODY_LIMIT = 3_000_000  # 20,000 packages


def _json(data: dict[str, object], status: int = 200) -> Response:
    return JSONResponse(data, status_code=status)


async def _body(request: Request, limit: int = AGENT_BODY_LIMIT) -> bytes | None:
    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) > limit:
            return None
    return body


@router.post("/agent/enroll", include_in_schema=False)
async def agent_enroll(request: Request, db: DB) -> Response:
    ip = client_ip(request)
    failures = _limiter(request, "enroll")
    if failures.blocked(ip):
        return _json({"error": "Too many wrong codes. Try again in an hour."}, 429)
    body = await _body(request)
    try:
        req = EnrollRequest.model_validate_json(body or b"")
    except ValidationError:
        return _json({"error": "Bad request."}, 400)
    now = utcnow()
    agent = (await db.execute(select(Agent).where(
        Agent.enroll_code_hash == token_hash(agents.normalise_code(req.code))))) \
        .scalar_one_or_none()
    if agent is None or agent.enroll_expires_at is None or agent.enroll_expires_at < now:
        failures.failed(ip)
        return _json({"error": "This code is wrong or has expired. Make a new one in the "
                               "dashboard."}, 404)
    token = new_token()
    agent.token_hash = token_hash(token)  # a new enrolment replaces any older install
    agent.enroll_code_hash = None         # single use
    agent.enroll_expires_at = None
    agent.enrolled_at = now
    agent.hostname, agent.os = req.hostname, req.os
    agent.os_version, agent.agent_version = req.os_version, req.agent_version
    audit.record(db, f"agent:{agent.id}", "agent_enrolled", org_id=agent.org_id,
                 name=agent.name, hostname=req.hostname)
    await db.commit()
    return _json(EnrollResponse(agent_id=agent.id, name=agent.name, token=token,
                                config=agents.config_for(agent)).model_dump(mode="json"))


async def _agent(request: Request, db: DB) -> Agent | None:
    """The agent a Bearer token belongs to."""
    auth = request.headers.get("authorization", "")
    token = auth.removeprefix("Bearer ").strip() if auth.startswith("Bearer ") else ""
    if not token:
        return None
    return (await db.execute(select(Agent).where(Agent.token_hash == token_hash(token)))) \
        .scalar_one_or_none()


@router.post("/agent/inventory", include_in_schema=False)
async def agent_inventory(request: Request, db: DB) -> Response:
    """The installed-package list (a few times a day at most): checked by the worker."""
    agent = await _agent(request, db)
    if agent is None:
        return _json({"error": "This agent is not registered. Enrol it again."}, 401)
    limiter = _limiter(request, "inventory")
    if limiter.blocked(agent.id):
        return _json({"error": "Too many package lists."}, 429)
    limiter.failed(agent.id)
    body = await _body(request, INVENTORY_BODY_LIMIT)
    if body is None:
        return _json({"error": "Package list too large."}, 413)
    try:
        inv = Inventory.model_validate_json(body)
    except ValidationError:
        return _json({"error": "Bad package list."}, 400)
    agent.inventory = inv.model_dump(mode="json")
    agent.inventory_at = utcnow()
    agent.vulns_checked_at = None  # check the new list soon
    await db.commit()
    return _json({"ok": True, "packages": len(inv.packages)})


@router.get("/agent/blocklist", include_in_schema=False)
async def agent_blocklist(request: Request, db: DB) -> Response:
    """Botnet control server addresses, for the agent to check its own connections against
    on the machine (see cloud/blocklist.py). Fetched by agents every few hours."""
    agent = await _agent(request, db)
    if agent is None:
        return _json({"error": "This agent is not registered. Enrol it again."}, 401)
    limiter = _limiter(request, "blocklist")
    if limiter.blocked(agent.id):
        return _json({"error": "Too many requests."}, 429)
    limiter.failed(agent.id)
    state = app_state(request)
    ips, fetched = await blocklist.addresses(db, state.network.client,
                                             state.settings.botnet_feed, utcnow())
    await db.commit()
    return _json({"ips": ips, "fetched_at": fetched.isoformat() if fetched else None})


@router.post("/agent/report", include_in_schema=False)
async def agent_report(request: Request, db: DB) -> Response:
    agent = await _agent(request, db)
    if agent is None:  # unknown, or removed from the dashboard: the agent should stop
        return _json({"error": "This agent is not registered. Enrol it again."}, 401)
    limiter = _limiter(request, "report")
    if limiter.blocked(agent.id):
        return _json({"error": "Too many reports."}, 429)
    limiter.failed(agent.id)
    body = await _body(request)
    if body is None:
        return _json({"error": "Report too large."}, 413)
    try:
        report = Report.model_validate_json(body)
    except ValidationError:
        return _json({"error": "Bad report."}, 400)
    agents.record_report(agent, report, utcnow())
    await db.commit()
    problems = [p.get("text", "") for p in (agent.issues or {}).values()]
    if agent.state == "offline":
        problems = []  # it is reporting again; the worker updates the state shortly
    return _json(ReportAnswer(config=agents.config_for(agent), problems=problems[:20])
                 .model_dump(mode="json"))
