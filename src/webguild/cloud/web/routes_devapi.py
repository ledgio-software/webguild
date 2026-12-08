"""The developer API: everything in the dashboard, as JSON, for the customer's own code.

Authentication is an API key in the ``Authorization: Bearer wg_...`` header (keys are made on
the Developers page). Every query is limited to the key's organization, exactly like the
dashboard; a row in another organization is "not found". Errors are always
``{"error": {"code": ..., "message": ...}}``. No cookies and no CORS: keys are for servers,
not for code running in a visitor's browser.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from webguild.cloud import apikeys, decisions, kev, security_events, vulns
from webguild.cloud.db import Base
from webguild.cloud.models import (
    Agent,
    Alert,
    ApiKey,
    FindingRow,
    Heartbeat,
    Organization,
    Scan,
    Site,
)
from webguild.cloud.plans import Plan, get_plan
from webguild.cloud.security import LoginLimiter, new_token
from webguild.cloud.tenancy import owned
from webguild.cloud.web.deps import DB, app_state, client_ip, target_problem
from webguild.cloud.web.routes_heartbeats import ping_url
from webguild.cloud.web.routes_sites import quantum_state
from webguild.core import lockfiles
from webguild.core.agent_report import Inventory, Package
from webguild.core.config import SiteConfig
from webguild.core.models import utcnow

router = APIRouter(prefix="/v1")

RATE_WINDOW = 60  # seconds
WRITE: dict[str, Any] = {"x-scope": "write"}  # shown on the docs page


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str,
                 headers: dict[str, str] | None = None):
        super().__init__(message)
        self.status, self.code, self.message, self.headers = status, code, message, headers


def error_response(exc: ApiError) -> Response:
    return JSONResponse({"error": {"code": exc.code, "message": exc.message}},
                        status_code=exc.status, headers=exc.headers)


NOT_FOUND = ApiError(404, "not_found", "No such item in your account.")


# ------------------------------------------------------------------------------ auth


@dataclass
class Caller:
    key: ApiKey
    org: Organization
    plan: Plan


def _limiter(request: Request, kind: str, plan: Plan, per_minute: int) -> LoginLimiter:
    limiters: dict[str, LoginLimiter] = app_state(request).api_limiters
    name = f"{kind}:{plan.name}"
    if name not in limiters:
        limiters[name] = LoginLimiter(per_minute, RATE_WINDOW)
    return limiters[name]


async def _caller(request: Request, db: DB, *, protect: bool) -> Caller:
    key = apikeys.from_header(request.headers.get("Authorization"))
    row = await apikeys.find(db, key) if key else None
    org = await db.get(Organization, row.org_id) if row else None
    if row is None or org is None:
        if key is not None:  # a key was presented but did not match: log the probe
            security_events.record(
                db, app_state(request).settings, kind=security_events.BAD_API_KEY,
                ip=client_ip(request), prefix=key[:apikeys.PREFIX_LENGTH],
                path=request.url.path, method=request.method)
            await db.commit()
        raise ApiError(401, "unauthorized",
                       "Send a valid API key: Authorization: Bearer wg_...",
                       {"WWW-Authenticate": "Bearer"})
    if row.scope == "protect" and not protect:
        raise ApiError(403, "protect_only_key",
                       "This key can only use /v1/protect. Make a read key for this.")
    plan = get_plan(org.plan)
    # Protection calls come with every login of the customer's app: their own, larger budget.
    per_minute = plan.protect_per_minute if protect else plan.api_per_minute
    limiter = _limiter(request, "protect" if protect else "developer", plan, per_minute)
    if limiter.blocked(row.id):
        raise ApiError(429, "rate_limited",
                       f"The {plan.label} plan allows {per_minute} of these requests a "
                       "minute per key. Wait a minute and try again.",
                       {"Retry-After": str(RATE_WINDOW)})
    limiter.failed(row.id)  # counts every request
    if apikeys.touch(row, utcnow()):
        await db.commit()
    return Caller(row, org, plan)


async def api_caller(request: Request, db: DB) -> Caller:
    return await _caller(request, db, protect=False)


async def protect_caller(request: Request, db: DB) -> Caller:
    return await _caller(request, db, protect=True)


async def write_caller(caller: Annotated[Caller, Depends(api_caller)]) -> Caller:
    if caller.key.scope != "write":
        raise ApiError(403, "read_only_key",
                       "This key can only read. Make a key with write access for this.")
    return caller


ReadKey = Annotated[Caller, Depends(api_caller)]
WriteKey = Annotated[Caller, Depends(write_caller)]
ProtectKey = Annotated[Caller, Depends(protect_caller)]


async def _get[M: Base](db: DB, model: type[M], org_id: str, row_id: str) -> M:
    if len(row_id) > 64:
        raise NOT_FOUND
    query = owned(model, org_id).where(model.id == row_id)  # type: ignore[attr-defined]
    row = (await db.execute(query)).scalar_one_or_none()
    if row is None:
        raise NOT_FOUND
    return row


# ------------------------------------------------------------------------------ shapes

Severity = Literal["critical", "high", "medium", "low", "info"]


class Account(BaseModel):
    organization: str
    plan: str
    key_name: str
    key_scope: Literal["read", "write", "protect"]
    requests_per_minute: int


class SiteOut(BaseModel):
    id: str
    name: str
    url: str
    verified: bool = Field(description="Ownership proved: deep checks are allowed.")
    up: bool | None = Field(description="null until the first uptime check.")
    down_since: datetime | None
    response_ms: int | None
    last_uptime_check_at: datetime | None
    last_scan_at: datetime | None
    worst: Severity | None = Field(description="Worst open problem in the latest scan.")
    alerts_paused_until: datetime | None
    dashboard_url: str


class NewSite(BaseModel):
    url: str = Field(max_length=2048, examples=["https://shop.example.com"])
    name: str = Field("", max_length=200, examples=["Shop"])


class FindingOut(BaseModel):
    id: str
    check_id: str = Field(examples=["HDR-1"])
    severity: Severity
    title: str
    detail: str
    why: str
    fix: str
    status: Literal["open", "accepted", "fixed"] = Field(
        description="accepted or fixed: someone on your team decided about it.")
    help_url: str


class ScanOut(BaseModel):
    id: str
    status: Literal["running", "done", "failed"]
    started_at: datetime
    finished_at: datetime | None
    worst: Severity | None
    counts: dict[str, int]
    quantum_ready: bool | None = Field(
        description="The site offers post-quantum key exchange (check PQ-1). null: unknown.")
    findings: list[FindingOut]


class ScanQueued(BaseModel):
    state: Literal["queued", "running"]
    message: str


class Problem(BaseModel):
    key: str
    severity: Severity
    text: str


class Vulnerability(BaseModel):
    package: str
    version: str
    severity: Severity
    fixed: str | None = Field(description="First version with the fix, when known.")
    ids: list[str] = Field(description="CVE and advisory ids.")
    summary: str
    exploited: list[str] = Field(default_factory=list, description=(
        "CVEs that attackers are using now (CISA's known exploited list). Fix these first."))


class SystemOut(BaseModel):
    id: str
    name: str
    state: Literal["new", "online", "offline"]
    hostname: str | None
    os: str | None
    os_version: str | None
    agent_version: str | None
    last_seen_at: datetime | None
    problems: list[Problem]
    vulnerabilities_checked_at: datetime | None
    dashboard_url: str


class SystemDetail(SystemOut):
    vulnerabilities: list[Vulnerability]


class HeartbeatOut(BaseModel):
    id: str
    name: str
    state: Literal["new", "up", "late", "failed"]
    paused: bool
    period_seconds: int
    grace_seconds: int
    last_ping_at: datetime | None
    next_due_at: datetime | None
    ping_url: str | None = Field(
        description="The job's check-in address. Only shown to keys with write access.")


class AlertOut(BaseModel):
    id: str
    kind: str = Field(examples=["down", "up", "findings", "late", "failed", "recovered"])
    severity: Severity
    subject: str
    body: str
    created_at: datetime
    site_id: str | None
    system_id: str | None
    heartbeat_id: str | None


class AlertPage(BaseModel):
    alerts: list[AlertOut]
    next_before: datetime | None = Field(
        description="Pass as ?before= for older alerts. null: no more.")


# ------------------------------------------------------------------------------ helpers


def _base(request: Request) -> str:
    return app_state(request).settings.base_url.rstrip("/")


def _site(request: Request, site: Site) -> SiteOut:
    now = utcnow()
    return SiteOut(
        id=site.id, name=site.name, url=site.url, verified=site.verified_at is not None,
        up=site.is_up, down_since=site.down_since, response_ms=site.last_response_ms,
        last_uptime_check_at=site.last_uptime_at, last_scan_at=site.last_scan_at,
        worst=site.worst,  # type: ignore[arg-type]
        alerts_paused_until=site.paused_until if site.is_paused(now) else None,
        dashboard_url=f"{_base(request)}/sites/{site.id}")


def _problems(agent: Agent) -> list[Problem]:
    return [Problem(key=key, severity=p.get("severity", "info"), text=p.get("text", ""))
            for key, p in sorted((agent.issues or {}).items())]


def _system(request: Request, agent: Agent) -> dict[str, Any]:
    return {
        "id": agent.id, "name": agent.name, "state": agent.state, "hostname": agent.hostname,
        "os": agent.os, "os_version": agent.os_version, "agent_version": agent.agent_version,
        "last_seen_at": agent.last_seen_at, "problems": _problems(agent),
        "vulnerabilities_checked_at": agent.vulns_checked_at,
        "dashboard_url": f"{_base(request)}/systems/{agent.id}",
    }


async def _running(db: DB, site: Site) -> bool:
    return (await db.execute(select(Scan.id).where(
        Scan.site_id == site.id, Scan.org_id == site.org_id, Scan.status == "running"
    ).limit(1))).first() is not None


# ------------------------------------------------------------------------------ account


@router.get("/account", response_model=Account, tags=["Account"],
            summary="The organization and key you are using")
async def account(caller: ReadKey) -> Account:
    return Account(organization=caller.org.name, plan=caller.plan.name,
                   key_name=caller.key.name, key_scope=caller.key.scope,  # type: ignore[arg-type]
                   requests_per_minute=caller.plan.api_per_minute)


# ------------------------------------------------------------------------------ sites


@router.get("/sites", response_model=list[SiteOut], tags=["Sites"],
            summary="All monitored websites")
async def list_sites(request: Request, db: DB, caller: ReadKey) -> list[SiteOut]:
    sites = (await db.execute(owned(Site, caller.org.id).order_by(Site.name))).scalars()
    return [_site(request, s) for s in sites]


@router.post("/sites", response_model=SiteOut, status_code=201, tags=["Sites"],
             openapi_extra=WRITE,
             summary="Start monitoring a website",
             description="The first uptime check and scan start within a minute.")
async def add_site(request: Request, db: DB, caller: WriteKey, body: NewSite) -> SiteOut:
    count = len((await db.execute(owned(Site, caller.org.id))).scalars().all())
    if count >= caller.plan.max_sites:
        raise ApiError(403, "plan_limit",
                       f"The {caller.plan.label} plan includes {caller.plan.max_sites} site(s).")
    try:
        cfg = SiteConfig(name=body.name.strip() or body.url, url=body.url)
    except ValidationError:
        raise ApiError(422, "invalid_url",
                       "Send a valid website address, for example https://example.com.") from None
    exists = (await db.execute(
        owned(Site, caller.org.id).where(Site.url == cfg.url))).scalar_one_or_none()
    if exists:
        raise ApiError(409, "already_monitored", f"You already monitor this address ({exists.id}).")
    if problem := await target_problem(request, cfg.url):
        raise ApiError(422, "not_allowed", problem)
    site = Site(org_id=caller.org.id, name=cfg.name.strip()[:200], url=cfg.url, host=cfg.host,
                verify_token=new_token()[:32])
    db.add(site)
    await db.commit()
    return _site(request, site)


@router.get("/sites/{site_id}", response_model=SiteOut, tags=["Sites"],
            summary="One website's current state")
async def get_site(request: Request, db: DB, caller: ReadKey, site_id: str) -> SiteOut:
    return _site(request, await _get(db, Site, caller.org.id, site_id))


@router.delete("/sites/{site_id}", status_code=204, tags=["Sites"],
             openapi_extra=WRITE,
               summary="Stop monitoring a website and delete its history")
async def delete_site(db: DB, caller: WriteKey, site_id: str) -> Response:
    site = await _get(db, Site, caller.org.id, site_id)
    await db.delete(site)
    await db.commit()
    return Response(status_code=204)


@router.post("/sites/{site_id}/scan", response_model=ScanQueued, status_code=202,
             openapi_extra=WRITE,
             tags=["Sites"], summary="Scan a website now",
             description="Poll GET /v1/sites/{id}/scan until last_scan_at changes.")
async def scan_now(request: Request, db: DB, caller: WriteKey, site_id: str) -> ScanQueued:
    site = await _get(db, Site, caller.org.id, site_id)
    if await _running(db, site):
        return ScanQueued(state="running", message="A scan is already running.")
    minutes = app_state(request).settings.scan_now_cooldown_minutes
    now = utcnow()
    last = site.last_scan_requested_at
    if last and now - last < timedelta(minutes=minutes):
        raise ApiError(429, "too_soon",
                       f"You can start a new scan {minutes} minutes after the last one.",
                       {"Retry-After": str(minutes * 60)})
    site.last_scan_requested_at = now
    site.next_scan_at = now
    await db.commit()
    return ScanQueued(state="queued", message="The scan starts within a minute.")


@router.get("/sites/{site_id}/scan", response_model=ScanOut, tags=["Sites"],
            summary="The latest scan and its findings")
async def latest_scan(request: Request, db: DB, caller: ReadKey, site_id: str) -> ScanOut:
    site = await _get(db, Site, caller.org.id, site_id)
    if not site.last_scan_id:
        raise ApiError(404, "no_scan_yet", "This site has not been scanned yet.")
    scan = await _get(db, Scan, caller.org.id, site.last_scan_id)
    rows = (await db.execute(
        owned(FindingRow, caller.org.id).where(FindingRow.scan_id == scan.id)
        .order_by(FindingRow.rank.desc(), FindingRow.check_id))).scalars().all()
    decided = await decisions.for_site(db, site)
    base = _base(request)
    findings = []
    for f in rows:
        decision = decided.get((f.check_id, f.title))
        status = "open" if decision is None else (
            "fixed" if decision.status == decisions.FIXED else "accepted")
        findings.append(FindingOut(
            id=f.id, check_id=f.check_id, severity=f.severity,  # type: ignore[arg-type]
            title=f.title, detail=f.detail, why=f.why, fix=f.fix,
            status=status,  # type: ignore[arg-type]
            help_url=f"{base}/help/{f.check_id.lower()}"))
    quantum = quantum_state(scan)
    return ScanOut(id=scan.id, status=scan.status,  # type: ignore[arg-type]
                   started_at=scan.started_at, finished_at=scan.finished_at,
                   worst=scan.worst, counts=scan.counts or {},  # type: ignore[arg-type]
                   quantum_ready=None if quantum is None else quantum == "ready",
                   findings=findings)


# ------------------------------------------------------------------------------ systems


@router.get("/systems", response_model=list[SystemOut], tags=["Systems"],
            summary="All servers and computers running the agent")
async def list_systems(request: Request, db: DB, caller: ReadKey) -> list[SystemOut]:
    agents = (await db.execute(owned(Agent, caller.org.id).order_by(Agent.name))).scalars()
    return [SystemOut(**_system(request, a)) for a in agents]


@router.get("/systems/{system_id}", response_model=SystemDetail, tags=["Systems"],
            summary="One system, with its vulnerable software")
async def get_system(request: Request, db: DB, caller: ReadKey, system_id: str) -> SystemDetail:
    agent = await _get(db, Agent, caller.org.id, system_id)
    vulns = [Vulnerability(package=v.get("package", ""), version=v.get("version", ""),
                           severity=v.get("severity", "info"), fixed=v.get("fixed"),
                           ids=list(v.get("ids", [])), summary=v.get("summary", ""),
                           exploited=list(v.get("exploited", [])))
             for v in agent.vulns or []]
    return SystemDetail(**_system(request, agent), vulnerabilities=vulns)


# ------------------------------------------------------------------------------ heartbeats


@router.get("/heartbeats", response_model=list[HeartbeatOut], tags=["Heartbeats"],
            summary="All scheduled jobs that check in")
async def list_heartbeats(request: Request, db: DB, caller: ReadKey) -> list[HeartbeatOut]:
    rows = (await db.execute(owned(Heartbeat, caller.org.id).order_by(Heartbeat.name))).scalars()
    write = caller.key.scope == "write"
    return [HeartbeatOut(
        id=h.id, name=h.name, state=h.state, paused=h.paused,  # type: ignore[arg-type]
        period_seconds=h.period_seconds, grace_seconds=h.grace_seconds,
        last_ping_at=h.last_ping_at, next_due_at=h.next_due_at,
        ping_url=ping_url(request, h) if write else None) for h in rows]


# ------------------------------------------------------------------------------ alerts


@router.get("/alerts", response_model=AlertPage, tags=["Alerts"],
            summary="Alerts, newest first")
async def list_alerts(
    db: DB, caller: ReadKey,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    before: Annotated[datetime | None, Query(description="Only alerts older than this.")] = None,
) -> AlertPage:
    query = owned(Alert, caller.org.id)
    if before is not None:
        if before.tzinfo is None:
            before = before.replace(tzinfo=UTC)
        query = query.where(Alert.created_at < before)
    rows = list((await db.execute(
        query.order_by(Alert.created_at.desc()).limit(limit + 1))).scalars())
    more = len(rows) > limit
    rows = rows[:limit]
    return AlertPage(
        alerts=[AlertOut(id=a.id, kind=a.kind, severity=a.severity,  # type: ignore[arg-type]
                         subject=a.subject, body=a.body, created_at=a.created_at,
                         site_id=a.site_id, system_id=a.agent_id, heartbeat_id=a.heartbeat_id)
                for a in rows],
        next_before=rows[-1].created_at if more and rows else None)


# ------------------------------------------------------------------------------ dependencies
#
# A release gate: send the project's lock files, get back the packages with known holes and
# whether the build should stop. Nothing is stored: only the public vulnerability records
# are cached (shared with system checks).

MAX_FILES = 20
MAX_FILE_CHARS = 5_000_000
MAX_PACKAGES = 5000
DEPENDENCY_CHECKS_PER_HOUR = 60
FailOn = Literal["critical", "high", "medium", "low", "never"]


class LockFile(BaseModel):
    name: str = Field(max_length=300, examples=["package-lock.json"],
                      description="The file's name or path. It decides how the file is read.")
    content: str = Field(max_length=MAX_FILE_CHARS, description="The file's text.")


class DependencyIn(BaseModel):
    ecosystem: Literal["PyPI", "npm", "crates.io", "Packagist", "RubyGems", "Go"]
    name: str = Field(max_length=200)
    version: str = Field(max_length=200)


class DependencyCheck(BaseModel):
    files: list[LockFile] = Field(default_factory=list, max_length=MAX_FILES, description=(
        "Lock files: requirements.txt, Pipfile.lock, poetry.lock, uv.lock, "
        "package-lock.json, yarn.lock, Cargo.lock, composer.lock, Gemfile.lock, go.mod."))
    packages: list[DependencyIn] = Field(default_factory=list, max_length=MAX_PACKAGES,
                                         description="Packages to check, as well as or "
                                                     "instead of files.")
    fail_on: FailOn = Field("high", description=(
        "passed is false when a package has a hole this bad or worse, or a file could not "
        "be read. never: only unreadable files fail."))


class FileResult(BaseModel):
    name: str
    ecosystem: str | None
    packages: int
    skipped: int = Field(description="Entries without an exact version, not checked.")
    error: str | None


class VulnerableDependency(BaseModel):
    ecosystem: str
    package: str
    version: str
    severity: Severity
    fixed: str | None = Field(description="Upgrade to this version (or later).")
    ids: list[str]
    summary: str
    count: int = Field(description="Holes fixed by upgrading.")
    unfixed: int = Field(description="Further holes with no fix released yet.")
    exploited: list[str] = Field(default_factory=list, description=(
        "CVEs that attackers are using now (CISA's known exploited list). Fix these first."))


class DependencyReport(BaseModel):
    passed: bool
    fail_on: FailOn
    packages_checked: int
    counts: dict[str, int] = Field(description="Vulnerable packages by severity.")
    vulnerable: list[VulnerableDependency]
    files: list[FileResult]


RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


@router.post("/dependencies/check", response_model=DependencyReport, tags=["Dependencies"],
             summary="Check an app's dependencies for known vulnerabilities",
             description=f"Uses OSV.dev. At most {MAX_PACKAGES} packages and "
                         f"{DEPENDENCY_CHECKS_PER_HOUR} checks an hour per key. Nothing "
                         "you send is stored.")
async def check_dependencies(request: Request, db: DB, caller: ReadKey,
                             body: DependencyCheck) -> DependencyReport:
    limiter = app_state(request).api_limiters.setdefault(
        "developer:dependencies", LoginLimiter(DEPENDENCY_CHECKS_PER_HOUR, 3600))
    if limiter.blocked(caller.key.id):
        raise ApiError(429, "rate_limited",
                       f"{DEPENDENCY_CHECKS_PER_HOUR} dependency checks an hour per key.",
                       {"Retry-After": "600"})
    limiter.failed(caller.key.id)

    wanted: set[lockfiles.Dependency] = {
        lockfiles.Dependency(p.ecosystem, lockfiles.pypi_name(p.name)
                             if p.ecosystem == lockfiles.PYPI else p.name, p.version)
        for p in body.packages}
    files = []
    for f in body.files:
        try:
            parsed = lockfiles.parse(f.name, f.content)
        except lockfiles.LockfileError as exc:
            files.append(FileResult(name=f.name, ecosystem=None, packages=0, skipped=0,
                                    error=str(exc)))
            continue
        files.append(FileResult(name=f.name, ecosystem=parsed.ecosystem,
                                packages=len(parsed.packages), skipped=parsed.skipped,
                                error=None))
        wanted.update(parsed.packages)
    if not wanted and not files:
        raise ApiError(422, "nothing_to_check",
                       "Send at least one lock file or package with an exact version.")
    if len(wanted) > MAX_PACKAGES:
        raise ApiError(422, "too_many_packages",
                       f"{len(wanted)} packages; the limit is {MAX_PACKAGES} per check.")

    osv_api = app_state(request).settings.osv_api
    if not osv_api:
        raise ApiError(503, "unavailable", "Vulnerability lookups are switched off here.")
    osv = vulns.Osv(app_state(request).network.client, osv_api.rstrip("/"))
    found: list[VulnerableDependency] = []
    by_ecosystem: dict[str, list[lockfiles.Dependency]] = {}
    for dep in sorted(wanted):
        by_ecosystem.setdefault(dep.ecosystem, []).append(dep)
    exploited = await kev.catalog(db, app_state(request).network.client,
                                  app_state(request).settings.kev_feed, utcnow())
    try:
        for ecosystem, deps in by_ecosystem.items():
            inv = Inventory(ecosystem=ecosystem, packages=[
                Package(name=d.name, version=d.version) for d in deps])
            for v in await vulns.check(db, osv, inv, utcnow(), exploited):
                found.append(VulnerableDependency(ecosystem=ecosystem, **{
                    k: v[k] for k in ("package", "version", "severity", "fixed", "ids",
                                      "summary", "count", "unfixed", "exploited")}))
    except vulns.OsvError:
        raise ApiError(503, "osv_unavailable",
                       "The vulnerability database did not answer. Try again in a minute.",
                       {"Retry-After": "60"}) from None
    try:
        await db.commit()  # the shared cache of public records
    except IntegrityError:  # another check cached the same record at the same moment
        await db.rollback()

    order = vulns.ORDER
    found.sort(key=lambda v: (not v.exploited, -order.index(v.severity), v.ecosystem,
                              v.package))
    counts = {s: sum(1 for v in found if v.severity == s)
              for s in ("critical", "high", "medium", "low") if any(v.severity == s for v in found)}
    threshold = RANK.get(body.fail_on)
    passed = threshold is None or not any(RANK.get(v.severity, 0) >= threshold for v in found)
    passed = passed and not any(f.error for f in files)  # never pass what we couldn't read
    return DependencyReport(passed=passed, fail_on=body.fail_on, packages_checked=len(wanted),
                            counts=counts, vulnerable=found, files=files)
