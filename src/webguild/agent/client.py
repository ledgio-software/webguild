"""Talking to WebGuild: enrol once, then send reports. Outbound HTTPS only."""

from __future__ import annotations

import httpx

from webguild import __version__
from webguild.core.agent_report import (
    EnrollRequest,
    EnrollResponse,
    Inventory,
    Report,
    ReportAnswer,
)


class AgentError(Exception):
    """A clear message for the person installing the agent."""


class Revoked(AgentError):
    """The system was removed from the dashboard (or the token is wrong): stop reporting."""


def _client(server: str, transport: httpx.BaseTransport | None) -> httpx.Client:
    return httpx.Client(base_url=server.rstrip("/"), timeout=30, transport=transport,
                        headers={"User-Agent": f"WebGuildAgent/{__version__}"})


def _error(r: httpx.Response) -> str:
    try:
        return str(r.json().get("error") or r.status_code)
    except ValueError:
        return f"unexpected answer ({r.status_code})"


def enroll(server: str, req: EnrollRequest,
           transport: httpx.BaseTransport | None = None) -> EnrollResponse:
    try:
        with _client(server, transport) as c:
            r = c.post("/v1/agent/enroll", content=req.model_dump_json(),
                       headers={"Content-Type": "application/json"})
    except httpx.HTTPError as exc:
        raise AgentError(f"Could not reach {server}: {exc}") from exc
    if r.status_code != 200:
        raise AgentError(_error(r))
    return EnrollResponse.model_validate_json(r.content)


def send_report(server: str, token: str, report: Report,
                transport: httpx.BaseTransport | None = None) -> ReportAnswer:
    """Send one report; returns the latest settings. Raises Revoked, or httpx errors."""
    with _client(server, transport) as c:
        r = c.post("/v1/agent/report", content=report.model_dump_json(),
                   headers={"Content-Type": "application/json",
                            "Authorization": f"Bearer {token}"})
    if r.status_code == 401:
        raise Revoked(_error(r))
    r.raise_for_status()
    return ReportAnswer.model_validate_json(r.content)


def send_inventory(server: str, token: str, inv: Inventory,
                   transport: httpx.BaseTransport | None = None) -> None:
    """Send the installed-package list. Raises Revoked, or httpx errors."""
    with _client(server, transport) as c:
        r = c.post("/v1/agent/inventory", content=inv.model_dump_json(),
                   headers={"Content-Type": "application/json",
                            "Authorization": f"Bearer {token}"})
    if r.status_code == 401:
        raise Revoked(_error(r))
    r.raise_for_status()


def fetch_blocklist(server: str, token: str,
                    transport: httpx.BaseTransport | None = None) -> list[str]:
    """Botnet control server addresses to check this machine's connections against.
    Raises Revoked, or httpx errors."""
    with _client(server, transport) as c:
        r = c.get("/v1/agent/blocklist", headers={"Authorization": f"Bearer {token}"})
    if r.status_code == 401:
        raise Revoked(_error(r))
    r.raise_for_status()
    ips = r.json().get("ips")
    if not isinstance(ips, list):
        raise httpx.DecodingError("no address list")
    return [str(ip) for ip in ips[:100_000]]
