"""The agent's main loop: collect, send, wait, repeat."""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

import httpx

from webguild.agent import state as agent_state
from webguild.agent.client import Revoked, fetch_blocklist, send_inventory, send_report
from webguild.agent.collect import SshChecker, UpdateChecker, collect
from webguild.agent.events import EventWatch
from webguild.agent.hardening import HardeningChecker
from webguild.agent.inventory import InventorySender
from webguild.agent.netguard import NetGuard
from webguild.core.agent_report import AgentConfig, Report

log = logging.getLogger("webguild.agent")

MAX_BACKOFF = 300
REVOKED_EXIT = 3


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def run(
    st: agent_state.State,
    *,
    directory: Path | None = None,
    stop: threading.Event | None = None,
    collector: Callable[[AgentConfig], Report] | None = None,
    transport: httpx.BaseTransport | None = None,
    max_rounds: int | None = None,
    inventory: InventorySender | None = None,
) -> int:
    """Report until stopped. Returns an exit code: 0 stopped, 3 removed from the dashboard.

    If WebGuild can't be reached, reports are not queued: each one is a full snapshot, so
    the next one that gets through tells the whole story (the boot time shows restarts).
    """
    stop = stop or threading.Event()
    updates, ssh = UpdateChecker(), SshChecker()
    net = NetGuard(directory or agent_state.home())
    guard = net if collector is None else None  # tests bring their own collector
    hardening = HardeningChecker()
    if collector is None:
        inventory = inventory or InventorySender()
        events = EventWatch(directory or agent_state.home())
        collector = lambda cfg: collect(  # noqa: E731
            cfg, updates, ssh=ssh, net=net, events=events, hardening=hardening)
    status = agent_state.read_status(directory) or agent_state.Status()
    status.name, status.server, status.agent_id = st.name, st.server, st.agent_id
    status.revoked = False
    failures = 0
    rounds = 0
    while not stop.is_set():
        started = time.monotonic()
        status.last_attempt_at = _now()
        try:
            report = collector(st.config)
            answer = send_report(st.server, st.token, report, transport)
            failures = 0
            status.last_ok_at, status.error, status.problems = _now(), None, answer.problems
            if answer.config != st.config:
                st.config = answer.config
                agent_state.save(st, directory)
                log.info("new settings from the dashboard")
            if guard is not None and guard.blocklist_due(time.monotonic()):
                try:
                    ips: list[str] | None = fetch_blocklist(st.server, st.token, transport)
                except (httpx.HTTPError, ValueError) as exc:
                    ips = None
                    log.warning("could not fetch the botnet address list (%s)", exc)
                guard.set_blocklist(ips, time.monotonic())
            if inventory is not None and (inv := inventory.due()) is not None:
                try:
                    send_inventory(st.server, st.token, inv, transport)
                    inventory.sent(inv)
                    log.info("sent the list of %d installed packages", len(inv.packages))
                except httpx.HTTPError as exc:
                    inventory.failed()
                    log.warning("could not send the package list (%s)", exc)
        except Revoked as exc:
            log.error("WebGuild no longer accepts this agent (%s). It was probably removed "
                      "from the dashboard. Enrol it again to continue.", exc)
            status.revoked, status.error = True, str(exc)
            agent_state.write_status(status, directory)
            return REVOKED_EXIT
        except httpx.HTTPError as exc:
            failures += 1
            status.error = f"Could not reach WebGuild: {type(exc).__name__}"
            log.warning("could not send the report (%s); trying again", exc)
        except Exception as exc:  # never die on one bad round
            failures += 1
            status.error = f"Report failed: {type(exc).__name__}"
            log.exception("collecting or sending the report failed")
        agent_state.write_status(status, directory)
        rounds += 1
        if max_rounds is not None and rounds >= max_rounds:
            break
        wait = st.config.interval_seconds if failures == 0 \
            else min(MAX_BACKOFF, 15 * 2 ** min(failures - 1, 5))
        stop.wait(max(1.0, wait - (time.monotonic() - started)))
    return 0
