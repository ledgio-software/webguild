"""Background worker: scheduled scans and uptime checks.

The database is the queue. Each site has next_scan_at and next_uptime_at. The worker
claims due sites with a conditional UPDATE (a short lease), so several workers can run
at once without doing the same work twice.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import delete, select, update
from sqlalchemy.orm import InstrumentedAttribute

from webguild.cloud import (
    agents,
    billing,
    channels,
    decisions,
    kev,
    protect,
    pulse,
    summary,
    vulns,
)
from webguild.cloud.alerts import Mailer, raise_alert
from webguild.cloud.db import Database
from webguild.cloud.models import (
    Agent,
    Channel,
    Delivery,
    FindingRow,
    Heartbeat,
    HeartbeatPing,
    Organization,
    PublicScan,
    Scan,
    SecurityEvent,
    ServiceStatus,
    Site,
)
from webguild.cloud.plans import get_plan
from webguild.cloud.settings import CloudSettings
from webguild.cloud.timefmt import format_duration
from webguild.core.agent_report import Inventory
from webguild.core.config import ScannerConfig, SiteConfig
from webguild.core.grade import grade
from webguild.core.models import Severity, utcnow
from webguild.scanner.engine import scan
from webguild.scanner.network import Network

log = logging.getLogger("webguild.worker")

SCAN_LEASE = timedelta(minutes=30)
UPTIME_LEASE = timedelta(minutes=5)
VULN_EVERY = timedelta(hours=24)   # installed packages vs OSV.dev
VULN_RETRY = timedelta(hours=1)    # after OSV.dev failed
RETRY_FAILED_SCAN = timedelta(hours=1)
OUR_NETWORK_RECHECK = timedelta(minutes=1)
SERIOUS = Severity.HIGH.rank
PUBLIC_SCAN_TIMEOUT = timedelta(minutes=10)
DELIVERY_KEEP = timedelta(days=30)
PUBLIC_SCAN_KEEP = timedelta(days=30)
SECURITY_EVENT_KEEP = timedelta(days=30)
# What a public report shows. No evidence: only what any visitor could see for themselves.
PUBLIC_FINDING_FIELDS = {"check_id", "severity", "title", "detail", "why", "fix"}

# Plain-language reasons an uptime probe failed, so the alert says what to look at without
# opening the dashboard. Keyed by the fetch's error_kind (see scanner/network.py).
_CERT = "the HTTPS certificate could not be verified (it may have expired or be misconfigured)"
UPTIME_REASONS = {
    "tls": _CERT,
    "verify": _CERT,
    "timeout": "the server did not respond in time",
    "connect": "we could not open a connection to the server",
    "protocol": "the server sent a response we could not read",
}


def uptime_reason(error_kind: str | None, error: str | None) -> str:
    """A plain-language reason an uptime probe failed, for the alert and the dashboard."""
    reason = UPTIME_REASONS.get(error_kind or "")
    if reason:
        return reason
    if error_kind and error:
        return f"{error_kind}: {error}"
    return error or error_kind or "the request failed"


Sleeper = Callable[[float], Awaitable[Any]]


class Worker:
    def __init__(
        self,
        db: Database,
        settings: CloudSettings,
        mailer: Mailer,
        *,
        network: Network | None = None,
        scanner_config: ScannerConfig | None = None,
        sleep: Sleeper = asyncio.sleep,
    ):
        self.db = db
        self.settings = settings
        self.mailer = mailer
        self.scanner_config = scanner_config or settings.scanner_config()
        self.net = network or Network(self.scanner_config)
        self._own_network = network is None
        self._sleep = sleep
        self._limit = asyncio.Semaphore(settings.worker_concurrency)
        self._public_limit = asyncio.Semaphore(settings.public_scan_concurrency)
        self._last_housekeeping = 0.0
        self._online_cache: tuple[float, bool] | None = None

    async def aclose(self) -> None:
        if self._own_network:
            await self.net.aclose()

    # ------------------------------------------------------------------ loop

    async def run_forever(self, stop: asyncio.Event) -> None:
        log.info("worker started")
        while not stop.is_set():
            try:
                done = await self.tick()
                async with self.db.session() as s:
                    await pulse.mark_alive(s, pulse.WORKER, utcnow())
                if any(done.values()):
                    log.info("worker tick: %s", done)
            except Exception:
                log.exception("worker tick failed")
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(stop.wait(), timeout=self.settings.worker_poll_seconds)
        log.info("worker stopped")

    async def tick(self) -> dict[str, int]:
        now = utcnow()
        batch = self.settings.worker_concurrency * 5
        uptime_ids = await self._claim_due(Site.next_uptime_at, now, UPTIME_LEASE, batch)
        scan_ids = await self._claim_due(Site.next_scan_at, now, SCAN_LEASE, batch)

        async def limited(job: Awaitable[None]) -> None:
            async with self._limit:
                try:
                    await job
                except Exception:
                    log.exception("job failed")

        public_ids = await self._claim_public_scans(now)

        async def public(job: Awaitable[None]) -> None:
            async with self._public_limit:
                try:
                    await job
                except Exception:
                    log.exception("public scan failed")

        await asyncio.gather(
            *(limited(self.run_uptime(i)) for i in uptime_ids),
            *(limited(self.run_scan(i)) for i in scan_ids),
            *(public(self.run_public_scan(i)) for i in public_ids),
        )
        heartbeats = await self.run_heartbeats(utcnow())  # scans may have taken a while
        checked = await self.run_vulns(utcnow())
        systems = await self.run_agents(utcnow())
        attacks = await self.run_attacks(utcnow())
        delivered = await self.run_deliveries(utcnow())  # includes alerts raised just now
        await self._housekeeping(now)
        return {"uptime": len(uptime_ids), "scans": len(scan_ids), "public": len(public_ids),
                "heartbeat_alerts": heartbeats, "system_alerts": systems, "vuln_checks": checked,
                "attack_alerts": attacks, "messages": delivered}

    async def _claim_due(
        self, column: InstrumentedAttribute[datetime], now: datetime, lease: timedelta, limit: int
    ) -> list[str]:
        async with self.db.session() as s:
            due = (await s.execute(
                select(Site.id).where(column <= now, Site.over_plan.is_(False))
                .order_by(column).limit(limit)
            )).scalars().all()
            claimed = []
            for site_id in due:
                res = await s.execute(
                    update(Site)
                    .where(Site.id == site_id, column <= now)
                    .values({column.key: now + lease})
                    .execution_options(synchronize_session=False)
                )
                if res.rowcount == 1:  # type: ignore[attr-defined]
                    claimed.append(site_id)
            await s.commit()
        return claimed

    async def _claim_public_scans(self, now: datetime) -> list[str]:
        async with self.db.session() as s:
            queued = (await s.execute(
                select(PublicScan.id).where(PublicScan.status == "queued")
                .order_by(PublicScan.requested_at).limit(self.settings.public_scan_concurrency)
            )).scalars().all()
            claimed = []
            for scan_id in queued:
                res = await s.execute(
                    update(PublicScan)
                    .where(PublicScan.id == scan_id, PublicScan.status == "queued")
                    .values(status="running", started_at=now)
                    .execution_options(synchronize_session=False)
                )
                if res.rowcount == 1:  # type: ignore[attr-defined]
                    claimed.append(scan_id)
            await s.commit()
        return claimed

    async def _housekeeping(self, now: datetime) -> None:
        """Every few minutes: tidy public scans and send weekly summaries that are due."""
        if time.monotonic() - self._last_housekeeping < 300:
            return
        self._last_housekeeping = time.monotonic()
        async with self.db.session() as s:
            await s.execute(
                update(PublicScan)
                .where(PublicScan.status == "running",
                       PublicScan.started_at < now - PUBLIC_SCAN_TIMEOUT)
                .values(status="failed", finished_at=now, error="The scan took too long.")
            )
            await s.execute(delete(PublicScan).where(
                PublicScan.requested_at < now - PUBLIC_SCAN_KEEP))
            await s.execute(delete(Delivery).where(Delivery.created_at < now - DELIVERY_KEEP))
            await s.execute(delete(SecurityEvent).where(
                SecurityEvent.at < now - SECURITY_EVENT_KEEP))
            await protect.prune(s, now)
            await s.commit()
        async with self.db.session() as s:
            await summary.send_due(s, self.mailer, self.settings, now)
        async with self.db.session() as s:
            await billing.check_expiry(s, self.mailer, self.settings, now)

    # ------------------------------------------------------------------ login guard

    async def run_attacks(self, now: datetime) -> int:
        """Tell customers when their app's logins are under attack (see protect.py)."""
        async with self.db.session() as s:
            found = await protect.waves(s, now)
            for w in found:
                await raise_alert(
                    s, self.mailer, self.settings, kind="attack", severity="high",
                    org_id=w.org_id, link="/developers",
                    subject=f"Login attack on your app: {w.failures} failed logins in "
                            "5 minutes",
                    body=(f"Your app reported {w.failures} failed logins in the last 5 "
                          f"minutes, from {w.addresses} address(es), on {w.accounts} "
                          "account(s). This looks like password guessing or stolen "
                          "passwords being tried.\n\nThe login guard is asking every login "
                          "for an extra check while it lasts, and blocks addresses that try "
                          "many accounts. Make sure your app acts on its answers "
                          "(challenge and block), and consider requiring two-factor login."))
        return len(found)

    # ------------------------------------------------------------------ alert channels

    async def run_deliveries(self, now: datetime) -> int:
        """Send queued WhatsApp and webhook messages; retry failures with growing waits."""
        lease = now + timedelta(minutes=2)  # if this worker dies, another retries later
        async with self.db.session() as s:
            due = (await s.execute(
                select(Delivery.id).where(Delivery.status == "pending",
                                          Delivery.next_try_at <= now)
                .order_by(Delivery.next_try_at).limit(100))).scalars().all()
            claimed = []
            for delivery_id in due:
                res = await s.execute(
                    update(Delivery)
                    .where(Delivery.id == delivery_id, Delivery.status == "pending",
                           Delivery.next_try_at <= now)
                    .values(next_try_at=lease)
                    .execution_options(synchronize_session=False))
                if res.rowcount == 1:  # type: ignore[attr-defined]
                    claimed.append(delivery_id)
            await s.commit()
        sent = 0
        for delivery_id in claimed:
            if await self._deliver(delivery_id, now):
                sent += 1
        return sent

    async def _deliver(self, delivery_id: str, now: datetime) -> bool:
        async with self.db.session() as s:
            d = await s.get(Delivery, delivery_id)
            channel = await s.get(Channel, d.channel_id) if d else None
            if d is None or channel is None:
                return False
            d.attempts += 1
            try:
                await channels.send(self.net.client, self.settings, channel, d, now)
            except channels.DeliveryError as exc:
                d.error = channel.last_error = str(exc)[:500]
                if d.attempts > len(channels.RETRY_AFTER) or d.purpose == "code":
                    d.status = "failed"
                else:
                    d.next_try_at = now + channels.RETRY_AFTER[d.attempts - 1]
                await s.commit()
                log.warning("delivery %s to %s failed: %s", d.id, channel.kind, exc)
                return False
            d.status, d.sent_at, d.error = "sent", now, None
            channel.last_sent_at, channel.last_error = now, None
            await s.commit()
            return True

    # ------------------------------------------------------------------ systems (agents)

    async def run_vulns(self, now: datetime, limit: int = 2) -> int:
        """Match systems' installed packages against OSV.dev: daily, and soon after a new
        package list. Problems follow from agent.vulns in run_agents."""
        if not self.settings.osv_api:
            return 0
        osv = vulns.Osv(self.net.client, self.settings.osv_api.rstrip("/"))
        done = 0
        async with self.db.session() as s:
            due = (await s.execute(
                select(Agent.id, Agent.vulns_checked_at)
                .where(Agent.inventory.is_not(None), Agent.over_plan.is_(False),
                       Agent.vulns_checked_at.is_(None)
                       | (Agent.vulns_checked_at <= now - VULN_EVERY))
                .order_by(Agent.vulns_checked_at.is_not(None), Agent.vulns_checked_at)
                .limit(limit))).all()
        for agent_id, checked_at in due:
            async with self.db.session() as s:
                claim = update(Agent).where(Agent.id == agent_id).values(vulns_checked_at=now)
                claim = claim.where(Agent.vulns_checked_at.is_(None) if checked_at is None
                                    else Agent.vulns_checked_at == checked_at)
                res = await s.execute(claim.execution_options(synchronize_session=False))
                await s.commit()
                if res.rowcount != 1:  # type: ignore[attr-defined]
                    continue  # another worker took it
                agent = await s.get(Agent, agent_id)
                if agent is None or agent.inventory is None:
                    continue
                try:
                    exploited = await kev.catalog(s, self.net.client, self.settings.kev_feed,
                                                  now)
                    found = await vulns.check(
                        s, osv, Inventory.model_validate(agent.inventory), now, exploited)
                except vulns.OsvError as exc:
                    log.warning("vulnerability check for %s failed: %s", agent_id, exc)
                    agent.vulns_checked_at = now - VULN_EVERY + VULN_RETRY
                    await s.commit()
                    continue
                agent.vulns = found
                agent.dirty = True  # run_agents turns them into problems and alerts
                await s.commit()
                done += 1
        return done

    async def run_agents(self, now: datetime) -> int:
        """New reports and silent systems: work out state and problems; alert on changes."""
        sent = 0
        async with self.db.session() as s:
            web = await s.get(ServiceStatus, pulse.WEB)
            rows = (await s.execute(
                select(Agent).where(Agent.over_plan.is_(False)).where(
                    Agent.dirty.is_(True)
                    | ((Agent.state == "online")
                       & (Agent.last_seen_at <= now - agents.OFFLINE_AFTER)))
                .limit(500))).scalars().all()
            for agent in rows:
                old_state, old_reports = agent.state, agent.reports
                new_state = agents.target_state(agent, now, web)
                if new_state is None:
                    continue  # our own outage: decide later
                values: dict[str, Any] = {"state": new_state, "dirty": False}
                lines: list[tuple[str, str]] = []  # (severity, text)
                if agent.dirty:
                    found = agents.problems(agent)
                    old = agent.issues or {}
                    lines += [(p.severity, p.text) for k, p in found.items() if k not in old]
                    lines += [("info", f"Fixed: {old[k]['text']}") for k in old
                              if k not in found]
                    values["issues"] = {k: p.as_json() for k, p in found.items()}
                    booted = agents.boot_time(agent)
                    if booted is not None:
                        restarted = agent.boot_time is not None \
                            and booted > agent.boot_time + timedelta(minutes=1)
                        if restarted:
                            lines.append(("medium", f"The machine restarted at "
                                                    f"{booted:%d %b %H:%M} UTC."))
                        values["boot_time"] = booted
                res = await s.execute(
                    update(Agent)
                    .where(Agent.id == agent.id, Agent.state == old_state,
                           Agent.reports == old_reports)
                    .values(**values)
                    .execution_options(synchronize_session=False))
                await s.commit()
                if res.rowcount != 1:  # type: ignore[attr-defined]
                    continue  # another worker did it, or a newer report came in
                await s.refresh(agent)
                if await self._agent_alert(s, agent, old_state, new_state, lines):
                    sent += 1
        return sent

    async def _agent_alert(self, s: Any, agent: Agent, old: str, new: str,
                           lines: list[tuple[str, str]]) -> bool:
        if new == "offline" and old != "offline":
            seen = (agent.last_seen_at.strftime("%d %b %H:%M UTC") if agent.last_seen_at
                    else "never")
            await raise_alert(
                s, self.mailer, self.settings, agent=agent, kind="offline", severity="high",
                subject=f"{agent.name} stopped reporting",
                body=(f"We last heard from {agent.name} at {seen}. The machine may be off, "
                      "disconnected from the internet, or the WebGuild Agent may have "
                      "stopped."))
            return True
        if new == "online" and old == "offline":
            lines.insert(0, ("info", f"{agent.name} is reporting again."))
        if not lines:
            return False
        order = ["info", "low", "medium", "high", "critical"]
        worst = max((sev for sev, _ in lines), key=order.index)
        problems = [text for sev, text in lines if sev != "info"]
        if problems:
            subject = (f"{agent.name}: {problems[0]}" if len(problems) == 1
                       else f"{agent.name}: {len(problems)} new problems")
        else:
            subject = f"{agent.name}: {lines[0][1]}"
        await raise_alert(
            s, self.mailer, self.settings, agent=agent,
            kind="system" if problems else "recovered", severity=worst,
            subject=subject[:250], body="\n".join(f"- {text}" for _, text in lines))
        return True

    # ------------------------------------------------------------------ heartbeats

    async def run_heartbeats(self, now: datetime) -> int:
        """Work out each changed or overdue heartbeat's state; alert on changes."""
        sent = 0
        async with self.db.session() as s:
            web = await s.get(ServiceStatus, pulse.WEB)
            rows = (await s.execute(
                select(Heartbeat).where(Heartbeat.paused.is_(False),
                                        Heartbeat.over_plan.is_(False)).where(
                    (Heartbeat.dirty.is_(True))
                    | ((Heartbeat.state == "up") & (Heartbeat.next_due_at <= now)))
                .limit(500))).scalars().all()
            for hb in rows:
                old, pings = hb.state, hb.pings
                new = pulse.target_state(hb, now, web)
                if new is None:
                    continue  # our own outage: decide later
                # Optimistic claim: only one worker records (and alerts) a given change.
                res = await s.execute(
                    update(Heartbeat)
                    .where(Heartbeat.id == hb.id, Heartbeat.state == old,
                           Heartbeat.pings == pings)
                    .values(state=new, dirty=False)
                    .execution_options(synchronize_session=False))
                await s.commit()
                if res.rowcount != 1:  # type: ignore[attr-defined]
                    continue
                await s.refresh(hb)
                if await self._heartbeat_alert(s, hb, old, new):
                    sent += 1
        return sent

    async def _heartbeat_alert(self, s: Any, hb: Heartbeat, old: str, new: str) -> bool:
        every = pulse.label(hb.period_seconds)
        if new == "late" and old != "late":
            last = hb.last_ping_at.strftime("%d %b %H:%M UTC") if hb.last_ping_at else "never"
            await raise_alert(
                s, self.mailer, self.settings, heartbeat=hb, kind="late", severity="high",
                subject=f"{hb.name} did not check in",
                body=(f"{hb.name} should check in every {every}, with "
                      f"{pulse.label(hb.grace_seconds)} to spare. The last check-in was at "
                      f"{last}. The job may have stopped, failed silently, or its server "
                      "may be down."))
            return True
        if new == "failed" and old != "failed":
            message = (await s.execute(
                select(HeartbeatPing.message).where(HeartbeatPing.heartbeat_id == hb.id,
                                                    HeartbeatPing.kind == "fail")
                .order_by(HeartbeatPing.at.desc()).limit(1))).scalar_one_or_none()
            await raise_alert(
                s, self.mailer, self.settings, heartbeat=hb, kind="failed", severity="high",
                subject=f"{hb.name} reported a failure",
                body=f"{hb.name} checked in and reported that it failed."
                     + (f"\n\nIts message:\n{message}" if message else ""))
            return True
        if new == "up" and old in ("late", "failed"):
            await raise_alert(
                s, self.mailer, self.settings, heartbeat=hb, kind="recovered", severity="info",
                subject=f"{hb.name} is working again",
                body=f"{hb.name} checked in successfully.")
            return True
        return False

    # ------------------------------------------------------------------ uptime

    async def _probe(self, url: str, keyword: str | None = None) -> tuple[bool, str, int | None]:
        r = await self.net.fetch(url, follow=True, max_bytes=65_536)
        if not r.ok:
            return False, uptime_reason(r.error_kind, r.error), None
        if (r.status or 0) >= 500:
            return False, f"the server returned HTTP {r.status}", None
        # A healthy 2xx/3xx page that no longer shows the expected word is broken, even
        # though the server answered (silent breakage). Don't apply this to 4xx: the server
        # answered but didn't serve the real page (403 is often bot protection blocking us).
        if keyword and (r.status or 0) < 400 and keyword.casefold() not in r.text.casefold():
            return False, f'HTTP {r.status}, but the page no longer shows "{keyword}"', None
        # 4xx still means the server answered (403 is often bot protection), so the site is up.
        return True, f"HTTP {r.status}", int(r.elapsed * 1000)

    async def we_are_online(self) -> bool:
        """Is our own network working? Cached for a minute."""
        if not self.settings.canary_urls:
            return True
        now = time.monotonic()
        if self._online_cache and now - self._online_cache[0] < 60:
            return self._online_cache[1]
        results = await asyncio.gather(*(self._probe(u) for u in self.settings.canary_urls))
        online = any(ok for ok, _, _ in results)
        self._online_cache = (now, online)
        return online

    async def run_uptime(self, site_id: str) -> None:
        async with self.db.session() as s:
            site = await s.get(Site, site_id)
            if site is None:
                return
            org = await s.get(Organization, site.org_id)
            plan = get_plan(org.plan if org else "free")

            ok, detail, ms = await self._probe(site.url, site.uptime_keyword)
            if not ok:  # confirm before calling it down
                await self._sleep(self.settings.uptime_retry_seconds)
                ok, detail, ms = await self._probe(site.url, site.uptime_keyword)

            now = utcnow()
            if not ok and not await self.we_are_online():
                log.warning("our network looks down; not marking %s as down", site.url)
                site.next_uptime_at = now + OUR_NETWORK_RECHECK
                await s.commit()
                return

            was_up = site.is_up
            site.is_up = ok
            site.last_uptime_at = now
            site.last_uptime_error = None if ok else detail
            site.last_response_ms = ms
            site.next_uptime_at = now + plan.uptime_interval

            if not ok and was_up is not False:
                site.down_since = now
                await raise_alert(
                    s, self.mailer, self.settings, site=site, kind="down", severity="critical",
                    subject=f"{site.name} is down",
                    body=(f"{site.url} failed its check ({detail}).\n"
                          f"We checked twice, {self.settings.uptime_retry_seconds:g} seconds "
                          "apart, and confirmed our own connection was working."),
                )
            elif ok and was_up is False:
                downtime = now - site.down_since if site.down_since else None
                site.down_since = None
                after = f" after {format_duration(downtime)}" if downtime else ""
                await raise_alert(
                    s, self.mailer, self.settings, site=site, kind="up", severity="info",
                    subject=f"{site.name} is back up",
                    body=f"{site.url} is responding again{after}.",
                )
            else:
                await s.commit()

    # ------------------------------------------------------------------ scans

    async def run_scan(self, site_id: str) -> None:
        async with self.db.session() as s:
            site = await s.get(Site, site_id)
            if site is None:
                return
            org = await s.get(Organization, site.org_id)
            plan = get_plan(org.plan if org else "free")
            deep = plan.deep_checks and site.verified_at is not None

            scan_row = Scan(org_id=site.org_id, site_id=site.id, deep=deep, status="running")
            s.add(scan_row)
            await s.commit()

            try:
                report = await scan([SiteConfig(name=site.name, url=site.url, deep=deep,
                                                expected_dns=site.dns_baseline)],
                                    self.scanner_config, network=self.net)
            except Exception as exc:
                log.exception("scan of %s failed", site.url)
                scan_row.status = "failed"
                scan_row.error = f"{exc.__class__.__name__}: {exc}"
                scan_row.finished_at = utcnow()
                site.next_scan_at = utcnow() + RETRY_FAILED_SCAN
                await s.commit()
                return

            result = report.sites[0]
            dns, look = result.facts.get("dns"), result.facts.get("lookalikes")
            if dns is not None or look is not None:
                current = dict(site.dns_current or {})
                current.update(dns or {})
                if look is not None:
                    current["lookalikes"] = look
                site.dns_current = current
                if site.dns_baseline is None and dns is not None:
                    # The first records seen are the reference. Look-alike domains are not:
                    # they are reported until the customer says they know them.
                    site.dns_baseline = dict(dns)
            decided = await decisions.for_site(s, site)
            # "Fixed" decisions are settled by this scan: drop them. If the problem is still
            # there it simply shows again.
            for key, d in list(decided.items()):
                if d.status == decisions.FIXED:
                    await s.delete(d)
                    del decided[key]
            previous = set()
            if site.last_scan_id:
                previous = set((await s.execute(
                    select(FindingRow.check_id, FindingRow.title).where(
                        FindingRow.scan_id == site.last_scan_id, FindingRow.rank >= SERIOUS)
                )).all())

            s.add_all(
                FindingRow(
                    org_id=site.org_id, site_id=site.id, scan_id=scan_row.id,
                    check_id=f.check_id, severity=f.severity.value, rank=f.severity.rank,
                    title=f.title, detail=f.detail, why=f.why, fix=f.fix, evidence=f.evidence,
                )
                for f in result.findings
            )
            now = utcnow()
            counts: dict[str, int] = {}
            for f in result.findings:
                counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
            scan_row.status = "done"
            scan_row.finished_at = now
            scan_row.worst = result.worst.value if result.worst else None
            scan_row.counts = counts
            scan_row.checks = [c.model_dump(mode="json") for c in result.checks]
            site.last_scan_id = scan_row.id
            site.last_scan_at = now
            site.worst = decisions.worst(  # accepted risks don't count
                f.severity.value for f in result.findings
                if (f.check_id, f.title) not in decided)
            site.next_scan_at = now + plan.scan_interval
            await s.commit()

            new_serious = [f for f in result.findings
                           if f.severity.rank >= SERIOUS
                           and (f.check_id, f.title) not in previous
                           and (f.check_id, f.title) not in decided]
            if new_serious:
                worst = max(new_serious, key=lambda f: f.severity.rank).severity
                lines = [f"- [{f.severity.value.upper()}] {f.title}: {f.detail}\n  Fix: {f.fix}"
                         for f in new_serious]
                n = len(new_serious)
                await raise_alert(
                    s, self.mailer, self.settings, site=site, kind="findings",
                    severity=worst.value,
                    subject=f"{n} new serious problem{'s' if n != 1 else ''} on {site.name}",
                    body=f"The latest scan of {site.url} found:\n\n" + "\n".join(lines),
                )

            await s.execute(
                delete(Scan).where(
                    Scan.site_id == site.id,
                    Scan.started_at < now - timedelta(days=plan.history_days),
                    Scan.id != site.last_scan_id,
                )
            )
            await s.commit()

    async def run_public_scan(self, scan_id: str) -> None:
        """Basic checks only (never deep): the person asking may not own the site."""
        async with self.db.session() as s:
            row = await s.get(PublicScan, scan_id)
            if row is None:
                return
            try:
                report = await scan([SiteConfig(name=row.host, url=row.url, deep=False)],
                                    self.scanner_config, network=self.net)
            except Exception as exc:
                log.exception("public scan of %s failed", row.url)
                row.status, row.finished_at = "failed", utcnow()
                row.error = f"{exc.__class__.__name__}: {exc}"
                await s.commit()
                return
            findings = sorted(report.sites[0].findings,
                              key=lambda f: (-f.severity.rank, f.check_id))
            result = grade(findings)
            counts: dict[str, int] = {}
            for f in findings:
                counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
            row.findings = [f.model_dump(mode="json", include=PUBLIC_FINDING_FIELDS)
                            for f in findings]
            row.counts = counts
            row.grade, row.score = result.letter, result.score
            row.status, row.finished_at = "done", utcnow()
            await s.commit()
