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

from webguild.cloud import decisions, summary
from webguild.cloud.alerts import Mailer, raise_alert
from webguild.cloud.db import Database
from webguild.cloud.models import FindingRow, Organization, PublicScan, Scan, Site
from webguild.cloud.plans import get_plan
from webguild.cloud.settings import CloudSettings
from webguild.cloud.timefmt import format_duration
from webguild.core.config import ScannerConfig, SiteConfig
from webguild.core.grade import grade
from webguild.core.models import Severity, utcnow
from webguild.scanner.engine import scan
from webguild.scanner.network import Network

log = logging.getLogger("webguild.worker")

SCAN_LEASE = timedelta(minutes=30)
UPTIME_LEASE = timedelta(minutes=5)
RETRY_FAILED_SCAN = timedelta(hours=1)
OUR_NETWORK_RECHECK = timedelta(minutes=1)
SERIOUS = Severity.HIGH.rank
PUBLIC_SCAN_TIMEOUT = timedelta(minutes=10)
PUBLIC_SCAN_KEEP = timedelta(days=30)
# What a public report shows. No evidence: only what any visitor could see for themselves.
PUBLIC_FINDING_FIELDS = {"check_id", "severity", "title", "detail", "why", "fix"}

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
        await self._housekeeping(now)
        return {"uptime": len(uptime_ids), "scans": len(scan_ids), "public": len(public_ids)}

    async def _claim_due(
        self, column: InstrumentedAttribute[datetime], now: datetime, lease: timedelta, limit: int
    ) -> list[str]:
        async with self.db.session() as s:
            due = (await s.execute(
                select(Site.id).where(column <= now).order_by(column).limit(limit)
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
            await s.commit()
        async with self.db.session() as s:
            await summary.send_due(s, self.mailer, self.settings, now)

    # ------------------------------------------------------------------ uptime

    async def _probe(self, url: str) -> tuple[bool, str, int | None]:
        r = await self.net.fetch(url, follow=True, max_bytes=65_536)
        if not r.ok:
            return False, f"{r.error_kind or 'error'}: {r.error}", None
        if (r.status or 0) >= 500:
            return False, f"HTTP {r.status}", None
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

            ok, detail, ms = await self._probe(site.url)
            if not ok:  # confirm before calling it down
                await self._sleep(self.settings.uptime_retry_seconds)
                ok, detail, ms = await self._probe(site.url)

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
                    body=(f"{site.url} is not responding ({detail}).\n"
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
                report = await scan([SiteConfig(name=site.name, url=site.url, deep=deep)],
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
