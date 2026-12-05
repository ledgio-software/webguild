"""Runs checks against sites, in parallel, and collects a ScanReport."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable, Iterable

from webguild.core.config import ScannerConfig, SiteConfig
from webguild.core.models import CheckOutcome, CheckRun, Finding, ScanReport, SiteReport
from webguild.scanner.context import ScanContext, _findings
from webguild.scanner.network import Network
from webguild.scanner.registry import CheckSkipped, CheckSpec, all_checks

ProgressHook = Callable[[SiteReport], None]


def select_checks(only: Iterable[str] | None = None) -> list[CheckSpec]:
    specs = all_checks()
    if not only:
        return specs
    wanted = {o.lower() for o in only}
    chosen = [
        s for s in specs
        if s.name.lower() in wanted or any(i.lower() in wanted for i in s.ids)
    ]
    unknown = wanted - {s.name.lower() for s in specs} - {i.lower() for s in specs for i in s.ids}
    if unknown:
        raise ValueError(f"unknown check(s): {', '.join(sorted(unknown))}")
    return chosen


async def _run_check(
    ctx: ScanContext, spec: CheckSpec, limit_s: float
) -> tuple[CheckRun, list[Finding]]:
    if spec.deep and not ctx.deep:
        return CheckRun(check=spec.name, outcome=CheckOutcome.SKIPPED,
                        message="deep check: only runs on sites marked as yours (deep: true)"), []

    out: list[Finding] = []
    _findings.set(out)  # this task's own findings list
    started = time.perf_counter()
    outcome, message = CheckOutcome.PASSED, ""
    try:
        async with asyncio.timeout(limit_s):
            await spec.func(ctx)
    except CheckSkipped as exc:
        outcome, message = CheckOutcome.SKIPPED, str(exc)
    except TimeoutError:
        outcome, message = CheckOutcome.ERROR, f"timed out after {limit_s:g} s"
    except Exception as exc:  # a bug in one check must not stop the others
        outcome, message = CheckOutcome.ERROR, f"{exc.__class__.__name__}: {exc}"
    if out and outcome is not CheckOutcome.ERROR:
        outcome = CheckOutcome.FOUND
    run = CheckRun(check=spec.name, outcome=outcome, message=message,
                   duration_ms=int((time.perf_counter() - started) * 1000))
    return run, out


async def scan_site(
    site: SiteConfig, settings: ScannerConfig, net: Network, specs: list[CheckSpec],
    *, deep: bool,
) -> SiteReport:
    started = time.perf_counter()
    ctx = ScanContext(site, settings, net, deep=deep)
    check_timeout = settings.timeout_seconds * 6
    try:
        results = await asyncio.gather(*(_run_check(ctx, s, check_timeout) for s in specs))
    finally:
        await ctx.close()

    findings = [f for _, found in results for f in found]
    findings.sort(key=lambda f: (-f.severity.rank, f.check_id))
    return SiteReport(
        site=site.name, url=site.url, deep=deep,
        duration_ms=int((time.perf_counter() - started) * 1000),
        findings=findings, checks=[run for run, _ in results], facts=ctx.facts,
    )


async def scan(
    sites: list[SiteConfig],
    settings: ScannerConfig | None = None,
    *,
    only: Iterable[str] | None = None,
    network: Network | None = None,
    on_site_done: ProgressHook | None = None,
) -> ScanReport:
    """Scan every site. Deep checks run only on sites with deep=True."""
    settings = settings or ScannerConfig()
    specs = select_checks(only)
    net = network or Network(settings)
    limit = asyncio.Semaphore(settings.concurrency)
    started = time.perf_counter()

    async def one(site: SiteConfig) -> SiteReport:
        async with limit:
            report = await scan_site(site, settings, net, specs, deep=site.deep)
        if on_site_done:
            on_site_done(report)
        return report

    try:
        reports = await asyncio.gather(*(one(s) for s in sites))
    finally:
        if network is None:
            await net.aclose()
    return ScanReport(sites=list(reports), duration_ms=int((time.perf_counter() - started) * 1000))
