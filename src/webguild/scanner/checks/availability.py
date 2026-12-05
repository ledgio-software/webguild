from __future__ import annotations

from webguild.core.models import Severity
from webguild.scanner.context import ScanContext
from webguild.scanner.registry import CheckSkipped, check


@check("availability", ids=("UP-1", "UP-2"), description="Site responds without errors, quickly")
async def availability(ctx: ScanContext) -> None:
    r = await ctx.main()
    if not r.ok:
        if r.error_kind == "tls":
            raise CheckSkipped("certificate problem; reported by the certificate check")
        ctx.add("UP-1", Severity.CRITICAL, f"No response from {ctx.site.url}: {r.error}",
                error_kind=r.error_kind)
        return

    status = r.status or 0
    if status >= 500:
        ctx.add("UP-1", Severity.CRITICAL, f"The site returned an error (HTTP {status}).",
                status=status)
    elif status in (401, 403, 429):
        ctx.add(
            "UP-1", Severity.MEDIUM,
            f"The site refused our scanner (HTTP {status}). If visitors can open it normally, "
            "a firewall or bot protection is blocking WebGuild, and other checks may be "
            "incomplete.",
            status=status,
        )
    elif status >= 400:
        ctx.add("UP-1", Severity.HIGH, f"The home page returned HTTP {status}.", status=status)

    if r.elapsed > ctx.settings.slow_seconds:
        ctx.add("UP-2", Severity.LOW,
                f"The page took {r.elapsed:.1f} s to load (limit {ctx.settings.slow_seconds:g} s).",
                seconds=round(r.elapsed, 2))
