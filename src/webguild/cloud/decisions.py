"""Customers' decisions about findings: accept a risk, or mark something as fixed.

Accepted problems stop counting: they don't set the site's status, don't raise alerts and
are listed separately. "Fixed" hides a problem until the next scan, which runs at once:
if the problem is gone the decision has done its job; if it's still there it shows again.
"""

from __future__ import annotations

from collections.abc import Iterable

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from webguild.cloud.models import FindingDecision, FindingRow, Site
from webguild.core.models import Severity

Key = tuple[str, str]  # (check_id, title)

ACCEPTED = "accepted"
FIXED = "fixed"


async def for_site(db: AsyncSession, site: Site) -> dict[Key, FindingDecision]:
    rows = (await db.execute(select(FindingDecision).where(
        FindingDecision.site_id == site.id, FindingDecision.org_id == site.org_id
    ))).scalars()
    return {(d.check_id, d.title): d for d in rows}


def worst(severities: Iterable[str]) -> str | None:
    ranked = [Severity(s) for s in severities]
    return max(ranked, key=lambda s: s.rank).value if ranked else None


async def refresh_worst(db: AsyncSession, site: Site) -> None:
    """Recompute the site's status from its latest scan, leaving out decided problems."""
    if not site.last_scan_id:
        return
    decided = await for_site(db, site)
    rows = (await db.execute(select(FindingRow.check_id, FindingRow.title, FindingRow.severity)
                             .where(FindingRow.scan_id == site.last_scan_id,
                                    FindingRow.org_id == site.org_id))).all()
    site.worst = worst(sev for check_id, title, sev in rows if (check_id, title) not in decided)
