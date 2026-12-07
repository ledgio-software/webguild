"""CISA's Known Exploited Vulnerabilities catalog: holes that attackers are using right now.

A package with one of these is the most urgent update there is, whatever its CVSS score:
most break-ins through VPNs, firewalls and web apps use holes on this list. The list (about
1,500 CVE ids) is fetched at most once a day and kept in the vulnerability record cache
under one id, so it needs no table of its own and is shared by all workers.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from webguild.cloud.models import VulnRecord

log = logging.getLogger("webguild.kev")

CACHE_ID = "feed:cisa-kev"
REFRESH = timedelta(hours=24)
RETRY = timedelta(hours=1)  # after a failed download, keep the old list this long


def parse(data: object) -> dict[str, dict[str, str]]:
    """CVE id -> what CISA says about it (vendor, product, date added, ransomware use)."""
    out: dict[str, dict[str, str]] = {}
    items = data.get("vulnerabilities") if isinstance(data, dict) else None
    for item in items or []:
        cve = str(item.get("cveID", "")).strip().upper()
        if cve.startswith("CVE-") and len(cve) < 30:
            product = f"{item.get('vendorProject', '')} {item.get('product', '')}"
            out[cve] = {
                "product": product.strip()[:120],
                "added": str(item.get("dateAdded", ""))[:10],
                "ransomware": "yes" if item.get("knownRansomwareCampaignUse") == "Known" else "",
            }
    return out


async def catalog(s: AsyncSession, client: httpx.AsyncClient, url: str,
                  now: datetime) -> dict[str, dict[str, str]]:
    """The catalog, from the cache or CISA. An empty url turns it off. On failure the old
    list is used (or none). Caller commits."""
    if not url:
        return {}
    row = await s.get(VulnRecord, CACHE_ID)
    if row is not None and row.fetched_at > now - REFRESH:
        return dict(row.data.get("cves") or {})
    try:
        r = await client.get(url, timeout=60, follow_redirects=True)
        r.raise_for_status()
        cves = parse(r.json())
        if not cves:
            raise ValueError("no entries")
    except (httpx.HTTPError, ValueError) as exc:
        log.warning("CISA KEV download failed: %s", exc)
        if row is not None:
            row.fetched_at = now - REFRESH + RETRY  # try again in an hour
            return dict(row.data.get("cves") or {})
        return {}
    if row is None:
        row = VulnRecord(id=CACHE_ID)
        s.add(row)
    row.data, row.fetched_at = {"cves": cves}, now
    return cves
