"""Botnet control servers: abuse.ch Feodo Tracker's list of addresses that malware such as
Emotet, QakBot, Dridex and the ransomware crews that follow them phone home to.

Agents fetch it from us (never from abuse.ch, so they only ever talk to WebGuild) and check
their own connections against it on the machine: addresses never leave the machine, only
a count and the program name do. The list is fetched at most every 6 hours and kept in the
vulnerability record cache under one id, like the CISA KEV catalog.
"""

from __future__ import annotations

import ipaddress
import logging
from datetime import datetime, timedelta

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from webguild.cloud.models import VulnRecord

log = logging.getLogger("webguild.blocklist")

CACHE_ID = "feed:botnet-c2"
REFRESH = timedelta(hours=6)
RETRY = timedelta(hours=1)
MAX_ENTRIES = 50_000


def parse(text: str) -> list[str]:
    """Public IP addresses, one per line; # starts a comment."""
    out: set[str] = set()
    for line in text.splitlines():
        item = line.split("#", 1)[0].strip().split(",")[0].strip()
        if not item:
            continue
        try:
            ip = ipaddress.ip_address(item)
        except ValueError:
            continue
        if ip.is_global:
            out.add(str(ip))
        if len(out) >= MAX_ENTRIES:
            break
    return sorted(out)


async def addresses(s: AsyncSession, client: httpx.AsyncClient, url: str,
                    now: datetime) -> tuple[list[str], datetime | None]:
    """The list and when it was fetched, from the cache or the feed. An empty url turns it
    off. On failure the old list is used (or none). Caller commits."""
    if not url:
        return [], None
    row = await s.get(VulnRecord, CACHE_ID)
    if row is not None and row.fetched_at > now - REFRESH:
        return list(row.data.get("ips") or []), row.fetched_at
    try:
        r = await client.get(url, timeout=60, follow_redirects=True)
        r.raise_for_status()
        ips = parse(r.text)
    except httpx.HTTPError as exc:
        log.warning("botnet list download failed: %s", exc)
        if row is not None:
            row.fetched_at = now - REFRESH + RETRY
            return list(row.data.get("ips") or []), row.fetched_at
        return [], None
    # An empty list is a real answer (the recommended list is sometimes empty).
    if row is None:
        row = VulnRecord(id=CACHE_ID)
        s.add(row)
    row.data, row.fetched_at = {"ips": ips}, now
    return ips, now
