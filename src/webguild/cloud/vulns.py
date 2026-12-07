"""Known security holes in a system's installed packages, from OSV.dev.

OSV.dev (run by Google, free, no key) collects the Linux distributions' own security
advisories. We send it package names and versions only: never anything about the
customer. Results:

- Only holes an update already fixes are problems: that is something the customer can do.
  Holes with no fix yet are counted, not alerted.
- Severity comes from the record (the distribution's own rating, or a CVSS 3 score). Debian
  records often have none; then we use the upstream CVE record's score.
- Records are public, so they are cached for everyone (VulnRecord) and refreshed weekly.
"""

from __future__ import annotations

import asyncio
import logging
import math
import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from webguild.cloud.models import VulnRecord
from webguild.core.agent_report import Inventory

log = logging.getLogger("webguild.vulns")

BATCH = 1000                      # OSV's limit per querybatch
CACHE_FOR = timedelta(days=7)
MAX_RECORDS = 1500                # per system per check: keeps one huge server bounded
FETCHES_AT_ONCE = 8
ORDER = ["unknown", "low", "medium", "high", "critical"]


class OsvError(Exception):
    pass


# ------------------------------------------------------------------------------ severity

_CVSS_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def _roundup(value: float) -> float:
    whole = round(value * 100_000)
    if whole % 10_000 == 0:
        return whole / 100_000.0
    return (math.floor(whole / 10_000) + 1) / 10.0


def cvss3_score(vector: str) -> float | None:
    """The CVSS 3.x base score of a vector such as "CVSS:3.1/AV:N/AC:L/..."."""
    try:
        m = dict(part.split(":", 1) for part in vector.split("/")[1:])
        scope_changed = m["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if scope_changed else 0.62,
              "H": 0.5 if scope_changed else 0.27}[m["PR"]]
        iss = 1 - ((1 - _CVSS_WEIGHTS["CIA"][m["C"]]) * (1 - _CVSS_WEIGHTS["CIA"][m["I"]])
                   * (1 - _CVSS_WEIGHTS["CIA"][m["A"]]))
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed \
            else 6.42 * iss
        exploit = (8.22 * _CVSS_WEIGHTS["AV"][m["AV"]] * _CVSS_WEIGHTS["AC"][m["AC"]] * pr
                   * _CVSS_WEIGHTS["UI"][m["UI"]])
    except (KeyError, ValueError):
        return None
    if impact <= 0:
        return 0.0
    total = 1.08 * (impact + exploit) if scope_changed else impact + exploit
    return _roundup(min(total, 10))


def level(score: float) -> str:
    if score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    return "low" if score > 0 else "unknown"


_WORDS = {"negligible": "low", "low": "low", "unimportant": "low", "moderate": "medium",
          "medium": "medium", "important": "high", "high": "high", "critical": "critical"}


def severity_of(record: dict[str, Any]) -> str:
    """The record's own rating: the distribution's word, else a CVSS 3 score."""
    found = "unknown"
    for item in record.get("severity") or []:
        score = str(item.get("score", ""))
        if item.get("type") == "CVSS_V3":
            value = cvss3_score(score)
            if value is not None:
                return level(value)
        elif score.lower() in _WORDS:
            found = _WORDS[score.lower()]
    for affected in record.get("affected") or []:
        for extra in (affected.get("ecosystem_specific") or {},
                      affected.get("database_specific") or {}):
            for key in ("severity", "urgency"):
                word = str(extra.get(key, "")).lower()
                if word in _WORDS and found == "unknown":
                    found = _WORDS[word]
    db = record.get("database_specific") or {}
    word = str(db.get("severity", "")).lower()
    if found == "unknown" and word in _WORDS:
        found = _WORDS[word]
    return found


# ------------------------------------------------------------------------------ records


def trim(record: dict[str, Any]) -> dict[str, Any]:
    """What we keep of a record: summary, severity, upstream CVEs, fixed versions."""
    fixed: dict[str, list[str]] = {}
    for affected in record.get("affected") or []:
        pkg = affected.get("package") or {}
        key = f"{pkg.get('ecosystem', '')}|{pkg.get('name', '')}"
        for rng in affected.get("ranges") or []:
            for event in rng.get("events") or []:
                if "fixed" in event:
                    fixed.setdefault(key, []).append(str(event["fixed"])[:200])
    upstream = [u for u in (record.get("upstream") or []) + (record.get("aliases") or [])
                if str(u).startswith("CVE-")]
    summary = record.get("summary") or (record.get("details") or "").split(".")[0]
    return {"summary": re.sub(r"\s+", " ", summary)[:240], "severity": severity_of(record),
            "upstream": upstream[:5], "fixed": fixed}


def fixed_in(data: dict[str, Any], ecosystem: str, package: str,
             installed: str | None = None) -> str | None:
    """The version that fixes this record for this package: the nearest one above the
    installed version when a library fixed it on several branches (1.6 and 2.3, say)."""
    fixed = data.get("fixed") or {}
    versions = fixed.get(f"{ecosystem}|{package}")
    if versions is None:  # names differ only in capitals ("Django" and "django")
        wanted = f"{ecosystem}|{package}".casefold()
        versions = next((v for k, v in fixed.items() if k.casefold() == wanted), None)
    if not versions:
        return None
    if installed is not None:
        above = [v for v in versions if natural(v) > natural(installed)]
        if above:
            return min(above, key=natural)
    return versions[-1]


def natural(version: str) -> tuple[tuple[int, int | str], ...]:
    """Order versions by their numbers ("3.0.14-1~deb12u2" after "3.0.9-1"). Close enough
    to pick the newest of a few fix versions; not a full Debian or RPM comparison."""
    parts = re.findall(r"\d+|[a-z]+", version.lower())
    return tuple((0, int(p)) if p.isdigit() else (1, p) for p in parts)


@dataclass
class Osv:
    client: httpx.AsyncClient
    base: str = "https://api.osv.dev"

    async def query(self, inv: Inventory) -> list[list[str]]:
        """For each package (same order), the ids of records that affect its version."""
        out: list[list[str]] = []
        packages = inv.packages
        for start in range(0, len(packages), BATCH):
            chunk = packages[start:start + BATCH]
            body = {"queries": [{"package": {"name": p.name, "ecosystem": inv.ecosystem},
                                 "version": p.version} for p in chunk]}
            try:
                r = await self.client.post(f"{self.base}/v1/querybatch", json=body,
                                           timeout=60)
                r.raise_for_status()
                results = r.json().get("results") or []
            except (httpx.HTTPError, ValueError) as exc:
                raise OsvError(f"OSV.dev query failed: {exc}") from exc
            for i in range(len(chunk)):
                vulns = (results[i] if i < len(results) else {}).get("vulns") or []
                out.append([str(v["id"])[:120] for v in vulns if v.get("id")])
        return out

    async def record(self, vuln_id: str) -> dict[str, Any] | None:
        try:
            r = await self.client.get(f"{self.base}/v1/vulns/{vuln_id}", timeout=30)
        except httpx.HTTPError as exc:
            raise OsvError(f"OSV.dev record {vuln_id} failed: {exc}") from exc
        if r.status_code == 404:
            return None
        if r.status_code != 200:
            raise OsvError(f"OSV.dev record {vuln_id}: HTTP {r.status_code}")
        try:
            return r.json()
        except ValueError as exc:
            raise OsvError(f"OSV.dev record {vuln_id}: not JSON") from exc


async def records(s: AsyncSession, osv: Osv, ids: set[str],
                  now: datetime) -> dict[str, dict[str, Any]]:
    """Trimmed records by id, from the cache or OSV.dev. Caller commits."""
    have = {r.id: r for r in (await s.execute(
        select(VulnRecord).where(VulnRecord.id.in_(ids)))).scalars().all()} if ids else {}
    missing = [i for i in ids if i not in have or have[i].fetched_at < now - CACHE_FOR]
    limit = asyncio.Semaphore(FETCHES_AT_ONCE)

    async def fetch(vuln_id: str) -> tuple[str, dict[str, Any]]:
        async with limit:
            raw = await osv.record(vuln_id)
        return vuln_id, trim(raw or {})  # unknown ids are cached too, as empty records

    for vuln_id, data in await asyncio.gather(*(fetch(i) for i in missing)):
        row = have.get(vuln_id)
        if row is None:
            row = VulnRecord(id=vuln_id)
            s.add(row)
            have[vuln_id] = row
        row.data, row.fetched_at = data, now
    return {i: r.data for i, r in have.items()}


async def check(s: AsyncSession, osv: Osv, inv: Inventory, now: datetime,
                exploited: dict[str, dict[str, str]] | None = None) -> list[dict[str, Any]]:
    """Packages with security updates waiting, worst first. Caller commits.

    Each item: package, version, fixed (the update to install), severity, ids, summary,
    unfixed (holes with no update yet, counted only), and exploited: the package's holes
    on CISA's known exploited list (see kev.py). Those packages come first, as critical,
    even when no update exists yet (fixed is then None)."""
    if not inv.ecosystem:
        return []
    hits = await osv.query(inv)
    wanted = {i for ids in hits for i in ids}
    if len(wanted) > MAX_RECORDS:
        log.warning("%d records for one system; checking the first %d", len(wanted),
                    MAX_RECORDS)
        wanted = set(sorted(wanted)[:MAX_RECORDS])
    data = await records(s, osv, wanted, now)

    # Records without a rating of their own borrow the upstream CVE's.
    borrow = {c for d in data.values() if d["severity"] == "unknown" for c in d["upstream"]}
    cves = await records(s, osv, borrow - set(data), now) if borrow else {}

    def rating(d: dict[str, Any]) -> str:
        if d["severity"] != "unknown":
            return d["severity"]
        found = [cves[c]["severity"] for c in d["upstream"] if c in cves]
        return max(found, key=ORDER.index) if found else "medium"

    exploited = exploited or {}
    out = []
    for package, ids in zip(inv.packages, hits, strict=True):
        fixable, unfixed, fixes = [], [], []
        in_use: set[str] = set()  # CISA KEV ids among this package's holes
        for vuln_id in ids:
            d = data.get(vuln_id)
            if d is None:
                continue
            aliases = set(d["upstream"]) | ({vuln_id} if vuln_id.startswith("CVE-") else set())
            in_use |= aliases & exploited.keys()
            fix = fixed_in(d, inv.ecosystem, package.name, package.version)
            if fix is None:
                unfixed.append((rating(d), vuln_id, d["summary"]))
                continue
            fixable.append((rating(d), vuln_id, d["summary"]))
            fixes.append(fix)
        if not fixable and not in_use:
            continue  # nothing to install and nothing urgent: not worth a line
        holes = sorted(fixable or unfixed, key=lambda f: ORDER.index(f[0]), reverse=True)
        out.append({
            "package": package.name, "version": package.version,
            "fixed": max(fixes, key=natural) if fixes else None,
            # Attackers are using it: the most urgent update, whatever the score says.
            "severity": "critical" if in_use else holes[0][0],
            "ids": [f[1] for f in holes][:20], "count": len(fixable),
            "summary": holes[0][2], "unfixed": len(unfixed),
            "exploited": sorted(in_use),
            "ransomware": any(exploited[c].get("ransomware") for c in in_use),
        })
    out.sort(key=lambda v: (not v["exploited"], -ORDER.index(v["severity"]), -v["count"],
                            v["package"]))
    return out
