"""Exposed sensitive files (deep check).

Each probe has a content signature, so a site that answers every URL with its home page
(a "soft 404") does not cause false alarms. File contents are never stored: findings
record only the path, status and size, because these files often hold secrets.
"""

from __future__ import annotations

import asyncio
import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass

from webguild.core.models import Severity
from webguild.scanner.context import ScanContext
from webguild.scanner.network import Fetch
from webguild.scanner.registry import CheckSkipped, check

Matcher = Callable[[bytes], bool]


def _not_html(body: bytes) -> bool:
    head = body[:2048].lower()
    return b"<html" not in head and b"<!doctype" not in head


def _regex(pattern: bytes, *, min_hits: int = 1) -> Matcher:
    compiled = re.compile(pattern, re.MULTILINE)
    return lambda body: _not_html(body) and len(compiled.findall(body)) >= min_hits


def _prefix(*magic: bytes) -> Matcher:
    return lambda body: body.startswith(magic)


def _contains(*needles: bytes) -> Matcher:
    return lambda body: any(n in body for n in needles)


ENV_FILE = _regex(rb"^\s*(?:export\s+)?[A-Z][A-Z0-9_]{2,}\s*=", min_hits=2)
SQL_DUMP = _regex(rb"^(?:CREATE TABLE|INSERT INTO|-- MySQL dump|-- PostgreSQL database dump)")
ARCHIVE = _prefix(b"PK\x03\x04", b"\x1f\x8b", b"7z\xbc\xaf\x27\x1c", b"Rar!")


@dataclass(frozen=True)
class Probe:
    path: str
    severity: Severity
    matches: Matcher
    label: str


PROBES: tuple[Probe, ...] = (
    Probe("/.env", Severity.CRITICAL, ENV_FILE, "environment file with secrets"),
    Probe("/.env.local", Severity.CRITICAL, ENV_FILE, "environment file with secrets"),
    Probe("/.env.production", Severity.CRITICAL, ENV_FILE, "environment file with secrets"),
    Probe("/.git/HEAD", Severity.CRITICAL,
          _regex(rb"^(?:ref: refs/|[0-9a-f]{40}\s*$)"), "Git repository (full source code)"),
    Probe("/.git/config", Severity.CRITICAL, _regex(rb"^\[core\]"),
          "Git repository (full source code)"),
    Probe("/.aws/credentials", Severity.CRITICAL, _regex(rb"aws_secret_access_key"),
          "AWS keys"),
    Probe("/.npmrc", Severity.CRITICAL, _regex(rb"_authToken"), "npm access token"),
    Probe("/wp-config.php.bak", Severity.CRITICAL, _contains(b"DB_PASSWORD"),
          "WordPress config backup with the database password"),
    Probe("/wp-config.php~", Severity.CRITICAL, _contains(b"DB_PASSWORD"),
          "WordPress config backup with the database password"),
    Probe("/wp-config.php.save", Severity.CRITICAL, _contains(b"DB_PASSWORD"),
          "WordPress config backup with the database password"),
    Probe("/backup.zip", Severity.CRITICAL, ARCHIVE, "site backup archive"),
    Probe("/backup.tar.gz", Severity.CRITICAL, ARCHIVE, "site backup archive"),
    Probe("/site.zip", Severity.CRITICAL, ARCHIVE, "site backup archive"),
    Probe("/backup.sql", Severity.CRITICAL, SQL_DUMP, "database dump"),
    Probe("/dump.sql", Severity.CRITICAL, SQL_DUMP, "database dump"),
    Probe("/database.sql", Severity.CRITICAL, SQL_DUMP, "database dump"),
    Probe("/.htpasswd", Severity.HIGH,
          _regex(rb"^[\w.@-]+:(?:\$apr1\$|\$2[aby]\$|\{SHA\}|\$[56]\$)"), "password file"),
    Probe("/phpinfo.php", Severity.HIGH, _contains(b"phpinfo()", b"PHP Version </td>"),
          "PHP configuration page"),
    Probe("/info.php", Severity.HIGH, _contains(b"phpinfo()", b"PHP Version </td>"),
          "PHP configuration page"),
    Probe("/server-status", Severity.HIGH, _contains(b"Apache Server Status"),
          "Apache status page (shows visitors and URLs)"),
    Probe("/.DS_Store", Severity.MEDIUM, _prefix(b"\x00\x00\x00\x01Bud1"),
          "macOS folder index (reveals file names)"),
)


def is_exposed(probe: Probe, r: Fetch, soft404: Fetch | None) -> bool:
    if not r.ok or r.status != 200 or not r.body:
        return False
    if soft404 is not None and soft404.ok and soft404.status == 200 and soft404.body == r.body:
        return False
    return probe.matches(r.body)


@check("exposed-files", ids=("EXP-1",), deep=True,
       description="Secret files (.env, .git, backups) are not publicly readable")
async def exposed_files(ctx: ScanContext) -> None:
    main = await ctx.main()
    if not main.ok:
        raise CheckSkipped("site did not respond")

    soft404 = await ctx.path(f"/webguild-{secrets.token_hex(6)}.txt")
    results = await asyncio.gather(*(ctx.path(p.path) for p in PROBES))
    for probe, r in zip(PROBES, results, strict=True):
        if is_exposed(probe, r, soft404):
            ctx.add("EXP-1", probe.severity,
                    f"{probe.path} is publicly readable: {probe.label}.",
                    path=probe.path, status=r.status, bytes_read=len(r.body))
