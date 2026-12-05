"""Supabase misconfiguration (deep check).

Finds the Supabase project and public key built into the site's JavaScript, then checks
which tables that public key can read. This is what any visitor could do, so it shows
whether Row Level Security actually protects the data.

Safety rules:
- Read-only: only GET requests with `limit=1`. Never writes, never pages through data.
- Never stores row values or keys: findings record table and column *names* only.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote, urljoin, urlsplit

from webguild.core.models import Severity
from webguild.scanner.context import ScanContext
from webguild.scanner.registry import CheckSkipped, check

MAX_SCRIPTS = 25
MAX_TABLES = 60

_PROJECT_URL = re.compile(rb"https://([a-z0-9]{20})\.supabase\.co")
_JWT = re.compile(rb"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")
_PUBLISHABLE = re.compile(rb"sb_publishable_[A-Za-z0-9_-]{10,}")
_SECRET = re.compile(rb"sb_secret_[A-Za-z0-9_-]{10,}")
_SCRIPT_SRC = re.compile(rb"<script\b[^>]*?\bsrc\s*=\s*[\"']([^\"']+)[\"']", re.IGNORECASE)
_LINK_TAG = re.compile(rb"<link\b[^>]*>", re.IGNORECASE)
_HREF = re.compile(rb"\bhref\s*=\s*[\"']([^\"']+)[\"']", re.IGNORECASE)

SECRET_COLUMNS = ("password", "passwd", "secret", "token", "api_key", "apikey", "private_key")
PERSONAL_COLUMNS = (
    "email", "phone", "mobile", "address", "dob", "birth", "national_id", "ghana_card",
    "id_number", "passport", "salary", "card", "iban", "account_number", "momo", "ssn",
)


def jwt_claims(token: str) -> dict[str, Any] | None:
    """Decode a JWT payload WITHOUT verifying it (we only need the role and project)."""
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        claims = json.loads(base64.urlsafe_b64decode(payload))
    except (IndexError, ValueError, binascii.Error):
        return None
    return claims if isinstance(claims, dict) else None


def script_urls(html: bytes, page_url: str) -> list[str]:
    """Same-host JavaScript files referenced by a page (script tags and modulepreload)."""
    host = urlsplit(page_url).hostname
    found: list[str] = []
    candidates = list(_SCRIPT_SRC.findall(html))
    for tag in _LINK_TAG.findall(html):
        if b"modulepreload" in tag.lower() or b'as="script"' in tag.lower():
            candidates.extend(_HREF.findall(tag))
    for raw in candidates:
        url = urljoin(page_url, raw.decode("utf-8", errors="ignore"))
        if urlsplit(url).hostname == host and url not in found:
            found.append(url)
    return found[:MAX_SCRIPTS]


@dataclass
class Discovery:
    projects: set[str] = field(default_factory=set)
    anon_keys: dict[str, str] = field(default_factory=dict)     # project ref -> key
    publishable_keys: set[str] = field(default_factory=set)
    leaked_secrets: list[tuple[str, str]] = field(default_factory=list)  # (kind, where)

    def scan(self, body: bytes, where: str) -> None:
        self.projects.update(m.decode() for m in _PROJECT_URL.findall(body))
        self.publishable_keys.update(m.decode() for m in _PUBLISHABLE.findall(body))
        if _SECRET.search(body):
            self.leaked_secrets.append(("sb_secret key", where))
        for raw in _JWT.findall(body):
            token = raw.decode()
            claims = jwt_claims(token)
            if not claims or claims.get("iss") not in ("supabase", "supabase-demo"):
                continue
            role, ref = claims.get("role"), claims.get("ref")
            if role == "service_role":
                self.leaked_secrets.append(("service_role key", where))
            elif role == "anon" and ref:
                self.anon_keys.setdefault(ref, token)
                self.projects.add(ref)

    def key_for(self, ref: str) -> str | None:
        if ref in self.anon_keys:
            return self.anon_keys[ref]
        if len(self.projects) == 1 and self.publishable_keys:
            return sorted(self.publishable_keys)[0]
        return None


def _headers(key: str) -> dict[str, str]:
    headers = {"apikey": key, "Accept": "application/json"}
    if key.startswith("eyJ"):
        headers["Authorization"] = f"Bearer {key}"
    return headers


def table_names(openapi: dict[str, Any]) -> list[str]:
    paths = openapi.get("paths", {}) if isinstance(openapi, dict) else {}
    names = [p.strip("/") for p in paths if p.strip("/") and not p.startswith("/rpc/")]
    return sorted(names)[:MAX_TABLES]


def classify_columns(columns: list[str]) -> tuple[Severity, list[str]]:
    lowered = [(c, c.lower()) for c in columns]
    secret = [c for c, low in lowered if any(h in low for h in SECRET_COLUMNS)]
    if secret:
        return Severity.CRITICAL, secret
    personal = [c for c, low in lowered if any(h in low for h in PERSONAL_COLUMNS)]
    if personal:
        return Severity.HIGH, personal
    return Severity.LOW, []


@check("supabase", ids=("SUPA-1", "SUPA-2"), deep=True,
       description="Supabase tables are protected by Row Level Security; no secret key leaked")
async def supabase(ctx: ScanContext) -> None:
    page = await ctx.main()
    if not page.ok or not page.body:
        raise CheckSkipped("home page did not load")

    found = Discovery()
    found.scan(page.body, page.final_url)
    for url in script_urls(page.body, page.final_url):
        js = await ctx.fetch(url, follow=True)
        if js.ok and js.status == 200:
            found.scan(js.body, url)

    for kind, where in found.leaked_secrets:
        ctx.add("SUPA-2", Severity.CRITICAL, f"A Supabase {kind} is visible in {where}.",
                kind=kind, location=where)

    if not found.projects:
        if found.leaked_secrets:
            return
        raise CheckSkipped("no Supabase project found in the site's scripts")

    open_tables: list[str] = []
    checked_any = False
    for ref in sorted(found.projects):
        key = found.key_for(ref)
        if key is None:
            continue
        base = f"https://{ref}.supabase.co/rest/v1/"
        spec = await ctx.fetch(base, follow=False, headers=_headers(key))
        if not spec.ok or spec.status != 200:
            continue
        try:
            tables = table_names(json.loads(spec.body))
        except ValueError:
            continue
        checked_any = True

        for table in tables:
            r = await ctx.fetch(f"{base}{quote(table, safe='')}?select=*&limit=1",
                                follow=False, headers=_headers(key), max_bytes=262_144)
            if not r.ok or r.status != 200:
                continue
            try:
                rows = json.loads(r.body)
            except ValueError:
                continue
            if not isinstance(rows, list) or not rows or not isinstance(rows[0], dict):
                continue  # empty or blocked by RLS
            columns = sorted(rows[0].keys())
            severity, sensitive = classify_columns(columns)
            if severity is Severity.LOW:
                open_tables.append(table)
                continue
            ctx.add("SUPA-1", severity,
                    f"Table '{table}' in project {ref} can be read with the public key, "
                    f"including {', '.join(sensitive)}.",
                    project=ref, table=table, columns=columns)

    if open_tables:
        ctx.add("SUPA-1", Severity.LOW,
                f"{len(open_tables)} table(s) can be read by anyone: {', '.join(open_tables)}. "
                "Fine for public content such as products or posts; otherwise enable RLS.",
                tables=open_tables)
    if not checked_any:
        raise CheckSkipped("Supabase found, but the table list is not readable with the public key")
