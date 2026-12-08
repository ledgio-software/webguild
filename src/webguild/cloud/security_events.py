"""High-signal security events: who is probing WebGuild itself, and what they are targeting.

These are not customer findings. They record attacks on WebGuild's own surface — a bad API
key, a URL that resolves to a private network (an SSRF attempt), a hit on a decoy route —
so staff can see an attack forming and what it is aimed at.

Privacy, by design:
- Never records raw API keys, passwords, tokens or request bodies. Only safe fields: the
  event kind, request path/method, the public `wg_...` key prefix, and the outcome.
- The source address is stored only as a salted, non-reversible hash (keyed with the
  deployment secret), so staff can tell that one source hit many targets without WebGuild
  keeping a list of visitor IP addresses.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from webguild.cloud.models import SecurityEvent
from webguild.cloud.settings import CloudSettings
from webguild.cloud.twofactor import _raw_key

BAD_API_KEY = "bad_api_key"
BLOCKED_SSRF = "blocked_ssrf"
CANARY = "canary"
CROSS_TENANT = "cross_tenant"


def source_hash(settings: CloudSettings, ip: str) -> str:
    key = hashlib.sha256(b"webguild-security-events\x00" + _raw_key(settings)).digest()
    return hmac.new(key, ip.encode(), hashlib.sha256).hexdigest()[:32]


def record(
    db: AsyncSession, settings: CloudSettings, *, kind: str, ip: str,
    org_id: str | None = None, **detail: Any,
) -> None:
    """Add a security event; it is saved with the caller's next commit."""
    db.add(SecurityEvent(kind=kind, source=source_hash(settings, ip), org_id=org_id,
                         detail=detail))


async def recent(db: AsyncSession, limit: int = 200) -> list[SecurityEvent]:
    rows = await db.execute(
        select(SecurityEvent).order_by(SecurityEvent.at.desc()).limit(limit))
    return list(rows.scalars())
