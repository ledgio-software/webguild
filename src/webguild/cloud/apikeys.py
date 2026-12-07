"""Keys for the developer API.

A key looks like ``wg_<43 random characters>``. We keep only its SHA-256 hash and the first
11 characters (so the customer can tell keys apart); the key itself is shown once. The
``wg_`` start lets secret scanners (GitHub's, for example) spot a key pasted into code.
"""

from __future__ import annotations

import secrets
from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from webguild.cloud.models import ApiKey
from webguild.cloud.security import token_hash

KEY_START = "wg_"
PREFIX_LENGTH = 11          # "wg_" and 8 characters
MAX_KEY_LENGTH = 100
MAX_KEYS = 20               # active keys per organization
SCOPES = ("read", "write", "protect")  # protect: only /v1/protect/*
TOUCH_EVERY = timedelta(minutes=1)  # last_used_at is updated at most this often


def new_key() -> str:
    return KEY_START + secrets.token_urlsafe(32)


async def active_count(db: AsyncSession, org_id: str) -> int:
    return (await db.execute(
        select(func.count()).select_from(ApiKey)
        .where(ApiKey.org_id == org_id, ApiKey.revoked_at.is_(None))
    )).scalar_one()


def create(org_id: str, name: str, scope: str, created_by: str) -> tuple[ApiKey, str]:
    """A new key row (not yet added to the session) and the key to show once."""
    if scope not in SCOPES:
        raise ValueError(scope)
    key = new_key()
    row = ApiKey(org_id=org_id, name=name.strip()[:100] or "API key", scope=scope,
                 prefix=key[:PREFIX_LENGTH], token_hash=token_hash(key),
                 created_by=created_by)
    return row, key


def from_header(value: str | None) -> str | None:
    """The key in an ``Authorization: Bearer wg_...`` header, or None."""
    if not value:
        return None
    kind, _, key = value.strip().partition(" ")
    key = key.strip()
    if kind.lower() != "bearer" or not key.startswith(KEY_START) or len(key) > MAX_KEY_LENGTH:
        return None
    return key


async def find(db: AsyncSession, key: str) -> ApiKey | None:
    """The active key row for this key, or None (unknown or revoked)."""
    row = (await db.execute(
        select(ApiKey).where(ApiKey.token_hash == token_hash(key))
    )).scalar_one_or_none()
    if row is None or row.revoked_at is not None:
        return None
    return row


def touch(row: ApiKey, now: datetime) -> bool:
    """Note that the key was used. True if the row changed (and needs a commit)."""
    if row.last_used_at is None or now - row.last_used_at >= TOUCH_EVERY:
        row.last_used_at = now
        return True
    return False
