"""Passwords, login sessions, CSRF tokens and login rate limiting."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import timedelta

from pwdlib import PasswordHash
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from webguild.cloud.models import Organization, User, UserSession
from webguild.core.models import utcnow

SESSION_COOKIE = "wg_session"
ANON_CSRF_COOKIE = "wg_csrf"
MFA_COOKIE = "wg_mfa"  # between the password and the two-factor code
MFA_WINDOW = timedelta(minutes=10)
MIN_PASSWORD_LENGTH = 10

_hasher = PasswordHash.recommended()  # Argon2id
_DUMMY_HASH = _hasher.hash("timing-equaliser-not-a-real-password")


# ------------------------------------------------------------------------------ passwords


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str | None) -> tuple[bool, str | None]:
    """(valid, new_hash_if_rehash_needed). Takes the same time whether or not the user exists."""
    if password_hash is None:
        _hasher.verify(password, _DUMMY_HASH)
        return False, None
    return _hasher.verify_and_update(password, password_hash)


def password_problem(password: str) -> str | None:
    if len(password) < MIN_PASSWORD_LENGTH:
        return f"Use at least {MIN_PASSWORD_LENGTH} characters."
    if len(password) > 256:
        return "Use at most 256 characters."
    return None


# ------------------------------------------------------------------------------ tokens


def new_token() -> str:
    return secrets.token_urlsafe(32)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def tokens_match(a: str | None, b: str | None) -> bool:
    return bool(a) and bool(b) and hmac.compare_digest(str(a), str(b))


# ------------------------------------------------------------------------------ sessions


@dataclass
class CurrentUser:
    user: User
    org: Organization
    session: UserSession

    @property
    def csrf_token(self) -> str:
        return self.session.csrf_token


async def create_session(db: AsyncSession, user: User, days: int, *, pending: bool = False) -> str:
    """Create a session and return the raw token for the cookie (only its hash is stored).

    pending=True: the password was right but the two-factor code is still needed. Such a
    session lasts 10 minutes and logs nobody in; it only allows entering the code.
    """
    token = new_token()
    db.add(UserSession(
        user_id=user.id,
        token_hash=token_hash(token),
        csrf_token=new_token(),
        expires_at=utcnow() + (MFA_WINDOW if pending else timedelta(days=days)),
        mfa_pending=pending,
    ))
    if not pending:
        user.last_login_at = utcnow()
    await db.commit()
    return token


async def load_session(
    db: AsyncSession, token: str | None, *, pending: bool = False
) -> CurrentUser | None:
    """The logged-in user for a session cookie. With pending=True, instead the user who is
    halfway through a two-factor login."""
    if not token:
        return None
    row = (await db.execute(
        select(UserSession, User, Organization)
        .join(User, User.id == UserSession.user_id)
        .join(Organization, Organization.id == User.org_id)
        .where(UserSession.token_hash == token_hash(token),
               UserSession.mfa_pending.is_(pending))
    )).first()
    if row is None:
        return None
    session, user, org = row
    if session.expires_at <= utcnow():
        await db.delete(session)
        await db.commit()
        return None
    return CurrentUser(user=user, org=org, session=session)


async def end_session(db: AsyncSession, token: str | None) -> None:
    if token:
        await db.execute(delete(UserSession).where(UserSession.token_hash == token_hash(token)))
        await db.commit()


async def end_all_sessions(db: AsyncSession, user: User) -> None:
    """Log the user out everywhere (after a password reset). Caller commits."""
    await db.execute(delete(UserSession).where(UserSession.user_id == user.id))


# ------------------------------------------------------------------------------ rate limit


class LoginLimiter:
    """Counts failed logins per IP and per email in a sliding window (in memory).

    One process is enough for now; move to the database or Redis when running several.
    """

    def __init__(self, max_failures: int, window_seconds: float):
        self.max_failures = max_failures
        self.window = window_seconds
        self._failures: dict[str, deque[float]] = defaultdict(deque)

    def _prune(self, key: str, now: float) -> deque[float]:
        q = self._failures[key]
        while q and now - q[0] > self.window:
            q.popleft()
        return q

    def blocked(self, *keys: str) -> bool:
        now = time.monotonic()
        return any(len(self._prune(k, now)) >= self.max_failures for k in keys)

    def failed(self, *keys: str) -> None:
        now = time.monotonic()
        for k in keys:
            self._prune(k, now).append(now)

    def succeeded(self, *keys: str) -> None:
        for k in keys:
            self._failures.pop(k, None)
