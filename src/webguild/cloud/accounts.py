"""Email links: confirm an address, reset a password.

Links carry a random token; the database keeps only its hash, so a database leak does not
leak working links. Each link works once, and issuing a new one cancels the older ones.
"""

from __future__ import annotations

import logging
from datetime import timedelta
from urllib.parse import urlencode

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from webguild.cloud.alerts import Email, Mailer
from webguild.cloud.models import EmailToken, User
from webguild.cloud.security import new_token, token_hash
from webguild.cloud.settings import CloudSettings
from webguild.core.models import utcnow

log = logging.getLogger("webguild.accounts")

VERIFY = "verify"
RESET = "reset"
LIFETIME = {VERIFY: timedelta(hours=48), RESET: timedelta(hours=1)}
RESEND_COOLDOWN = timedelta(minutes=2)


async def issue_token(db: AsyncSession, user: User, purpose: str) -> str:
    """Create a link token (cancelling older ones for the same purpose). Caller commits."""
    await db.execute(delete(EmailToken).where(EmailToken.user_id == user.id,
                                              EmailToken.purpose == purpose))
    token = new_token()
    db.add(EmailToken(user_id=user.id, purpose=purpose, token_hash=token_hash(token),
                      expires_at=utcnow() + LIFETIME[purpose]))
    await db.flush()
    return token


async def find_token(db: AsyncSession, token: str, purpose: str) -> tuple[EmailToken, User] | None:
    """The token row and its user, if the token is valid. Does not use it up."""
    if not token or len(token) > 100:
        return None
    row = (await db.execute(
        select(EmailToken, User).join(User, User.id == EmailToken.user_id)
        .where(EmailToken.token_hash == token_hash(token), EmailToken.purpose == purpose)
    )).first()
    if row is None:
        return None
    if row[0].expires_at <= utcnow():
        await db.delete(row[0])
        await db.commit()
        return None
    return row[0], row[1]


async def use_token(db: AsyncSession, token: str, purpose: str) -> User | None:
    """Check and use up a token. Returns its user, or None if invalid. Caller commits."""
    found = await find_token(db, token, purpose)
    if found is None:
        return None
    await db.delete(found[0])
    return found[1]


async def recently_sent(db: AsyncSession, user: User, purpose: str) -> bool:
    newest = (await db.execute(
        select(EmailToken.created_at).where(EmailToken.user_id == user.id,
                                            EmailToken.purpose == purpose)
    )).scalar_one_or_none()
    return newest is not None and utcnow() - newest < RESEND_COOLDOWN


def _link(settings: CloudSettings, path: str, token: str) -> str:
    return f"{settings.base_url.rstrip('/')}{path}?{urlencode({'token': token})}"


def verify_email(settings: CloudSettings, user: User, token: str) -> Email:
    return Email(
        to=user.email,
        subject="Confirm your email for WebGuild",
        body=(
            f"Hello{' ' + user.name if user.name else ''},\n\n"
            "Open this link to confirm your email address and start monitoring your sites:\n\n"
            f"{_link(settings, '/verify-email', token)}\n\n"
            "The link works for 48 hours. If you did not create a WebGuild account, "
            "ignore this email.\n"
        ),
    )


def reset_email(settings: CloudSettings, user: User, token: str) -> Email:
    return Email(
        to=user.email,
        subject="Reset your WebGuild password",
        body=(
            "Someone asked to reset the password for this WebGuild account.\n\n"
            "Open this link to choose a new password:\n\n"
            f"{_link(settings, '/reset-password', token)}\n\n"
            "The link works for 1 hour and only once. If it was not you, ignore this email: "
            "your password has not changed.\n"
        ),
    )


async def send_quietly(mailer: Mailer, email: Email) -> None:
    """Send in the background; a mail server problem is logged, not shown to the visitor."""
    try:
        await mailer.send(email)
    except Exception:
        log.exception("sending %r to %s failed", email.subject, email.to)
