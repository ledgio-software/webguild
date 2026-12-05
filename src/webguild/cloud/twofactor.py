"""Two-factor login with an authenticator app (TOTP, RFC 6238), plus recovery codes.

- Secrets are stored encrypted (AES-256-GCM, key from WEBGUILD_SECRET_KEY), so a copy of the
  database alone cannot produce codes.
- A code is accepted only once: we remember the last time-step used, so a code seen over
  someone's shoulder cannot be replayed.
- Recovery codes are stored as hashes and each works once.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import re
import secrets
import time

import pyotp
import segno
from cryptography.exceptions import InvalidTag
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from webguild.cloud.models import Channel, Organization, User
from webguild.cloud.settings import CloudSettings

log = logging.getLogger("webguild.twofactor")

ISSUER = "WebGuild"
STEP_SECONDS = 30
RECOVERY_CODES = 10
_DEV_KEY = "webguild-development-only-key"
V2 = "wg2."  # AES-256-GCM; older values are Fernet tokens (they start with "gAAAA")


class SecretKeyMissing(RuntimeError):
    pass


def check_key(settings: CloudSettings) -> None:
    """Production (secure cookies) must have its own secret key."""
    if settings.secure_cookies and settings.secret_key is None:
        raise SecretKeyMissing(
            "Set WEBGUILD_SECRET_KEY to a long random value before running in production."
        )


def _raw_key(settings: CloudSettings) -> bytes:
    raw = settings.secret_key.get_secret_value() if settings.secret_key else _DEV_KEY
    return raw.encode()


def _fernet(settings: CloudSettings) -> Fernet:
    """The old format (AES-128): still read, never written."""
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(_raw_key(settings)).digest()))


def _aes(settings: CloudSettings) -> AESGCM:
    key = HKDF(algorithm=SHA256(), length=32, salt=None,
               info=b"webguild stored secrets v2").derive(_raw_key(settings))
    return AESGCM(key)


def encrypt(settings: CloudSettings, value: str) -> str:
    """AES-256-GCM. A 256-bit key stays out of reach of quantum computers too (Grover's
    algorithm at most halves the strength of a symmetric key)."""
    nonce = secrets.token_bytes(12)
    sealed = _aes(settings).encrypt(nonce, value.encode(), None)
    return V2 + base64.urlsafe_b64encode(nonce + sealed).decode().rstrip("=")


def decrypt(settings: CloudSettings, value: str) -> str | None:
    try:
        if value.startswith(V2):
            data = base64.urlsafe_b64decode(value[len(V2):] + "=" * (-len(value) % 4))
            return _aes(settings).decrypt(data[:12], data[12:], None).decode()
        return _fernet(settings).decrypt(value.encode()).decode()
    except (InvalidToken, InvalidTag, ValueError):
        log.error("cannot decrypt a stored secret: was WEBGUILD_SECRET_KEY changed?")
        return None


def is_current(value: str) -> bool:
    """True if a stored secret already uses the newest format."""
    return value.startswith(V2)


async def upgrade_stored(session: AsyncSession, settings: CloudSettings) -> int:
    """Re-encrypt secrets still in the old format with AES-256-GCM. Caller commits.

    Values that can't be read (a changed key) are left untouched."""
    columns = [(User, "totp_secret"), (Organization, "paystack_email_token"),
               (Channel, "target_encrypted"), (Channel, "signing_secret")]
    upgraded = 0
    for model, name in columns:
        column = getattr(model, name)
        rows = (await session.execute(select(model).where(
            column.is_not(None), ~column.startswith(V2)))).scalars().all()
        for row in rows:
            plain = decrypt(settings, getattr(row, name))
            if plain is not None:
                setattr(row, name, encrypt(settings, plain))
                upgraded += 1
    return upgraded


def new_secret() -> str:
    return pyotp.random_base32()


def setup_uri(secret: str, email: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name=ISSUER)


def qr_svg(uri: str) -> str:
    """The QR code as inline SVG (no images to load, nothing for the CSP to allow)."""
    return segno.make(uri, error="m").svg_inline(scale=5, dark="#111", light="#fff")


def _clean(code: str) -> str:
    return re.sub(r"[\s-]", "", code or "").lower()


def check_code(secret: str, code: str, last_step: int | None) -> int | None:
    """The time-step of a valid, unused code (allowing one step of clock drift), or None."""
    code = _clean(code)
    if not re.fullmatch(r"\d{6}", code):
        return None
    totp = pyotp.TOTP(secret)
    now = int(time.time() // STEP_SECONDS)
    for step in (now - 1, now, now + 1):
        if last_step is not None and step <= last_step:
            continue  # already used, or older than a code already used
        if hmac.compare_digest(totp.generate_otp(step), code):
            return step
    return None


def _hash(code: str) -> str:
    return hashlib.sha256(_clean(code).encode()).hexdigest()


def new_recovery_codes() -> tuple[list[str], list[str]]:
    """(codes to show the user once, hashes to store)."""
    codes = []
    for _ in range(RECOVERY_CODES):
        raw = secrets.token_hex(5)
        codes.append(f"{raw[:5]}-{raw[5:]}")
    return codes, [_hash(c) for c in codes]


def use_recovery_code(user: User, code: str) -> bool:
    """Accept and use up a recovery code. Caller commits."""
    if not re.fullmatch(r"[0-9a-f]{10}", _clean(code)):
        return False
    wanted = _hash(code)
    remaining = list(user.recovery_codes or [])
    for stored in remaining:
        if hmac.compare_digest(stored, wanted):
            remaining.remove(stored)
            user.recovery_codes = remaining
            return True
    return False


def verify_login(settings: CloudSettings, user: User, code: str) -> str | None:
    """Check a code typed at login. Returns "totp", "recovery", or None. Caller commits."""
    secret = decrypt(settings, user.totp_secret) if user.totp_secret else None
    if secret:
        step = check_code(secret, code, user.totp_last_step)
        if step is not None:
            user.totp_last_step = step
            return "totp"
    if use_recovery_code(user, code):
        return "recovery"
    return None


def enabled(user: User) -> bool:
    return user.totp_enabled_at is not None


def disable(user: User) -> None:
    user.totp_secret = None
    user.totp_enabled_at = None
    user.totp_last_step = None
    user.recovery_codes = []
