"""Login guard: spot password guessing against a customer's own app.

The app reports each login to /v1/protect/login and gets an answer: allow, challenge (ask
for a second factor or a CAPTCHA) or block. We look at four patterns:

- one account failing again and again (someone guessing its password);
- one address failing again and again (a bot);
- one address failing on many different accounts (password spraying, credential stuffing);
- a wave of failures across the whole app (a botnet using many addresses).

User names and addresses are kept only as keyed hashes, different for every organization,
and only for a day. IPv6 addresses count per /64, because one machine usually has a whole
/64 to rotate through.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sqlalchemy import Select, delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from webguild.cloud.models import Alert, LoginEvent
from webguild.cloud.settings import CloudSettings
from webguild.cloud.twofactor import _raw_key

WINDOW = timedelta(minutes=15)
USER_CHALLENGE, USER_BLOCK = 5, 10     # failures on one account within WINDOW
IP_CHALLENGE, IP_BLOCK = 20, 50        # failures from one address within WINDOW
SPRAY_WINDOW = timedelta(hours=1)
SPRAY_USERS = 5                        # different accounts failed from one address
WAVE_WINDOW = timedelta(minutes=5)
WAVE_FAILURES = 100                    # failures across the app: an attack is on
KEEP = timedelta(hours=24)
ALERT_EVERY = timedelta(hours=1)       # at most one attack alert an hour per organization


class BadAddress(ValueError):
    pass


def _key(settings: CloudSettings) -> bytes:
    return hashlib.sha256(b"webguild-login-guard\x00" + _raw_key(settings)).digest()


def pseudonym(settings: CloudSettings, org_id: str, kind: str, value: str) -> str:
    """A stable stand-in for a user name or address: the same input gives the same result
    for one organization, and nothing can be read back from it."""
    message = f"{org_id}\x00{kind}\x00{value}".encode()
    return hmac.new(_key(settings), message, hashlib.sha256).hexdigest()[:32]


def normal_user(user: str) -> str:
    return user.strip().casefold()


def normal_ip(value: str) -> str:
    """The address as counted: IPv4 as is, IPv6 as its /64 network."""
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        raise BadAddress(value) from None
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped:
            return str(ip.ipv4_mapped)
        return str(ipaddress.IPv6Network(f"{ip}/64", strict=False))
    return str(ip)


@dataclass
class Decision:
    action: str = "allow"                   # allow | challenge | block
    reasons: list[str] = field(default_factory=list)
    retry_after: int | None = None          # seconds, when blocked

    def raise_to(self, action: str, reason: str, retry_after: int | None = None) -> None:
        order = ["allow", "challenge", "block"]
        if order.index(action) > order.index(self.action):
            self.action = action
        self.reasons.append(reason)
        if action == "block" and retry_after:
            self.retry_after = max(self.retry_after or 0, retry_after)


async def _count(db: AsyncSession, query: Select[tuple[int]]) -> int:
    return int((await db.execute(query)).scalar_one())


async def decide(db: AsyncSession, org_id: str, user_hash: str, ip_hash: str,
                 now: datetime) -> Decision:
    failed = (LoginEvent.org_id == org_id) & LoginEvent.ok.is_(False)
    # An account's count starts again after a successful login.
    last_ok = (await db.execute(
        select(func.max(LoginEvent.at)).where(
            LoginEvent.org_id == org_id, LoginEvent.user_hash == user_hash,
            LoginEvent.ok.is_(True), LoginEvent.at > now - WINDOW)
    )).scalar_one()
    since = max(now - WINDOW, last_ok) if last_ok else now - WINDOW
    user_failures = await _count(db, select(func.count()).where(
        failed, LoginEvent.user_hash == user_hash, LoginEvent.at > since))
    ip_failures = await _count(db, select(func.count()).where(
        failed, LoginEvent.ip_hash == ip_hash, LoginEvent.at > now - WINDOW))
    ip_accounts = await _count(db, select(func.count(func.distinct(LoginEvent.user_hash))).where(
        failed, LoginEvent.ip_hash == ip_hash, LoginEvent.at > now - SPRAY_WINDOW))
    wave = await _count(db, select(func.count()).where(
        failed, LoginEvent.at > now - WAVE_WINDOW))

    d = Decision()
    window = int(WINDOW.total_seconds())
    if user_failures >= USER_BLOCK:
        d.raise_to("block", f"{user_failures} failed logins on this account", window)
    elif user_failures >= USER_CHALLENGE:
        d.raise_to("challenge", f"{user_failures} failed logins on this account")
    if ip_failures >= IP_BLOCK:
        d.raise_to("block", f"{ip_failures} failed logins from this address", window)
    elif ip_failures >= IP_CHALLENGE:
        d.raise_to("challenge", f"{ip_failures} failed logins from this address")
    if ip_accounts >= SPRAY_USERS:
        d.raise_to("block", f"this address failed on {ip_accounts} different accounts",
                   int(SPRAY_WINDOW.total_seconds()))
    if wave >= WAVE_FAILURES:
        d.raise_to("challenge", f"{wave} failed logins across the app in 5 minutes: "
                                "an attack may be under way")
    return d


def record(db: AsyncSession, org_id: str, user_hash: str, ip_hash: str, ok: bool,
           action: str, now: datetime) -> None:
    db.add(LoginEvent(org_id=org_id, user_hash=user_hash, ip_hash=ip_hash, ok=ok,
                      action=action, at=now))


@dataclass
class Stats:
    logins: int = 0
    failures: int = 0
    challenged: int = 0
    blocked: int = 0


async def stats(db: AsyncSession, org_id: str, now: datetime) -> Stats:
    """The last 24 hours, for the Developers page."""
    rows = (await db.execute(
        select(LoginEvent.ok, LoginEvent.action, func.count())
        .where(LoginEvent.org_id == org_id, LoginEvent.at > now - KEEP)
        .group_by(LoginEvent.ok, LoginEvent.action)
    )).all()
    s = Stats()
    for ok, action, n in rows:
        s.logins += n
        s.failures += 0 if ok else n
        s.challenged += n if action == "challenge" else 0
        s.blocked += n if action == "block" else 0
    return s


@dataclass
class Wave:
    org_id: str
    failures: int
    addresses: int
    accounts: int


async def waves(db: AsyncSession, now: datetime) -> list[Wave]:
    """Organizations under attack right now that haven't had an attack alert this hour."""
    since = now - WAVE_WINDOW
    rows = (await db.execute(
        select(LoginEvent.org_id, func.count(),
               func.count(func.distinct(LoginEvent.ip_hash)),
               func.count(func.distinct(LoginEvent.user_hash)))
        .where(LoginEvent.ok.is_(False), LoginEvent.at > since)
        .group_by(LoginEvent.org_id)
        .having(func.count() >= WAVE_FAILURES)
    )).all()
    out = []
    for org_id, failures, addresses, accounts in rows:
        recent = (await db.execute(select(Alert.id).where(
            Alert.org_id == org_id, Alert.kind == "attack",
            Alert.created_at > now - ALERT_EVERY).limit(1))).first()
        if recent is None:
            out.append(Wave(org_id, failures, addresses, accounts))
    return out


async def prune(db: AsyncSession, now: datetime) -> None:
    await db.execute(delete(LoginEvent).where(LoginEvent.at < now - KEEP))
