"""Protection APIs that a customer's app calls while it runs (/v1/protect/...).

- login: report each login; we answer allow, challenge or block (see protect.py).
- password: has this password been in a data breach? Only the first 5 characters of its
  SHA-1 hash are sent (k-anonymity, as Have I Been Pwned does): the password, and even its
  full hash, never leave the customer's server.
- url: is this link on Google's malware or phishing lists?

Any key can call these, and "protect" keys can call nothing else, so the key an app keeps on
its servers can't read the customer's findings if it leaks.
"""

from __future__ import annotations

import time
from datetime import UTC, datetime
from typing import Literal
from urllib.parse import quote, urlsplit

import httpx
from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

from webguild.cloud import protect
from webguild.cloud.web.deps import DB, app_state
from webguild.cloud.web.routes_devapi import ApiError, ProtectKey
from webguild.core.models import utcnow
from webguild.scanner.checks.intel import THREAT_NAMES, WEB_RISK

router = APIRouter(prefix="/v1/protect")

URL_CACHE_SECONDS = 30 * 60
URL_CACHE_SIZE = 10_000
Action = Literal["allow", "challenge", "block"]


# ------------------------------------------------------------------------------ login guard


class LoginReport(BaseModel):
    user: str = Field(min_length=1, max_length=320, examples=["ama@example.com"],
                      description="The name or email typed in. Stored only as a keyed hash.")
    ip: str = Field(max_length=64, examples=["203.0.113.9"],
                    description="The visitor's address. Stored only as a keyed hash.")
    outcome: Literal["attempt", "failure", "success"] = Field(description=(
        "attempt: before checking the password (nothing is recorded). failure or success: "
        "after checking it."))


class LoginAnswer(BaseModel):
    action: Action = Field(description=(
        "allow: carry on. challenge: ask for a second factor or a CAPTCHA before letting "
        "them in. block: refuse without checking the password."))
    reasons: list[str]
    retry_after: int | None = Field(description="Seconds until a blocked login may try again.")


@router.post("/login", response_model=LoginAnswer, tags=["Protect"],
             summary="Login guard: report a login, get allow, challenge or block",
             description="Call with outcome=attempt before checking the password, then with "
                         "failure or success after. Failed logins of many accounts from one "
                         "address, or a wave across your app, raise an alert.")
async def login(request: Request, db: DB, caller: ProtectKey, body: LoginReport) -> LoginAnswer:
    try:
        ip = protect.normal_ip(body.ip)
    except protect.BadAddress:
        raise ApiError(422, "invalid_ip", "ip must be an IPv4 or IPv6 address.") from None
    settings = app_state(request).settings
    org_id = caller.org.id
    user_hash = protect.pseudonym(settings, org_id, "user", protect.normal_user(body.user))
    ip_hash = protect.pseudonym(settings, org_id, "ip", ip)
    now = utcnow()
    decision = await protect.decide(db, org_id, user_hash, ip_hash, now)
    if body.outcome != "attempt":
        protect.record(db, org_id, user_hash, ip_hash, body.outcome == "success",
                       decision.action, now)
        await db.flush()
        decision = await protect.decide(db, org_id, user_hash, ip_hash, now)
        await db.commit()
    return LoginAnswer(action=decision.action,  # type: ignore[arg-type]
                       reasons=decision.reasons, retry_after=decision.retry_after)


# ------------------------------------------------------------------------------ passwords


class PasswordRange(BaseModel):
    sha1_prefix: str = Field(pattern=r"^[0-9A-Fa-f]{5}$", examples=["21BD1"], description=(
        "The first 5 characters of the password's SHA-1 hash, in hex."))


class PasswordMatches(BaseModel):
    matches: dict[str, int] = Field(description=(
        "The other 35 hex characters of every breached password hash starting with your "
        "prefix, and how often each was seen. If your hash's ending is a key here, the "
        "password has been in a breach: don't allow it."))


@router.post("/password", response_model=PasswordMatches, tags=["Protect"],
             summary="Breached password check (the password never leaves your server)")
async def password(request: Request, caller: ProtectKey, body: PasswordRange) -> PasswordMatches:
    base = app_state(request).settings.pwned_passwords_api
    if not base:
        raise ApiError(503, "unavailable", "Password checks are switched off here.")
    client = app_state(request).network.client
    try:
        # Padding hides from anyone watching the network how many matches there were.
        r = await client.get(f"{base.rstrip('/')}/range/{body.sha1_prefix.upper()}",
                             headers={"Add-Padding": "true"}, timeout=10)
        r.raise_for_status()
    except httpx.HTTPError:
        raise ApiError(503, "breach_list_unavailable",
                       "The breached-password list did not answer. Try again in a minute.",
                       {"Retry-After": "60"}) from None
    matches = {}
    for line in r.text.splitlines():
        suffix, _, count = line.strip().partition(":")
        if len(suffix) == 35 and count.isdigit() and int(count) > 0:
            matches[suffix.upper()] = int(count)
    return PasswordMatches(matches=matches)


# ------------------------------------------------------------------------------ links


class LinkCheck(BaseModel):
    url: str = Field(max_length=2048, examples=["http://example.com/login"])


class LinkAnswer(BaseModel):
    url: str
    safe: bool
    threats: list[str] = Field(description='"malware", "phishing or scams", "unwanted software"')


def _expiry(expire_time: str | None) -> float:
    """Seconds to keep an answer: Google's expireTime when given, at most 30 minutes."""
    if expire_time:
        try:
            when = datetime.fromisoformat(expire_time.replace("Z", "+00:00"))
            return max(0.0, min(URL_CACHE_SECONDS, (when - datetime.now(UTC)).total_seconds()))
        except ValueError:
            pass
    return URL_CACHE_SECONDS


@router.post("/url", response_model=LinkAnswer, tags=["Protect"],
             summary="Is this link on Google's malware or phishing lists?")
async def url(request: Request, caller: ProtectKey, body: LinkCheck) -> LinkAnswer:
    parts = urlsplit(body.url.strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ApiError(422, "invalid_url", "Send an http:// or https:// address.")
    state = app_state(request)
    key = state.settings.web_risk_key
    if key is None:
        raise ApiError(503, "unavailable",
                       "Link checks need a Google Web Risk key on this WebGuild server.")
    link = body.url.strip()
    cached = state.url_cache.get(link)
    if cached and cached[0] > time.monotonic():
        threats = cached[1]
    else:
        query = "&".join(f"threatTypes={t}" for t in THREAT_NAMES)
        try:
            r = await state.network.client.get(
                f"{WEB_RISK}?{query}&uri={quote(link, safe='')}&key={key.get_secret_value()}",
                timeout=10)
            r.raise_for_status()
            threat = r.json().get("threat") or {}
        except (httpx.HTTPError, ValueError):
            raise ApiError(503, "lists_unavailable",
                           "Google's lists did not answer. Try again in a minute.",
                           {"Retry-After": "60"}) from None
        threats = [THREAT_NAMES.get(t, t.lower()) for t in threat.get("threatTypes") or []]
        if len(state.url_cache) >= URL_CACHE_SIZE:
            state.url_cache.pop(next(iter(state.url_cache)))  # the oldest
        state.url_cache[link] = (time.monotonic() + _expiry(threat.get("expireTime")), threats)
    return LinkAnswer(url=link, safe=not threats, threats=threats)
