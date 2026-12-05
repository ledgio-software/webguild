"""Alert channels besides email: Slack, Discord, Teams, signed webhooks and WhatsApp.

raise_alert() queues one Delivery per matching channel; the worker sends them with retries
(worker.run_deliveries). Webhook calls go through the same public-addresses-only network
as the scanner, so a customer cannot point us at our own private network.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta
from urllib.parse import urlsplit

import httpx
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from webguild.cloud.models import Alert, Channel, Delivery
from webguild.cloud.plans import Plan
from webguild.cloud.security import token_hash
from webguild.cloud.settings import CloudSettings
from webguild.cloud.twofactor import decrypt, encrypt
from webguild.scanner.guard import BlockedAddress

log = logging.getLogger("webguild.channels")

SEVERITIES = ["info", "low", "medium", "high", "critical"]
MIN_SEVERITY_CHOICES = {"info": "Everything, including recoveries",
                        "medium": "Medium and above", "high": "High and critical only"}
RETRY_AFTER = [timedelta(minutes=1), timedelta(minutes=5), timedelta(minutes=15),
               timedelta(hours=1)]  # then it is marked failed
CODE_VALID = timedelta(minutes=15)
CODE_ATTEMPTS = 5
GRAPH = "https://graph.facebook.com/v21.0"


@dataclass(frozen=True)
class Kind:
    label: str
    feature: str          # which plan feature allows it (Plan.alert_channels)
    placeholder: str
    help: str


KINDS: dict[str, Kind] = {
    "whatsapp": Kind("WhatsApp", "whatsapp", "+233 24 123 4567",
                     "The number, with the country code. We send a code to confirm it."),
    "slack": Kind("Slack", "webhook", "https://hooks.slack.com/services/…",
                  "In Slack: Apps → Incoming Webhooks → Add to a channel, then copy the URL."),
    "discord": Kind("Discord", "webhook", "https://discord.com/api/webhooks/…",
                    "In Discord: channel settings → Integrations → Webhooks → New webhook."),
    "teams": Kind("Microsoft Teams", "webhook", "https://….logic.azure.com/…",
                  "In Teams: the channel's … menu → Workflows → \"Post to a channel when a "
                  "webhook request is received\", then copy the URL."),
    "webhook": Kind("Webhook (JSON)", "webhook", "https://example.com/webguild-hook",
                    "We POST signed JSON to this address. See the help below for the format."),
}

HOSTS = {  # webhook URLs must really belong to the service
    "slack": ("hooks.slack.com",),
    "discord": ("discord.com", "discordapp.com"),
    "teams": (".logic.azure.com", ".webhook.office.com", ".powerplatform.com",
              ".environment.api.powerplatform.com"),
}


class DeliveryError(Exception):
    pass


def allowed(plan: Plan, kind: str) -> bool:
    return kind in KINDS and KINDS[kind].feature in plan.alert_channels


def at_least(severity: str, minimum: str) -> bool:
    rank = {s: i for i, s in enumerate(SEVERITIES)}
    return rank.get(severity, 0) >= rank.get(minimum, 2)


# ------------------------------------------------------------------------------ targets


def normalise_phone(raw: str) -> str | None:
    """+233241234567 from '+233 24 123 4567' or '00233 24…'. International format only."""
    digits = re.sub(r"[\s\-().]", "", raw.strip())
    if digits.startswith("00"):
        digits = "+" + digits[2:]
    if not re.fullmatch(r"\+[1-9]\d{7,14}", digits):
        return None
    return digits


def check_target(kind: str, raw: str, *, allow_http: bool = False) -> tuple[str, str] | str:
    """(normalised target, safe hint) or an error message."""
    raw = raw.strip()
    if kind == "whatsapp":
        phone = normalise_phone(raw)
        if phone is None:
            return "Enter the number with its country code, for example +233 24 123 4567."
        return phone, f"{phone[:4]} … {phone[-3:]}"
    parts = urlsplit(raw)
    if parts.scheme != "https" and not (allow_http and parts.scheme == "http"):
        return "The address must start with https://."
    host = (parts.hostname or "").lower()
    if not host or len(raw) > 2000:
        return "Enter the full address you copied."
    if kind in HOSTS and not any(host == h.lstrip(".") or host.endswith(h)
                                 for h in HOSTS[kind]):
        return f"That doesn't look like a {KINDS[kind].label} webhook address."
    return raw, f"{host}/…{raw[-4:]}"


def target(settings: CloudSettings, channel: Channel) -> str | None:
    return decrypt(settings, channel.target_encrypted)


def new_channel(settings: CloudSettings, org_id: str, kind: str, name: str, value: str,
                hint: str) -> tuple[Channel, str | None]:
    """A channel, and its signing secret (shown once) for JSON webhooks."""
    secret = f"whsec_{secrets.token_urlsafe(24)}" if kind == "webhook" else None
    channel = Channel(org_id=org_id, kind=kind, name=name, target_hint=hint,
                      target_encrypted=encrypt(settings, value),
                      signing_secret=encrypt(settings, secret) if secret else None)
    return channel, secret


# ------------------------------------------------------------------------------ queueing


def alert_link(settings: CloudSettings, alert: Alert) -> str:
    base = settings.base_url.rstrip("/")
    if alert.site_id:
        return f"{base}/sites/{alert.site_id}"
    if alert.heartbeat_id:
        return f"{base}/heartbeats/{alert.heartbeat_id}"
    if alert.agent_id:
        return f"{base}/systems/{alert.agent_id}"
    return base


async def whatsapp_sent_today(db: AsyncSession, org_id: str, now: datetime) -> int:
    return (await db.execute(
        select(func.count()).select_from(Delivery).join(Channel)
        .where(Delivery.org_id == org_id, Channel.kind == "whatsapp",
               Delivery.created_at >= now - timedelta(days=1)))).scalar_one()


async def queue_alert(db: AsyncSession, settings: CloudSettings, plan: Plan, alert: Alert,
                      now: datetime) -> int:
    """Queue the alert for every channel that wants it. Caller commits."""
    channels = (await db.execute(select(Channel).where(
        Channel.org_id == alert.org_id, Channel.enabled.is_(True),
        Channel.verified_at.is_not(None)))).scalars().all()
    queued = 0
    whatsapp_left: int | None = None
    for ch in channels:
        if not allowed(plan, ch.kind) or not at_least(alert.severity, ch.min_severity):
            continue
        if ch.kind == "whatsapp":
            if whatsapp_left is None:
                whatsapp_left = settings.whatsapp_daily_limit - await whatsapp_sent_today(
                    db, alert.org_id, now)
            if whatsapp_left <= 0:
                ch.last_error = "Daily WhatsApp limit reached; this alert went by email only."
                continue
            whatsapp_left -= 1
        db.add(Delivery(org_id=alert.org_id, channel_id=ch.id, alert_id=alert.id,
                        purpose="alert", kind=alert.kind, severity=alert.severity,
                        subject=alert.subject[:300], body=alert.body,
                        link=alert_link(settings, alert), next_try_at=now))
        queued += 1
    return queued


def queue_test(settings: CloudSettings, channel: Channel, now: datetime) -> Delivery:
    return Delivery(org_id=channel.org_id, channel_id=channel.id, purpose="test", kind="test",
                    severity="info", subject="Test message from WebGuild",
                    body="If you can read this, WebGuild alerts will arrive here.",
                    link=settings.base_url.rstrip("/") + "/channels", next_try_at=now)


def start_code(channel: Channel, now: datetime) -> Delivery:
    """Send a 6-digit code to a WhatsApp number to prove it is the customer's."""
    code = f"{secrets.randbelow(10**6):06d}"
    channel.code_hash = token_hash(f"{channel.id}:{code}")
    channel.code_expires_at = now + CODE_VALID
    channel.code_attempts = 0
    return Delivery(org_id=channel.org_id, channel_id=channel.id, purpose="code", kind="code",
                    severity="info", subject=code, body="", next_try_at=now)


def check_code(channel: Channel, code: str, now: datetime) -> str | None:
    """None if right (and the channel is confirmed), else why not."""
    if channel.code_hash is None or channel.code_expires_at is None \
            or channel.code_expires_at < now:
        return "The code has expired. Send a new one."
    if channel.code_attempts >= CODE_ATTEMPTS:
        return "Too many wrong codes. Send a new one."
    channel.code_attempts += 1
    if not hmac.compare_digest(channel.code_hash,
                               token_hash(f"{channel.id}:{code.strip()}")):
        return "That code is not right."
    channel.verified_at = now
    channel.code_hash = channel.code_expires_at = None
    return None


# ------------------------------------------------------------------------------ sending


def message_text(d: Delivery) -> str:
    head = d.subject if d.purpose != "alert" else f"[{d.severity.upper()}] {d.subject}"
    parts = [head, d.body.strip(), d.link]
    return "\n\n".join(p for p in parts if p)


def payload(kind: str, d: Delivery) -> dict[str, object]:
    text = message_text(d)
    if kind == "slack":
        return {"text": text[:3900]}
    if kind == "discord":
        return {"content": text[:1990], "username": "WebGuild",
                "allowed_mentions": {"parse": []}}
    if kind == "teams":  # Teams Workflows expect an Adaptive Card
        body: list[dict[str, object]] = [
            {"type": "TextBlock", "text": d.subject[:300], "weight": "Bolder", "wrap": True},
            {"type": "TextBlock", "text": d.body[:2000], "wrap": True}]
        card: dict[str, object] = {
            "type": "AdaptiveCard", "version": "1.4",
            "$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "body": body}
        if d.link:
            card["actions"] = [{"type": "Action.OpenUrl", "title": "Open in WebGuild",
                                "url": d.link}]
        return {"type": "message", "attachments": [
            {"contentType": "application/vnd.microsoft.card.adaptive", "content": card}]}
    return {  # our own JSON
        "type": "test" if d.purpose == "test" else "alert",
        "id": d.alert_id or d.id, "kind": d.kind, "severity": d.severity,
        "subject": d.subject, "body": d.body, "link": d.link,
        "created_at": d.created_at.isoformat() if d.created_at else None,
    }


def sign(secret: str, timestamp: str, body: bytes) -> str:
    mac = hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256)
    return "sha256=" + mac.hexdigest()


def whatsapp_payload(settings: CloudSettings, to: str, d: Delivery) -> dict[str, object]:
    if d.purpose == "code":
        name, params = settings.whatsapp_code_template, [d.subject]
        components: list[dict[str, object]] = [
            {"type": "body", "parameters": [{"type": "text", "text": p} for p in params]},
            {"type": "button", "sub_type": "url", "index": "0",  # authentication templates
             "parameters": [{"type": "text", "text": d.subject}]}]
    else:
        name = settings.whatsapp_alert_template
        what = d.subject if d.purpose != "alert" else f"{d.severity.upper()}: {d.subject}"
        components = [{"type": "body", "parameters": [
            {"type": "text", "text": what[:900]},
            {"type": "text", "text": d.link or settings.base_url}]}]
    return {"messaging_product": "whatsapp", "to": to.lstrip("+"), "type": "template",
            "template": {"name": name, "language": {"code": settings.whatsapp_language},
                         "components": components}}


async def send(client: httpx.AsyncClient, settings: CloudSettings, channel: Channel,
               d: Delivery, now: datetime) -> None:
    """Send one delivery. Raises DeliveryError with a message the customer can act on."""
    to = target(settings, channel)
    if to is None:
        raise DeliveryError("The stored address can't be read (server key changed). "
                            "Remove and add this channel again.")
    if channel.kind == "whatsapp":
        if settings.whatsapp_token is None or not settings.whatsapp_phone_number_id:
            log.warning("WHATSAPP to=%s %s", to, message_text(d).replace("\n", " | "))
            return  # development: no WhatsApp account configured
        url = f"{GRAPH}/{settings.whatsapp_phone_number_id}/messages"
        content = json.dumps(whatsapp_payload(settings, to, d)).encode()
        headers = {"Authorization": f"Bearer {settings.whatsapp_token.get_secret_value()}"}
    else:
        url = to
        content = json.dumps(payload(channel.kind, d)).encode()
        headers = {}
        if channel.kind == "webhook" and channel.signing_secret:
            secret = decrypt(settings, channel.signing_secret) or ""
            stamp = str(int(now.timestamp()))
            headers = {"X-WebGuild-Timestamp": stamp,
                       "X-WebGuild-Signature": sign(secret, stamp, content)}
    headers |= {"Content-Type": "application/json", "User-Agent": "WebGuild-Alerts/1.0"}
    try:
        r = await client.post(url, content=content, headers=headers, timeout=15,
                              follow_redirects=False)
    except BlockedAddress as exc:
        raise DeliveryError("That address is on a private network; we only call public "
                            "addresses.") from exc
    except (httpx.HTTPError, OSError) as exc:
        raise DeliveryError(f"Could not connect: {type(exc).__name__}") from exc
    if r.status_code >= 300:
        detail = r.text[:200].replace("\n", " ")
        raise DeliveryError(f"The service answered {r.status_code}: {detail}")
