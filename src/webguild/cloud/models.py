"""Database tables.

Every customer-owned row carries org_id, and every query on customer data filters by it
(see tenancy.py). IDs are random, so they cannot be guessed or counted.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    false,
    text,
    true,
)
from sqlalchemy.orm import Mapped, mapped_column

from webguild.cloud.db import Base, UTCDateTime
from webguild.core.models import utcnow


def new_id() -> str:
    return uuid.uuid4().hex


class Organization(Base):
    __tablename__ = "organizations"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(200))
    plan: Mapped[str] = mapped_column(String(20), default="free")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    summary_sent_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)

    # Billing (see cloud/billing.py). "manual": set by staff, never changed automatically.
    billing_status: Mapped[str] = mapped_column(
        String(12), default="none", server_default="none")  # none|active|cancelled|past_due|manual
    paid_until: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    renews: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    paystack_customer_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    paystack_subscription_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    paystack_email_token: Mapped[str | None] = mapped_column(Text, nullable=True)  # encrypted
    reminder_sent_for: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)

    # Report branding (Agency plan): the agency's own name, colour and logo on PDF reports.
    brand_name: Mapped[str | None] = mapped_column(String(200), nullable=True)
    brand_color: Mapped[str | None] = mapped_column(String(7), nullable=True)  # #1a73e8
    brand_logo: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)  # PNG/JPEG


class Payment(Base):
    """A Paystack payment: the receipt history, and how we avoid counting one twice."""

    __tablename__ = "payments"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    org_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"),
                                        index=True)
    reference: Mapped[str] = mapped_column(String(100), unique=True)
    plan: Mapped[str] = mapped_column(String(20))
    months: Mapped[int] = mapped_column(Integer, default=1)
    amount: Mapped[int] = mapped_column(Integer)  # in the smallest unit (pesewas)
    currency: Mapped[str] = mapped_column(String(3), default="GHS")
    method: Mapped[str] = mapped_column(String(20), default="")  # card|mobile_money|...
    status: Mapped[str] = mapped_column(String(10), default="pending")  # pending|paid|failed
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    paid_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    org_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"),
                                        index=True)
    email: Mapped[str] = mapped_column(String(320), unique=True)
    name: Mapped[str] = mapped_column(String(200), default="")
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(20), default="owner")
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False)  # WebGuild staff
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    # Set when the user opens the link we emailed. Until then: no sites, no alert emails.
    email_verified_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)

    weekly_summary: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true())

    # Two-factor login (see twofactor.py). The secret is encrypted. Required for staff.
    totp_secret: Mapped[str | None] = mapped_column(String(255), nullable=True)
    totp_enabled_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    totp_last_step: Mapped[int | None] = mapped_column(Integer, nullable=True)  # no replays
    recovery_codes: Mapped[list[str]] = mapped_column(  # sha256 hashes, each used once
        JSON, default=list, server_default=text("'[]'"))


class EmailToken(Base):
    """Single-use link sent by email (confirm address, reset password). Only the hash is stored."""

    __tablename__ = "email_tokens"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    purpose: Mapped[str] = mapped_column(String(10))  # verify|reset
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime)


class UserSession(Base):
    """Server-side login session. The browser holds a random token; we store only its hash."""

    __tablename__ = "sessions"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    csrf_token: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime)
    # Password was right but the two-factor code is still needed: not logged in yet.
    mfa_pending: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())


class Invite(Base):
    """An emailed invitation to join a team. The link token is stored only as a hash."""

    __tablename__ = "invites"
    __table_args__ = (UniqueConstraint("org_id", "email", name="uq_invite_org_email"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    org_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"),
                                        index=True)
    email: Mapped[str] = mapped_column(String(320))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    invited_by: Mapped[str] = mapped_column(String(320))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime)


class Site(Base):
    __tablename__ = "sites"
    __table_args__ = (
        UniqueConstraint("org_id", "url", name="uq_site_org_url"),
        Index("ix_sites_next_scan", "next_scan_at"),
        Index("ix_sites_next_uptime", "next_uptime_at"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    org_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"),
                                        index=True)
    name: Mapped[str] = mapped_column(String(200))
    url: Mapped[str] = mapped_column(String(2048))
    host: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    # More than the plan allows (after a downgrade): kept, but not checked or alerted.
    over_plan: Mapped[bool] = mapped_column(Boolean, default=False,
                                            server_default=false())

    # Ownership verification (unlocks deep checks)
    verify_token: Mapped[str] = mapped_column(String(64))
    verified_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    # Nameservers and mail servers: the accepted ones (learnt from the first scan) and the
    # latest seen. A difference is a possible hijack (check INT-4).
    dns_baseline: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    dns_current: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    verify_method: Mapped[str | None] = mapped_column(String(20), nullable=True)

    # Silent-breakage guard: a word that must appear on a healthy page. When set and the
    # page answers 2xx/3xx but no longer contains it, the site counts as down.
    uptime_keyword: Mapped[str | None] = mapped_column(String(200), nullable=True)

    # Scheduling
    next_scan_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    next_uptime_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    last_scan_requested_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    paused_until: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)

    # Latest state, for a fast dashboard
    is_up: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    down_since: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    last_uptime_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    last_uptime_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_response_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_scan_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    last_scan_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    worst: Mapped[str | None] = mapped_column(String(10), nullable=True)

    def is_paused(self, now: datetime) -> bool:
        return self.paused_until is not None and self.paused_until > now


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    org_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"),
                                        index=True)
    site_id: Mapped[str] = mapped_column(ForeignKey("sites.id", ondelete="CASCADE"), index=True)
    status: Mapped[str] = mapped_column(String(10), default="running")  # running|done|failed
    deep: Mapped[bool] = mapped_column(Boolean, default=False)
    started_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    worst: Mapped[str | None] = mapped_column(String(10), nullable=True)
    counts: Mapped[dict[str, int]] = mapped_column(JSON, default=dict)
    checks: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)


class FindingRow(Base):
    __tablename__ = "findings"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    org_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"),
                                        index=True)
    site_id: Mapped[str] = mapped_column(ForeignKey("sites.id", ondelete="CASCADE"), index=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    check_id: Mapped[str] = mapped_column(String(20))
    severity: Mapped[str] = mapped_column(String(10))
    rank: Mapped[int] = mapped_column(Integer)
    title: Mapped[str] = mapped_column(String(300))
    detail: Mapped[str] = mapped_column(Text)
    why: Mapped[str] = mapped_column(Text, default="")
    fix: Mapped[str] = mapped_column(Text, default="")
    evidence: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)


class PublicScan(Base):
    """A one-off basic scan from the public page. No account, so no org_id: the random ID
    is the only way to find it, and makes the report link shareable. Deleted after 30 days.
    We do not store who asked (no IP address)."""

    __tablename__ = "public_scans"
    __table_args__ = (Index("ix_public_scans_status_requested", "status", "requested_at"),
                      Index("ix_public_scans_url", "url"))

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    url: Mapped[str] = mapped_column(String(2048))
    host: Mapped[str] = mapped_column(String(255))
    status: Mapped[str] = mapped_column(String(10), default="queued")  # queued|running|done|failed
    requested_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    grade: Mapped[str | None] = mapped_column(String(2), nullable=True)
    score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    counts: Mapped[dict[str, int]] = mapped_column(JSON, default=dict)
    findings: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)


class AuditLog(Base):
    """What WebGuild staff did, and when. No foreign keys: entries outlive what they mention."""

    __tablename__ = "audit_log"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, index=True)
    actor_email: Mapped[str] = mapped_column(String(320))  # or "cli" for server commands
    action: Mapped[str] = mapped_column(String(50))
    org_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    detail: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)


class FindingDecision(Base):
    """A customer's decision about one problem on one site, kept across scans.

    accepted: "we know, it's fine" (hidden from status, grade and alerts until undone).
    fixed:    "we fixed it": hidden until the next scan, which runs at once and settles it.
    A problem is identified by (check_id, title), like alerts.
    """

    __tablename__ = "finding_decisions"
    __table_args__ = (UniqueConstraint("site_id", "check_id", "title",
                                       name="uq_decision_site_finding"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    org_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"),
                                        index=True)
    site_id: Mapped[str] = mapped_column(ForeignKey("sites.id", ondelete="CASCADE"), index=True)
    check_id: Mapped[str] = mapped_column(String(20))
    title: Mapped[str] = mapped_column(String(300))
    status: Mapped[str] = mapped_column(String(10))  # accepted|fixed
    note: Mapped[str] = mapped_column(Text, default="")
    decided_by: Mapped[str] = mapped_column(String(320))
    decided_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class Heartbeat(Base):
    """A scheduled job that checks in by calling its secret URL (Pulse).

    The token in the URL is the only credential: it can record a check-in and nothing else,
    so it is stored as-is to show the URL again. A ping marks the row dirty; the worker
    works out the state and sends alerts (see worker.run_heartbeats).
    """

    __tablename__ = "heartbeats"
    __table_args__ = (Index("ix_heartbeats_due", "next_due_at"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    org_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"),
                                        index=True)
    name: Mapped[str] = mapped_column(String(200))
    token: Mapped[str] = mapped_column(String(64), unique=True)
    period_seconds: Mapped[int] = mapped_column(Integer)  # how often the job runs
    grace_seconds: Mapped[int] = mapped_column(Integer)   # how late it may be
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    # More than the plan allows (after a downgrade): kept, but not checked or alerted.
    over_plan: Mapped[bool] = mapped_column(Boolean, default=False,
                                            server_default=false())
    paused: Mapped[bool] = mapped_column(Boolean, default=False)

    last_ping_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    last_ping_kind: Mapped[str | None] = mapped_column(String(10), nullable=True)  # ok|fail|start
    last_start_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    last_duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    next_due_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    pings: Mapped[int] = mapped_column(Integer, default=0)
    dirty: Mapped[bool] = mapped_column(Boolean, default=False)  # pinged since last look
    state: Mapped[str] = mapped_column(String(10), default="new")  # new|up|late|failed


class HeartbeatPing(Base):
    """Recent check-ins, for the detail page. Only the newest 50 are kept per heartbeat.
    No IP addresses: just when, what kind, and the first part of any message sent."""

    __tablename__ = "heartbeat_pings"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    org_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"),
                                        index=True)
    heartbeat_id: Mapped[str] = mapped_column(ForeignKey("heartbeats.id", ondelete="CASCADE"),
                                              index=True)
    at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    kind: Mapped[str] = mapped_column(String(10))
    message: Mapped[str] = mapped_column(Text, default="")


class Agent(Base):
    """A server or computer running the WebGuild Agent (a "system" in the dashboard).

    Made by "Add system", with a one-time enrolment code (stored hashed, valid 1 hour). The
    agent swaps the code for its own token (stored hashed); deleting the row revokes it.
    The web app stores each report and marks the row dirty; the worker works out problems
    and online/offline state, and sends alerts (see worker.run_agents).
    """

    __tablename__ = "agents"
    __table_args__ = (Index("ix_agents_last_seen", "last_seen_at"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    org_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"),
                                        index=True)
    name: Mapped[str] = mapped_column(String(200))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    # More than the plan allows (after a downgrade): kept, but not checked or alerted.
    over_plan: Mapped[bool] = mapped_column(Boolean, default=False,
                                            server_default=false())

    enroll_code_hash: Mapped[str | None] = mapped_column(String(64), nullable=True, unique=True)
    enroll_expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    token_hash: Mapped[str | None] = mapped_column(String(64), nullable=True, unique=True)
    enrolled_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)

    # What the customer chose to watch (sent to the agent as data, never as commands).
    watch_services: Mapped[list[str]] = mapped_column(JSON, default=list)
    local_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    disk_percent: Mapped[int] = mapped_column(Integer, default=90)
    # Listening ports that are normal on this machine (learnt from the first report, then
    # extended when the customer allows a new one). None until the first report.
    known_ports: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    # Administrator accounts that are normal here (learnt like known_ports).
    known_admins: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    # Website folder to watch for changed files; files_baseline goes up when the customer
    # accepts the current files (the agent then takes a new snapshot).
    watch_folder: Mapped[str | None] = mapped_column(String(500), nullable=True)
    files_baseline: Mapped[int] = mapped_column(Integer, default=0, server_default="0")

    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    os: Mapped[str | None] = mapped_column(String(40), nullable=True)
    os_version: Mapped[str | None] = mapped_column(String(200), nullable=True)
    agent_version: Mapped[str | None] = mapped_column(String(40), nullable=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    report: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)  # the latest one
    reports: Mapped[int] = mapped_column(Integer, default=0)
    dirty: Mapped[bool] = mapped_column(Boolean, default=False)

    # Installed packages (the latest list the agent sent) and what OSV.dev knows about them.
    inventory: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    inventory_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    vulns: Mapped[list[dict[str, Any]] | None] = mapped_column(JSON, nullable=True)
    vulns_checked_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)

    # Decided by the worker.
    state: Mapped[str] = mapped_column(String(10), default="new")  # new|online|offline
    issues: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)  # key -> problem
    boot_time: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class ApiKey(Base):
    """A key for the developer API (/v1/...). Only a hash is kept: the key is shown once, when
    it is made. "read" keys can look; "write" keys can also add sites and start scans.
    Revoking keeps the row, so the list still shows what the key was."""

    __tablename__ = "api_keys"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    org_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"),
                                        index=True)
    name: Mapped[str] = mapped_column(String(100))
    prefix: Mapped[str] = mapped_column(String(16))  # safe to show: "wg_3fA9kQ2z"
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    scope: Mapped[str] = mapped_column(String(10), default="read")  # read|write|protect
    created_by: Mapped[str] = mapped_column(String(320), default="")  # email
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class LoginEvent(Base):
    """A login to a customer's own app, reported through the login guard API.

    The user name and IP address are never stored: only keyed hashes (HMAC with a key per
    organization), so they can be counted and compared but not read back or matched across
    customers. Kept for 24 hours.
    """

    __tablename__ = "login_events"
    __table_args__ = (
        Index("ix_login_events_user", "org_id", "user_hash", "at"),
        Index("ix_login_events_ip", "org_id", "ip_hash", "at"),
        Index("ix_login_events_at", "at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    org_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"))
    at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    user_hash: Mapped[str] = mapped_column(String(32))
    ip_hash: Mapped[str] = mapped_column(String(32))
    ok: Mapped[bool] = mapped_column(Boolean)  # the password was right
    action: Mapped[str] = mapped_column(String(10))  # what we answered: allow|challenge|block


class SecurityEvent(Base):
    """A high-signal sign that someone is probing WebGuild itself: a bad API key, a URL that
    points at a private network (SSRF attempt), or a hit on a decoy route.

    Privacy: never stores raw keys, passwords or request bodies. The source address is kept
    only as a salted, non-reversible hash, so staff can see 'the same source hit many
    targets' without WebGuild holding a list of visitor IP addresses. detail holds safe
    fields only (path, method, key prefix, outcome). Kept for 30 days.
    """

    __tablename__ = "security_events"
    __table_args__ = (
        Index("ix_security_events_at", "at"),
        Index("ix_security_events_source", "source", "at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    kind: Mapped[str] = mapped_column(String(30))  # bad_api_key|blocked_ssrf|canary
    source: Mapped[str] = mapped_column(String(32))  # salted hash of the client address
    org_id: Mapped[str | None] = mapped_column(String(32), nullable=True)  # if a caller is known
    detail: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)


class ServiceStatus(Base):
    """Our own health: the web app records that it is up, so the worker never blames a
    customer's job for a check-in our servers could not receive."""

    __tablename__ = "service_status"

    name: Mapped[str] = mapped_column(String(20), primary_key=True)
    up_since: Mapped[datetime] = mapped_column(UTCDateTime)
    last_seen: Mapped[datetime] = mapped_column(UTCDateTime)


class Channel(Base):
    """Somewhere besides email that alerts go: a webhook (Slack, Discord, Teams or our own
    signed JSON) or a WhatsApp number. Webhook URLs are secrets, so they are encrypted.
    A WhatsApp number must be confirmed with a code before it gets alerts."""

    __tablename__ = "channels"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    org_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"),
                                        index=True)
    kind: Mapped[str] = mapped_column(String(10))  # slack|discord|teams|webhook|whatsapp
    name: Mapped[str] = mapped_column(String(200))
    target_encrypted: Mapped[str] = mapped_column(Text)  # URL or phone number
    target_hint: Mapped[str] = mapped_column(String(80))  # safe to show: "hooks.slack.com/…3f"
    signing_secret: Mapped[str | None] = mapped_column(Text, nullable=True)  # webhook, encrypted
    min_severity: Mapped[str] = mapped_column(String(10), default="medium")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    verified_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    code_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    code_expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    code_attempts: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    last_sent_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)


class Delivery(Base):
    """One message to one channel, sent by the worker with retries. The text is copied in,
    so test messages and codes need no alert."""

    __tablename__ = "deliveries"
    __table_args__ = (Index("ix_deliveries_due", "status", "next_try_at"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    org_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"),
                                        index=True)
    channel_id: Mapped[str] = mapped_column(ForeignKey("channels.id", ondelete="CASCADE"),
                                            index=True)
    alert_id: Mapped[str | None] = mapped_column(
        ForeignKey("alerts.id", ondelete="SET NULL"), nullable=True, index=True)
    purpose: Mapped[str] = mapped_column(String(10), default="alert")  # alert|test|code
    kind: Mapped[str] = mapped_column(String(20), default="")  # the alert's kind
    severity: Mapped[str] = mapped_column(String(10), default="info")
    subject: Mapped[str] = mapped_column(String(300))
    body: Mapped[str] = mapped_column(Text, default="")
    link: Mapped[str] = mapped_column(String(500), default="")
    status: Mapped[str] = mapped_column(String(10), default="pending")  # pending|sent|failed
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    next_try_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    sent_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    org_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"),
                                        index=True)
    site_id: Mapped[str | None] = mapped_column(ForeignKey("sites.id", ondelete="CASCADE"),
                                                nullable=True, index=True)
    heartbeat_id: Mapped[str | None] = mapped_column(
        ForeignKey("heartbeats.id", ondelete="CASCADE"), nullable=True, index=True)
    agent_id: Mapped[str | None] = mapped_column(
        ForeignKey("agents.id", ondelete="CASCADE"), nullable=True, index=True)
    kind: Mapped[str] = mapped_column(String(20))  # down|up|findings|late|failed|recovered
    severity: Mapped[str] = mapped_column(String(10))
    subject: Mapped[str] = mapped_column(String(300))
    body: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    sent_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    suppressed: Mapped[bool] = mapped_column(Boolean, default=False)  # maintenance pause
    error: Mapped[str | None] = mapped_column(Text, nullable=True)


class VulnRecord(Base):
    """A cached OSV.dev vulnerability record (shared by every customer: public data).

    Only the parts we use: summary, severity and the fixed versions per package."""

    __tablename__ = "vuln_records"

    id: Mapped[str] = mapped_column(String(120), primary_key=True)
    data: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    fetched_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
