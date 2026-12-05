"""Plan limits, in one place. Changing a plan is one edit here."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta


@dataclass(frozen=True)
class Plan:
    name: str
    label: str
    max_sites: int
    scan_interval: timedelta
    uptime_interval: timedelta
    deep_checks: bool          # exposed files, Supabase (also needs a verified site)
    history_days: int
    alert_channels: tuple[str, ...]
    max_members: int           # people in the team, owner included


PLANS: dict[str, Plan] = {
    "free": Plan("free", "Free", 1, timedelta(days=7), timedelta(minutes=15), False, 7,
                 ("email",), max_members=1),
    "pro": Plan("pro", "Pro", 10, timedelta(days=1), timedelta(minutes=5), True, 90,
                ("email", "whatsapp"), max_members=3),
    "agency": Plan("agency", "Agency", 50, timedelta(days=1), timedelta(minutes=1), True, 400,
                   ("email", "whatsapp", "webhook"), max_members=10),
}


def get_plan(name: str) -> Plan:
    return PLANS.get(name, PLANS["free"])
