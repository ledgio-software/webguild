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
    max_heartbeats: int        # Pulse check-in URLs for scheduled jobs
    max_agents: int            # servers and computers running the agent
    pdf_reports: bool = False  # download PDF reports
    white_label: bool = False  # reports carry the customer's own name and logo
    api_per_minute: int = 30   # developer API requests per key per minute
    protect_per_minute: int = 120  # protection API calls (logins, passwords, links)


PLANS: dict[str, Plan] = {
    "free": Plan("free", "Free", 1, timedelta(days=7), timedelta(minutes=15), False, 7,
                 ("email",), max_members=1, max_heartbeats=3,
                 max_agents=1),
    "pro": Plan("pro", "Pro", 10, timedelta(days=1), timedelta(minutes=5), True, 90,
                ("email", "whatsapp"), max_members=3, max_heartbeats=20,
                max_agents=5, pdf_reports=True, api_per_minute=120,
                protect_per_minute=1200),
    "agency": Plan("agency", "Agency", 50, timedelta(days=1), timedelta(minutes=1), True, 400,
                   ("email", "whatsapp", "webhook"), max_members=10, max_heartbeats=100,
                   max_agents=25, pdf_reports=True,
                   white_label=True, api_per_minute=600,
                   protect_per_minute=6000),
}


def get_plan(name: str) -> Plan:
    return PLANS.get(name, PLANS["free"])
