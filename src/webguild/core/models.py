"""Data models shared by every WebGuild component.

A *finding* is one problem on one site. Scanner checks, the agent and the cloud all
produce and consume the same Finding model, so results look the same everywhere.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field, computed_field

import webguild


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _RANK[self]

    def at_least(self, other: Severity) -> bool:
        return self.rank >= other.rank


_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def utcnow() -> datetime:
    return datetime.now(UTC)


class Finding(BaseModel):
    """One problem found on one site."""

    site: str
    check_id: str
    severity: Severity
    title: str
    detail: str = Field(description="What we saw, specific to this site.")
    why: str = Field(default="", description="Why it matters, in plain language.")
    fix: str = Field(default="", description="How to fix it, in plain language.")
    evidence: dict[str, Any] = Field(
        default_factory=dict,
        description="Technical facts behind the finding. Never secrets or page content.",
    )


class CheckOutcome(StrEnum):
    PASSED = "passed"          # ran and found nothing
    FOUND = "found"            # ran and produced findings
    SKIPPED = "skipped"        # did not apply, or needs something unavailable
    ERROR = "error"            # crashed; a bug or an unexpected response


class CheckRun(BaseModel):
    check: str
    outcome: CheckOutcome
    message: str = ""
    duration_ms: int = 0


class SiteReport(BaseModel):
    site: str
    url: str
    deep: bool = False
    started_at: datetime = Field(default_factory=utcnow)
    duration_ms: int = 0
    findings: list[Finding] = Field(default_factory=list)
    checks: list[CheckRun] = Field(default_factory=list)
    # What checks observed for the caller to remember (e.g. DNS records), not problems.
    facts: dict[str, Any] = Field(default_factory=dict)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def worst(self) -> Severity | None:
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=lambda s: s.rank)


class ScanReport(BaseModel):
    tool: str = "webguild"
    version: str = webguild.__version__
    started_at: datetime = Field(default_factory=utcnow)
    duration_ms: int = 0
    sites: list[SiteReport] = Field(default_factory=list)

    def findings(self, min_severity: Severity = Severity.INFO) -> list[Finding]:
        return [
            f for s in self.sites for f in s.findings if f.severity.at_least(min_severity)
        ]

    def count_by_severity(self) -> dict[Severity, int]:
        counts = dict.fromkeys(Severity, 0)
        for f in self.findings():
            counts[f.severity] += 1
        return counts
