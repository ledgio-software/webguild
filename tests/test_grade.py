"""The A+ to F grade."""

from __future__ import annotations

from webguild.core.grade import grade
from webguild.core.models import Finding, Severity


def f(sev: Severity, n: int = 1) -> list[Finding]:
    return [Finding(site="s", check_id=f"X-{i}", severity=sev, title="t", detail="d")
            for i in range(n)]


def test_no_findings_is_a_plus() -> None:
    assert grade([]).letter == "A+"
    assert grade(f(Severity.INFO, 3)).letter == "A+"  # info costs nothing


def test_points() -> None:
    assert grade(f(Severity.LOW)).letter == "A"            # 96
    assert grade(f(Severity.MEDIUM, 2)).letter == "B"      # 80
    assert grade(f(Severity.LOW, 25)).score == 0           # never below zero


def test_serious_problems_cap_the_grade() -> None:
    assert grade(f(Severity.HIGH)).letter == "C"           # 75 would be B; high caps at C
    assert grade(f(Severity.CRITICAL)).letter == "F"       # 50 would be D; critical caps at F
    assert grade(f(Severity.HIGH, 3)).letter == "F"        # 25 points: F anyway
