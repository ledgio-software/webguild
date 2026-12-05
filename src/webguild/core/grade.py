"""A simple A+ to F grade for a scan, for the public scan page and reports.

Start at 100 and subtract points for each finding. Serious problems also cap the grade,
so a site with one critical problem can never look good because everything else is fine.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from webguild.core.models import Finding, Severity

PENALTY = {
    Severity.CRITICAL: 50,
    Severity.HIGH: 25,
    Severity.MEDIUM: 10,
    Severity.LOW: 4,
    Severity.INFO: 0,
}
LETTERS = [(100, "A+"), (90, "A"), (75, "B"), (60, "C"), (40, "D"), (0, "F")]
CAP = {Severity.CRITICAL: "F", Severity.HIGH: "C"}  # the best grade possible with this problem
ORDER = [letter for _, letter in LETTERS]


@dataclass(frozen=True)
class Grade:
    letter: str
    score: int

    @property
    def summary(self) -> str:
        return SUMMARY[self.letter]


SUMMARY = {
    "A+": "Excellent. No problems found by the basic checks.",
    "A": "Very good. Only small improvements are left.",
    "B": "Good, with a few things worth fixing.",
    "C": "Needs work. At least one problem should be fixed soon.",
    "D": "Weak. Several problems make this site easier to attack.",
    "F": "Serious problems. Fix these first.",
}


def grade(findings: Iterable[Finding]) -> Grade:
    findings = list(findings)
    score = max(0, 100 - sum(PENALTY[f.severity] for f in findings))
    letter = next(letter for minimum, letter in LETTERS if score >= minimum)
    for f in findings:
        cap = CAP.get(f.severity)
        if cap and ORDER.index(cap) > ORDER.index(letter):
            letter = cap
    return Grade(letter=letter, score=score)
