from __future__ import annotations

from datetime import UTC, datetime, timedelta

from webguild.core.models import Severity
from webguild.scanner.context import ScanContext
from webguild.scanner.registry import CheckSkipped, check


def parse_security_txt(text: str) -> dict[str, list[str]]:
    fields: dict[str, list[str]] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, _, value = line.partition(":")
        fields.setdefault(key.strip().lower(), []).append(value.strip())
    return fields


def security_txt_problems(text: str, now: datetime | None = None) -> list[str]:
    now = now or datetime.now(UTC)
    fields = parse_security_txt(text)
    problems = []
    if not fields.get("contact"):
        problems.append("no Contact field")
    expires = fields.get("expires")
    if not expires:
        problems.append("no Expires field")
    else:
        try:
            when = datetime.fromisoformat(expires[0].replace("Z", "+00:00"))
            if when.tzinfo is None:
                when = when.replace(tzinfo=UTC)
        except ValueError:
            problems.append(f"Expires is not a valid date ({expires[0]!r})")
        else:
            if when < now:
                problems.append(f"it expired on {when:%Y-%m-%d}")
            elif when > now + timedelta(days=366):
                problems.append("Expires is more than a year away")
    return problems


@check("security-txt", ids=("SEC-1",), description="/.well-known/security.txt is valid (RFC 9116)")
async def security_txt(ctx: ScanContext) -> None:
    main = await ctx.main()
    if not main.ok:
        raise CheckSkipped("site did not respond")
    r = await ctx.path("/.well-known/security.txt", follow=True)
    if not r.ok or r.status != 200 or r.looks_like_html() or not r.body.strip():
        ctx.add("SEC-1", Severity.LOW, "/.well-known/security.txt was not found.")
        return
    problems = security_txt_problems(r.text)
    if problems:
        ctx.add("SEC-1", Severity.LOW, "security.txt has problems: " + "; ".join(problems) + ".",
                problems=problems)
