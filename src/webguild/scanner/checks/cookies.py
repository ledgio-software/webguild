from __future__ import annotations

from urllib.parse import urlsplit

from webguild.core.models import Severity
from webguild.scanner.context import ScanContext
from webguild.scanner.registry import CheckSkipped, check

SESSION_HINTS = ("sess", "sid", "auth", "token", "jwt", "login", "remember", "user")
# CSRF cookies are often meant to be read by page scripts, so HttpOnly is not required.
CSRF_HINTS = ("csrf", "xsrf")


def parse_set_cookie(value: str) -> tuple[str, dict[str, str]]:
    """Return (cookie name, {lower-case attribute: value})."""
    parts = [p.strip() for p in value.split(";")]
    name = parts[0].split("=", 1)[0].strip()
    attrs: dict[str, str] = {}
    for part in parts[1:]:
        if not part:
            continue
        key, _, val = part.partition("=")
        attrs[key.strip().lower()] = val.strip()
    return name, attrs


def cookie_problems(value: str, *, https: bool) -> tuple[str, list[str]]:
    name, attrs = parse_set_cookie(value)
    problems = []
    if https and "secure" not in attrs:
        problems.append("Secure")
    if "samesite" not in attrs:
        problems.append("SameSite")
    lowered = name.lower()
    session_like = any(h in lowered for h in SESSION_HINTS)
    if session_like and not any(h in lowered for h in CSRF_HINTS) and "httponly" not in attrs:
        problems.append("HttpOnly")
    return name, problems


@check("cookies", ids=("CK-1",), description="Cookies have Secure, HttpOnly and SameSite")
async def cookies(ctx: ScanContext) -> None:
    r = await ctx.main()
    if not r.ok:
        raise CheckSkipped("home page did not load")
    if not r.set_cookies:
        raise CheckSkipped("the home page sets no cookies")

    https = urlsplit(r.final_url).scheme == "https"
    report: dict[str, list[str]] = {}
    for header in r.set_cookies:
        name, problems = cookie_problems(header, https=https)
        if problems:
            report.setdefault(name, [])
            report[name].extend(p for p in problems if p not in report[name])
    if not report:
        return

    serious = any("Secure" in p or "HttpOnly" in p for p in report.values())
    lines = [f"{name} (missing {', '.join(p)})" for name, p in sorted(report.items())]
    ctx.add("CK-1", Severity.MEDIUM if serious else Severity.LOW,
            "Cookies without full protection: " + "; ".join(lines) + ".",
            cookies=report)
