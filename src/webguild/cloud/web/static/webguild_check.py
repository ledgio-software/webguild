#!/usr/bin/env python3
"""WebGuild release gate: stop a deploy when the app or the website has a serious problem.

Runs in any CI (GitHub Actions, GitLab, Bitbucket, Jenkins, ...). Needs only Python 3.9+.

    WEBGUILD_URL=https://app.example.com WEBGUILD_API_KEY=wg_... python3 webguild_check.py
    python3 webguild_check.py --site 3f2a... --fail-on critical

What it does:
  1. Finds the project's lock files (package-lock.json, poetry.lock, requirements.txt, ...)
     and asks WebGuild which packages have known vulnerabilities.
  2. With --site, scans that website now and waits for the result.
Exit code 0: passed. 1: something at or above --fail-on. 2: could not check (bad key,
network, timeout): the build should not pass silently.

Only the lock files' text is sent; WebGuild does not store it. The API key needs read access
(write access too with --site, to start the scan).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

LOCK_FILES = {"requirements.txt", "pipfile.lock", "poetry.lock", "uv.lock", "package-lock.json",
              "npm-shrinkwrap.json", "yarn.lock", "cargo.lock", "composer.lock",
              "gemfile.lock", "go.mod"}
SKIP_DIRS = {".git", "node_modules", "vendor", ".venv", "venv", "env", "target", "dist",
             "build", "__pycache__", ".tox", ".next", "site-packages"}
MAX_FILE = 5_000_000
FILES_PER_REQUEST = 20
RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
VERSION = "1.0"


class CheckError(Exception):
    pass


def find_lock_files(root: Path, max_depth: int = 4) -> list[Path]:
    found = []
    for folder, dirs, files in os.walk(root):
        depth = len(Path(folder).relative_to(root).parts)
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and depth < max_depth)
        for name in sorted(files):
            low = name.lower()
            if low in LOCK_FILES or (low.startswith("requirements") and low.endswith(".txt")):
                found.append(Path(folder) / name)
    return found


def _name(path: Path, root: Path) -> str:
    """The path as sent: relative to the project when inside it, else the file name."""
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.name


class Api:
    def __init__(self, base: str, key: str, timeout: float = 120):
        parts = urllib.parse.urlsplit(base)
        local = parts.hostname in ("localhost", "127.0.0.1", "::1")
        if parts.scheme != "https" and not (parts.scheme == "http" and local):
            raise CheckError(f"{base!r}: use an https:// address, so the key is never sent "
                             "unencrypted")
        self.base, self.key, self.timeout = base.rstrip("/"), key, timeout

    def call(self, method: str, path: str, body: object = None) -> tuple[int, dict]:
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(  # noqa: S310 (scheme checked in __init__)
            self.base + path, data=data, method=method,
            headers={"Authorization": f"Bearer {self.key}", "Content-Type": "application/json",
                     "User-Agent": f"webguild-check/{VERSION}"})
        try:
            # The scheme is checked in __init__ (https, or http to localhost only).
            with urllib.request.urlopen(request, timeout=self.timeout) as response:  # noqa: S310
                raw = response.read()
                return response.status, json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            try:
                answer = json.loads(exc.read())
            except ValueError:
                answer = {}
            return exc.code, answer
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise CheckError(f"could not reach {self.base}: {exc}") from None


def _message(answer: dict) -> str:
    return (answer.get("error") or {}).get("message") or "unexpected answer"


def check_dependencies(api: Api, root: Path, files: list[Path], fail_on: str) -> dict:
    """One combined report for all files (sent in groups of 20)."""
    total: dict = {"passed": True, "packages_checked": 0, "vulnerable": [], "files": []}
    readable = []
    for path in files:
        if path.stat().st_size > MAX_FILE:
            total["files"].append({"name": _name(path, root), "packages": 0,
                                   "error": "over 5 MB, not checked"})
            total["passed"] = False
            continue
        readable.append(path)
    for start in range(0, len(readable), FILES_PER_REQUEST):
        group = readable[start:start + FILES_PER_REQUEST]
        body = {"fail_on": fail_on, "files": [
            {"name": _name(p, root),
             "content": p.read_text(encoding="utf-8", errors="replace")} for p in group]}
        status, answer = api.call("POST", "/v1/dependencies/check", body)
        if status != 200:
            raise CheckError(f"dependency check failed ({status}): {_message(answer)}")
        total["passed"] = total["passed"] and answer["passed"]
        total["packages_checked"] += answer["packages_checked"]
        total["vulnerable"] += answer["vulnerable"]
        total["files"] += answer["files"]
    total["vulnerable"].sort(key=lambda v: -RANK.get(v["severity"], 0))
    return total


def scan_site(api: Api, site_id: str, wait: float, poll: float = 10) -> dict:
    """Start a scan and wait for it; if one ran a moment ago, use that one."""
    status, site = api.call("GET", f"/v1/sites/{site_id}")
    if status != 200:
        raise CheckError(f"site {site_id}: {_message(site)}")
    before = site.get("last_scan_at")
    status, answer = api.call("POST", f"/v1/sites/{site_id}/scan")
    if status == 202:
        deadline = time.monotonic() + wait
        while True:
            status, site = api.call("GET", f"/v1/sites/{site_id}")
            if status == 200 and site.get("last_scan_at") and site["last_scan_at"] != before:
                break
            if time.monotonic() > deadline:
                raise CheckError(f"the scan did not finish within {wait:.0f} seconds")
            time.sleep(poll)
    elif status == 429 and before:
        print("A scan ran a few minutes ago; using its result.")
    else:
        raise CheckError(f"could not start a scan ({status}): {_message(answer)}")
    status, scan = api.call("GET", f"/v1/sites/{site_id}/scan")
    if status != 200:
        raise CheckError(f"could not read the scan ({status}): {_message(scan)}")
    scan["site"] = site
    return scan


def blocking(findings: list[dict], fail_on: str) -> list[dict]:
    if fail_on == "never":
        return []
    return [f for f in findings
            if f.get("status") == "open" and RANK.get(f["severity"], 0) >= RANK[fail_on]]


def report(deps: dict | None, scan: dict | None, fail_on: str) -> tuple[bool, list[str]]:
    """(passed, lines of Markdown)."""
    passed, lines = True, ["## WebGuild release check", ""]
    if deps is not None:
        passed = passed and deps["passed"]
        vulnerable = deps["vulnerable"]
        lines.append(f"**Dependencies:** {deps['packages_checked']} packages checked, "
                     f"{len(vulnerable)} with known vulnerabilities.")
        for f in deps["files"]:
            if f.get("error"):
                lines.append(f"- :warning: `{f['name']}`: {f['error']}")
        if vulnerable:
            lines += ["", "| Severity | Package | Installed | Upgrade to | Advisory |",
                      "|---|---|---|---|---|"]
            for v in vulnerable[:50]:
                exploited = " (exploited now)" if v.get("exploited") else ""
                lines.append(f"| {v['severity']}{exploited} | {v['ecosystem']} `{v['package']}` | "
                             f"{v['version']} | {v.get('fixed') or 'no fix yet'} | "
                             f"{(v.get('ids') or [''])[0]} |")
            if len(vulnerable) > 50:
                lines.append(f"| | ... and {len(vulnerable) - 50} more | | | |")
        lines.append("")
    if scan is not None:
        stop = blocking(scan.get("findings", []), fail_on)
        passed = passed and not stop
        site = scan.get("site", {})
        lines.append(f"**Website** {site.get('url', '')}: worst open problem "
                     f"{scan.get('worst') or 'none'}; "
                     f"{'quantum-ready' if scan.get('quantum_ready') else 'not quantum-ready'}.")
        for f in [f for f in scan.get("findings", []) if f.get("status") == "open"][:30]:
            mark = ":x:" if f in stop else "-"
            lines.append(f"{mark} **{f['severity']}** {f['check_id']}: {f['title']} "
                         f"([how to fix]({f['help_url']}))")
        if site.get("dashboard_url"):
            lines.append(f"\nFull report: {site['dashboard_url']}")
        lines.append("")
    verdict = "passed" if passed else f"FAILED (stops at {fail_on} or worse)"
    lines.append(f"**Result: {verdict}**")
    return passed, lines


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--url", default=os.environ.get("WEBGUILD_URL"),
                        help="your WebGuild address (or WEBGUILD_URL)")
    parser.add_argument("--fail-on", default=os.environ.get("WEBGUILD_FAIL_ON", "high"),
                        choices=["critical", "high", "medium", "low", "never"])
    parser.add_argument("--site", default=os.environ.get("WEBGUILD_SITE_ID"),
                        help="also scan this site (its id from the dashboard address)")
    parser.add_argument("--wait", type=float, default=600, help="seconds to wait for a scan")
    parser.add_argument("--path", default=".", help="project folder (default: here)")
    parser.add_argument("--no-dependencies", action="store_true")
    parser.add_argument("files", nargs="*", help="lock files (default: found automatically)")
    args = parser.parse_args(argv)
    key = os.environ.get("WEBGUILD_API_KEY", "")
    if not args.url or not key:
        print("Set WEBGUILD_URL and WEBGUILD_API_KEY (an API key from the Developers page).",
              file=sys.stderr)
        return 2
    root = Path(args.path).resolve()
    try:
        api = Api(args.url, key)
        deps = None
        if not args.no_dependencies:
            files = [Path(f).resolve() for f in args.files] or find_lock_files(root)
            if files:
                print(f"Checking {len(files)} dependency file(s)...")
                deps = check_dependencies(api, root, files, args.fail_on)
            else:
                print("No lock files found; skipping the dependency check.")
        scan = None
        if args.site:
            print("Scanning the website...")
            scan = scan_site(api, args.site, args.wait)
        if deps is None and scan is None:
            print("Nothing to check: no lock files and no --site.", file=sys.stderr)
            return 2
    except CheckError as exc:
        print(f"WebGuild check could not run: {exc}", file=sys.stderr)
        return 2
    passed, lines = report(deps, scan, args.fail_on)
    text = "\n".join(lines)
    print(text)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as out:
            out.write(text + "\n")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
