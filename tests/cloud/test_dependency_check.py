"""The release gate: POST /v1/dependencies/check, and the CI script that calls it."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from tests.cloud.conftest import ClientFactory, SiteHandler, sign_up
from tests.cloud.test_developer_api import auth, make_key
from webguild.cloud import vulns

SCRIPT = Path(__file__).parents[2] / "src/webguild/cloud/web/static/webguild_check.py"


def ghsa(vuln_id: str, ecosystem: str, name: str, fixes: list[str], level: str) -> dict:
    return {"id": vuln_id, "summary": f"Bad thing in {name}",
            "aliases": [vuln_id.replace("GHSA", "CVE")],
            "database_specific": {"severity": level},
            "affected": [{"package": {"ecosystem": ecosystem, "name": name},
                          "ranges": [{"type": "SEMVER", "events": [
                              {"introduced": "0"}, {"fixed": f}]}]} for f in fixes]}


RECORDS = {
    "GHSA-lodash": ghsa("GHSA-lodash", "npm", "lodash", ["4.17.21"], "CRITICAL"),
    # Fixed on two branches: someone on 2.x should be told 2.32.0, not 3.1.0.
    "GHSA-requests": ghsa("GHSA-requests", "PyPI", "Requests", ["2.32.0", "3.1.0"], "MODERATE"),
}
AFFECTS = {("npm", "lodash", "4.17.20"): ["GHSA-lodash"],
           ("PyPI", "requests", "2.31.0"): ["GHSA-requests"]}


class FakeOsv:
    def __init__(self) -> None:
        self.queries: list[dict[str, Any]] = []
        self.down = False

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if self.down:
            return httpx.Response(503)
        if request.url.path == "/v1/querybatch":
            queries = json.loads(request.content)["queries"]
            self.queries += queries
            return httpx.Response(200, json={"results": [{"vulns": [
                {"id": i} for i in AFFECTS.get((q["package"]["ecosystem"],
                                                q["package"]["name"], q["version"]), [])]}
                for q in queries]})
        vuln_id = request.url.path.rsplit("/", 1)[-1]
        if vuln_id in RECORDS:
            return httpx.Response(200, json=RECORDS[vuln_id])
        return httpx.Response(404, json={})


PACKAGE_LOCK = json.dumps({"lockfileVersion": 3, "packages": {
    "": {"name": "app"}, "node_modules/lodash": {"version": "4.17.20"},
    "node_modules/express": {"version": "4.18.2"}}})


@pytest.fixture
def osv(internet: SiteHandler) -> FakeOsv:
    fake = FakeOsv()
    internet.handler = fake
    return fake


async def test_lock_files_in_vulnerabilities_out(app_client: ClientFactory, osv: FakeOsv) -> None:
    web = app_client()
    key = await make_key(web, await sign_up(web, "owner@example.com"), scope="read")
    api = app_client()
    r = await api.post("/v1/dependencies/check", headers=auth(key), json={
        "files": [{"name": "web/package-lock.json", "content": PACKAGE_LOCK},
                  {"name": "requirements.txt", "content": "requests==2.31.0\nflask>=2\n"}]})
    assert r.status_code == 200, r.text
    report = r.json()
    assert report["passed"] is False and report["fail_on"] == "high"
    assert report["packages_checked"] == 3
    assert report["counts"] == {"critical": 1, "medium": 1}
    lodash, requests = report["vulnerable"]
    assert (lodash["package"], lodash["severity"], lodash["fixed"]) == (
        "lodash", "critical", "4.17.21")
    assert lodash["ids"] == ["GHSA-lodash"] and lodash["summary"] == "Bad thing in lodash"
    assert (requests["package"], requests["fixed"]) == ("requests", "2.32.0")  # same branch
    assert report["files"] == [
        {"name": "web/package-lock.json", "ecosystem": "npm", "packages": 2, "skipped": 0,
         "error": None},
        {"name": "requirements.txt", "ecosystem": "PyPI", "packages": 1, "skipped": 1,
         "error": None}]
    assert {q["package"]["ecosystem"] for q in osv.queries} == {"npm", "PyPI"}

    # fail_on decides the verdict; packages can be sent directly too.
    r = await api.post("/v1/dependencies/check", headers=auth(key), json={
        "fail_on": "critical",
        "packages": [{"ecosystem": "PyPI", "name": "Requests", "version": "2.31.0"}]})
    assert r.json()["passed"] is True and len(r.json()["vulnerable"]) == 1


async def test_unreadable_files_never_pass(app_client: ClientFactory, osv: FakeOsv) -> None:
    web = app_client()
    key = await make_key(web, await sign_up(web, "owner@example.com"))
    api = app_client()
    r = await api.post("/v1/dependencies/check", headers=auth(key), json={
        "fail_on": "never", "files": [{"name": "package-lock.json", "content": "{oops"}]})
    assert r.status_code == 200
    assert r.json()["passed"] is False
    assert "not valid JSON" in r.json()["files"][0]["error"]
    r = await api.post("/v1/dependencies/check", headers=auth(key), json={})
    assert r.status_code == 422 and r.json()["error"]["code"] == "nothing_to_check"


async def test_osv_down_and_big_bodies(app_client: ClientFactory, osv: FakeOsv) -> None:
    web = app_client()
    key = await make_key(web, await sign_up(web, "owner@example.com"))
    api = app_client()
    osv.down = True
    r = await api.post("/v1/dependencies/check", headers=auth(key), json={
        "packages": [{"ecosystem": "npm", "name": "lodash", "version": "4.17.20"}]})
    assert r.status_code == 503 and r.json()["error"]["code"] == "osv_unavailable"
    huge = b'{"files": [{"name": "yarn.lock", "content": "' + b"x" * 13_000_000 + b'"}]}'
    r = await api.post("/v1/dependencies/check", content=huge,
                       headers={**auth(key), "Content-Type": "application/json"})
    assert r.status_code == 413 and r.json()["error"]["code"] == "too_large"


async def test_rate_limit_per_hour(app_client: ClientFactory, osv: FakeOsv,
                                   monkeypatch: pytest.MonkeyPatch) -> None:
    from webguild.cloud.web import routes_devapi
    monkeypatch.setattr(routes_devapi, "DEPENDENCY_CHECKS_PER_HOUR", 2)
    web = app_client()
    key = await make_key(web, await sign_up(web, "owner@example.com"))
    api = app_client()
    body = {"packages": [{"ecosystem": "npm", "name": "express", "version": "4.18.2"}]}
    for _ in range(2):
        assert (await api.post("/v1/dependencies/check", headers=auth(key),
                               json=body)).status_code == 200
    r = await api.post("/v1/dependencies/check", headers=auth(key), json=body)
    assert r.status_code == 429 and r.json()["error"]["code"] == "rate_limited"


def test_fix_on_the_installed_branch() -> None:
    data = vulns.trim(RECORDS["GHSA-requests"])
    assert vulns.fixed_in(data, "PyPI", "requests", "2.31.0") == "2.32.0"
    assert vulns.fixed_in(data, "PyPI", "requests", "3.0.0") == "3.1.0"
    assert vulns.fixed_in(data, "PyPI", "requests") == "3.1.0"


# ------------------------------------------------------------------------------ CI script


@pytest.fixture(scope="module")
def ci() -> Any:
    spec = importlib.util.spec_from_file_location("webguild_check", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_script_finds_lock_files(ci: Any, tmp_path: Path) -> None:
    for name in ("package-lock.json", "api/poetry.lock", "requirements-dev.txt",
                 "node_modules/x/package-lock.json", "README.md", "a/b/c/d/e/yarn.lock"):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text("{}")
    found = [p.relative_to(tmp_path).as_posix() for p in ci.find_lock_files(tmp_path)]
    assert found == ["package-lock.json", "requirements-dev.txt", "api/poetry.lock"]


def test_script_refuses_plain_http(ci: Any) -> None:
    with pytest.raises(ci.CheckError):
        ci.Api("http://app.example.com", "wg_x")
    ci.Api("http://localhost:8000", "wg_x")
    ci.Api("https://app.example.com", "wg_x")


def test_script_verdicts(ci: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                         capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "package-lock.json").write_text(PACKAGE_LOCK)
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("WEBGUILD_URL", "https://app.example.com")
    monkeypatch.setenv("WEBGUILD_API_KEY", "wg_test")
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    sent: list[dict[str, Any]] = []
    finding = {"status": "open", "severity": "high", "check_id": "HDR-1", "title": "No HSTS",
               "help_url": "https://app.example.com/help/hdr-1"}

    def call(self: Any, method: str, path: str, body: Any = None) -> tuple[int, dict]:
        if path == "/v1/dependencies/check":
            sent.append(body)
            return 200, {"passed": body["fail_on"] != "low", "packages_checked": 2,
                         "vulnerable": [{"ecosystem": "npm", "package": "lodash",
                                         "version": "4.17.20", "severity": "medium",
                                         "fixed": "4.17.21", "ids": ["GHSA-x"]}],
                         "files": [{"name": "package-lock.json", "packages": 2}]}
        if path == "/v1/sites/s1":
            return 200, {"url": "https://shop.example.com", "last_scan_at": "t1",
                         "dashboard_url": "https://app.example.com/sites/s1"}
        if path == "/v1/sites/s1/scan" and method == "POST":
            return 429, {"error": {"message": "too soon"}}
        if path == "/v1/sites/s1/scan":
            return 200, {"worst": "high", "quantum_ready": True, "findings": [finding]}
        raise AssertionError(path)

    monkeypatch.setattr(ci.Api, "call", call)
    assert ci.main(["--path", str(tmp_path)]) == 0
    assert sent[0]["files"][0]["name"] == "package-lock.json"
    assert "lodash" in summary.read_text()
    assert ci.main(["--path", str(tmp_path), "--fail-on", "low"]) == 1
    # The site's open high problem stops the build at "high", not at "critical".
    assert ci.main(["--path", str(tmp_path), "--site", "s1"]) == 1
    assert ci.main(["--path", str(tmp_path), "--site", "s1", "--fail-on", "critical"]) == 0
    assert "quantum-ready" in capsys.readouterr().out
    finding["status"] = "accepted"  # decided by the team: doesn't block
    assert ci.main(["--path", str(tmp_path), "--site", "s1"]) == 0


def test_script_cannot_run_is_exit_2(ci: Any, tmp_path: Path,
                                     monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("WEBGUILD_API_KEY", raising=False)
    monkeypatch.setenv("WEBGUILD_URL", "https://app.example.com")
    assert ci.main(["--path", str(tmp_path)]) == 2  # no key
    monkeypatch.setenv("WEBGUILD_API_KEY", "wg_bad")
    (tmp_path / "yarn.lock").write_text("")
    monkeypatch.setattr(ci.Api, "call", lambda *a, **k: (401, {"error": {"message": "bad"}}))
    assert ci.main(["--path", str(tmp_path)]) == 2
    assert ci.main(["--path", str(tmp_path / "empty")]) == 2  # nothing to check
