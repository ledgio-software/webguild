"""Security events: password guessing, new administrators, changed website files."""

from __future__ import annotations

from pathlib import Path

import pytest
from sqlalchemy import select

from tests.cloud.conftest import ClientFactory, sign_up
from tests.cloud.test_systems import CODE_RE, report
from webguild.agent import events
from webguild.agent.events import (
    FILES_EVERY,
    FileWatcher,
    LoginWatcher,
    count_failed,
    parse_linux_admins,
)
from webguild.cloud import agents
from webguild.cloud.db import Database
from webguild.cloud.models import Agent
from webguild.core.agent_report import AgentConfig, FileChanges, Security

AUTH = b"""Dec  6 10:00:01 web sshd[1]: Failed password for root from 203.0.113.9 port 4 ssh2
Dec  6 10:00:02 web sshd[1]: Invalid user admin from 203.0.113.9 port 5
Dec  6 10:00:03 web sshd[2]: Accepted publickey for ama from 198.51.100.2 port 6 ssh2
Dec  6 10:00:04 web CRON[3]: pam_unix(cron:session): session opened for user root
"""

# ------------------------------------------------------------------------------ agent side


def test_count_failed() -> None:
    assert count_failed(AUTH) == 2


def test_login_watcher_reads_new_lines_only(tmp_path: Path,
                                            monkeypatch: pytest.MonkeyPatch) -> None:
    log = tmp_path / "auth.log"
    log.write_bytes(AUTH)  # history: not counted
    monkeypatch.setattr(events, "AUTH_LOGS", (str(log),))
    monkeypatch.setattr(events.sys, "platform", "linux")
    w = LoginWatcher()
    assert w.check(now=0) == 0
    with log.open("ab") as fh:
        fh.write(AUTH * 20)
    assert w.check(now=60) == 40
    assert w.check(now=120) == 40                    # nothing new, still in the window
    assert w.check(now=60 + events.WINDOW + 1) == 0  # older than 15 minutes
    log.write_bytes(AUTH)                            # rotated: a new, smaller file
    assert w.check(now=2000) == 2


def test_linux_admins() -> None:
    group = "root:x:0:\nsudo:x:27:ama,kofi\nwheel:x:10:\nusers:x:100:yaw\n"
    passwd = "root:x:0:0:root:/root:/bin/bash\ntoor:x:0:0::/:/bin/sh\nama:x:1000:1000::/:/bin/sh\n"
    assert parse_linux_admins(group, passwd) == ["ama", "kofi", "root", "toor"]


def test_file_watcher(tmp_path: Path) -> None:
    site = tmp_path / "www"
    (site / "uploads").mkdir(parents=True)
    (site / "index.html").write_text("hello")
    (site / ".git").mkdir()
    (site / ".git" / "HEAD").write_text("x")
    state = tmp_path / "agent"
    config = AgentConfig(watch_folder=str(site))
    w = FileWatcher(state)
    first = w.check(config, now=0)
    assert first is not None and first.files == 1 and first.added_count == 0

    (site / "uploads" / "image.php").write_text("<?php system($_GET['c']); ?>")
    (site / "index.html").write_text("defaced!")
    (site / "about.html").write_text("new page")
    assert w.check(config, now=10) == first          # checked recently: cached
    now = w.check(config, now=FILES_EVERY + 1)
    assert now.scripts_added == ["uploads/image.php"]
    assert now.added_count == 2 and now.changed == ["index.html"]

    # The snapshot survives a restart of the agent.
    again = FileWatcher(state).check(config, now=0)
    assert again.scripts_added == ["uploads/image.php"]

    # The dashboard accepted the changes: a new snapshot.
    accepted = FileWatcher(state).check(config.model_copy(update={"files_baseline": 1}), now=0)
    assert accepted.added_count == 0 and accepted.baseline == 1

    missing = FileWatcher(state).check(AgentConfig(watch_folder=str(tmp_path / "nope")), now=0)
    assert missing.error


# ------------------------------------------------------------------------------ problems


def agent_with(sec: Security, **fields: object) -> Agent:
    agent = Agent(name="x", disk_percent=90, files_baseline=0, **fields)
    agent.report = report(security=sec).model_dump(mode="json")
    return agent


def test_security_problems() -> None:
    files = FileChanges(folder="/var/www", files=10, added=["a.php", "b.css"],
                        changed=["index.html"], added_count=2, changed_count=1,
                        scripts_added=["a.php"])
    agent = agent_with(Security(failed_logins=45, admins=["root", "ama", "hacker"], files=files),
                       known_admins=["ama", "root"], watch_folder="/var/www")
    found = agents.problems(agent)
    assert set(found) == {"brute_force", "admin:hacker", "files_scripts", "files_changed"}
    assert found["files_scripts"].severity == "critical"
    assert "2 files" in found["files_changed"].text  # b.css and index.html

    assert agents.allow_admin(agent, "hacker") and "admin:hacker" not in agents.problems(agent)
    assert not agents.allow_admin(agent, "nobody")
    agents.accept_files(agent)  # until the agent's new snapshot arrives, old changes don't count
    assert {"files_scripts", "files_changed"} & set(agents.problems(agent)) == set()

    quiet = agent_with(Security(failed_logins=3, admins=["root"]), known_admins=["root"])
    assert agents.problems(quiet) == {}


def test_first_report_learns_admins() -> None:
    agent = Agent(name="x", disk_percent=90, reports=0)
    agents.record_report(agent, report(security=Security(admins=["root", "ama"])), None)
    assert agent.known_admins == ["ama", "root"]


def test_paths() -> None:
    assert agents.absolute_path("/var/www/html")
    assert agents.absolute_path("C:\\inetpub\\wwwroot") and agents.absolute_path("D:/sites")
    assert not agents.absolute_path("www") and not agents.absolute_path("C:")


# ------------------------------------------------------------------------------ pages


async def test_settings_and_buttons(app_client: ClientFactory, db: Database) -> None:
    client = app_client()
    csrf = await sign_up(client, "ama@example.com")
    code = CODE_RE.search((await client.post(
        "/systems", data={"name": "Web", "csrf_token": csrf})).text).group(1)
    api = app_client()
    token = (await api.post("/v1/agent/enroll", json={
        "code": code, "hostname": "h", "os": "linux"})).json()["token"]
    auth = {"Authorization": f"Bearer {token}"}
    async with db.session() as s:
        agent_id = (await s.execute(select(Agent.id))).scalar_one()

    form = {"name": "Web", "services": "", "local_url": "", "disk_percent": "90",
            "csrf_token": csrf}
    r = await client.post(f"/systems/{agent_id}/settings", data={**form, "watch_folder": "www"})
    assert "must be a full path" in (await client.get(r.headers["location"])).text
    await client.post(f"/systems/{agent_id}/settings", data={**form, "watch_folder": "/var/www"})

    first = report(security=Security(failed_logins=0, admins=["root"]))
    answer = (await api.post("/v1/agent/report", headers=auth,
                             content=first.model_dump_json())).json()
    assert answer["config"]["watch_folder"] == "/var/www"
    baseline = answer["config"]["files_baseline"]

    files = FileChanges(folder="/var/www", files=3, baseline=baseline, added=["x.php"],
                        added_count=1, scripts_added=["x.php"])
    later = report(security=Security(failed_logins=0, admins=["root", "evil"], files=files))
    await api.post("/v1/agent/report", headers=auth, content=later.model_dump_json())
    page = (await client.get(f"/systems/{agent_id}")).text
    assert "Security events" in page and "x.php" in page and "New scripts" in page

    r = await client.post(f"/systems/{agent_id}/admins/allow",
                          data={"name": "evil", "csrf_token": csrf})
    assert r.status_code == 303
    r = await client.post(f"/systems/{agent_id}/files/accept", data={"csrf_token": csrf})
    assert r.status_code == 303
    async with db.session() as s:
        agent = await s.get(Agent, agent_id)
        assert agent.known_admins == ["evil", "root"]
        assert agent.files_baseline == baseline + 1

    other = app_client()
    other_csrf = await sign_up(other, "kofi@example.com", "Other")
    assert (await other.post(f"/systems/{agent_id}/files/accept",
                             data={"csrf_token": other_csrf})).status_code == 404
