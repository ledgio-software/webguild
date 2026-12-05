"""Fixtures for the cloud: a temporary database, the app, and logged-in clients."""

from __future__ import annotations

import re
from collections.abc import AsyncIterator, Callable
from pathlib import Path

import httpx
import pytest

from tests.conftest import FakeNetwork, Handler
from webguild.cloud.alerts import MemoryMailer
from webguild.cloud.db import Database
from webguild.cloud.models import Organization, Site, User
from webguild.cloud.security import hash_password, new_token
from webguild.cloud.settings import CloudSettings
from webguild.cloud.web.app import create_app

CSRF_RE = re.compile(r'name="csrf_token" value="([^"]+)"')
PASSWORD = "correct horse battery"
ClientFactory = Callable[[], httpx.AsyncClient]


def home(_request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, text="<html><body>ok</body></html>")


@pytest.fixture
def settings() -> CloudSettings:
    return CloudSettings(
        _env_file=None,  # type: ignore[call-arg]
        database_url="unused",
        auto_create_tables=False,
        canary_urls=[],
        uptime_retry_seconds=0,
        smtp_host=None,
    )


@pytest.fixture
async def db(tmp_path: Path) -> AsyncIterator[Database]:
    database = Database(f"sqlite+aiosqlite:///{(tmp_path / 'test.db').as_posix()}")
    await database.create_all()
    yield database
    await database.dispose()


@pytest.fixture
def mailer() -> MemoryMailer:
    return MemoryMailer()


class SiteHandler:
    """A swappable handler, so a test can change how the fake internet behaves."""

    def __init__(self) -> None:
        self.handler: Handler = home

    def __call__(self, request: httpx.Request) -> httpx.Response:
        return self.handler(request)


@pytest.fixture
def internet() -> SiteHandler:
    return SiteHandler()


@pytest.fixture
async def app_client(
    settings: CloudSettings, db: Database, mailer: MemoryMailer, internet: SiteHandler
) -> AsyncIterator[ClientFactory]:
    net = FakeNetwork(internet)
    app = create_app(settings, db=db, network=net, mailer=mailer)
    clients: list[httpx.AsyncClient] = []

    def factory() -> httpx.AsyncClient:
        client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                   base_url="http://test", follow_redirects=False)
        clients.append(client)
        return client

    yield factory
    for c in clients:
        await c.aclose()
    await net.aclose()


async def form_csrf(client: httpx.AsyncClient, path: str) -> str:
    r = await client.get(path)
    match = CSRF_RE.search(r.text)
    assert match, f"no csrf token on {path}"
    return match.group(1)


async def sign_up(client: httpx.AsyncClient, email: str, org: str = "Acme") -> str:
    """Sign up and return the logged-in session's CSRF token."""
    token = await form_csrf(client, "/signup")
    r = await client.post("/signup", data={
        "org_name": org, "name": "Ama", "email": email, "password": PASSWORD,
        "csrf_token": token,
    })
    assert r.status_code == 303, r.text
    return await form_csrf(client, "/sites")


async def add_site(client: httpx.AsyncClient, csrf: str, url: str, name: str = "Shop") -> str:
    r = await client.post("/sites", data={"name": name, "url": url, "csrf_token": csrf})
    assert r.status_code == 303, r.text
    return r.headers["location"].rsplit("/", 1)[-1]


async def make_site(
    db: Database, *, plan: str = "free", url: str = "https://shop.example.com/",
    email: str = "owner@example.com",
) -> tuple[str, str]:
    """Create an org, user and site directly in the database. Returns (org_id, site_id)."""
    async with db.session() as s:
        org = Organization(name="Acme", plan=plan)
        s.add(org)
        await s.flush()
        s.add(User(org_id=org.id, email=email, password_hash=hash_password(PASSWORD)))
        site = Site(org_id=org.id, name="Shop", url=url, host="shop.example.com",
                    verify_token=new_token()[:32])
        s.add(site)
        await s.commit()
        return org.id, site.id
