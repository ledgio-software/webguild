"""The developer API: keys, scopes, tenancy, errors and the reference page."""

from __future__ import annotations

import re
from datetime import timedelta

from tests.cloud.conftest import Client, ClientFactory, sign_up
from webguild.cloud.db import Database
from webguild.cloud.models import Alert, ApiKey, Site
from webguild.core.models import utcnow

KEY_RE = re.compile(r"<code>(wg_[\w-]{40,})</code>")


async def make_key(client: Client, csrf: str, scope: str = "write", name: str = "CI") -> str:
    r = await client.post("/developers/keys",
                          data={"name": name, "scope": scope, "csrf_token": csrf})
    assert r.status_code == 200, r.text
    match = KEY_RE.search(r.text)
    assert match, r.text
    return match.group(1)


def auth(key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {key}"}


async def test_key_lifecycle_and_sites(app_client: ClientFactory, db: Database) -> None:
    web = app_client()
    csrf = await sign_up(web, "owner@example.com")
    key = await make_key(web, csrf)
    async with db.session() as s:
        row = (await s.execute(ApiKey.__table__.select())).first()
        assert row.token_hash != key and key not in str(tuple(row))  # only the hash is kept
    api = app_client()

    r = await api.get("/v1/account", headers=auth(key))
    assert r.json() == {"organization": "Acme", "plan": "free", "key_name": "CI",
                        "key_scope": "write", "requests_per_minute": 30}

    r = await api.post("/v1/sites", headers=auth(key),
                       json={"url": "https://shop.example.com", "name": "Shop"})
    assert r.status_code == 201, r.text
    site_id = r.json()["id"]
    assert r.json()["up"] is None and r.json()["verified"] is False

    r = await api.post("/v1/sites", headers=auth(key), json={"url": "https://two.example.com"})
    assert r.status_code == 403 and r.json()["error"]["code"] == "plan_limit"

    r = await api.get("/v1/sites", headers=auth(key))
    assert [s["id"] for s in r.json()] == [site_id]

    r = await api.get(f"/v1/sites/{site_id}/scan", headers=auth(key))
    assert r.status_code == 404 and r.json()["error"]["code"] == "no_scan_yet"

    r = await api.post(f"/v1/sites/{site_id}/scan", headers=auth(key))
    assert r.status_code == 202 and r.json()["state"] == "queued"
    r = await api.post(f"/v1/sites/{site_id}/scan", headers=auth(key))
    assert r.status_code == 429 and "Retry-After" in r.headers

    r = await api.delete(f"/v1/sites/{site_id}", headers=auth(key))
    assert r.status_code == 204
    assert (await api.get(f"/v1/sites/{site_id}", headers=auth(key))).status_code == 404

    # Revoke: the key stops working at once.
    page = await web.get("/developers")
    key_id = re.search(r"/developers/keys/(\w+)/revoke", page.text).group(1)
    r = await web.post(f"/developers/keys/{key_id}/revoke", data={"csrf_token": csrf})
    assert r.status_code == 303
    r = await api.get("/v1/account", headers=auth(key))
    assert r.status_code == 401 and r.headers["WWW-Authenticate"] == "Bearer"


async def test_bad_keys_and_read_only(app_client: ClientFactory) -> None:
    web = app_client()
    csrf = await sign_up(web, "owner@example.com")
    key = await make_key(web, csrf, scope="read")
    api = app_client()
    for headers in ({}, auth("wg_" + "x" * 43), {"Authorization": key},
                    {"Authorization": "Basic abc"}):
        r = await api.get("/v1/sites", headers=headers)
        assert r.status_code == 401, headers
        assert r.json()["error"]["code"] == "unauthorized"
    r = await api.post("/v1/sites", headers=auth(key), json={"url": "https://a.example.com"})
    assert r.status_code == 403 and r.json()["error"]["code"] == "read_only_key"
    r = await api.get("/v1/heartbeats", headers=auth(key))
    assert r.status_code == 200 and r.json() == []
    # A session cookie is not an API key.
    assert (await web.get("/v1/sites")).status_code == 401


async def test_validation_errors_use_the_api_shape(app_client: ClientFactory) -> None:
    web = app_client()
    key = await make_key(web, await sign_up(web, "owner@example.com"))
    r = await app_client().post("/v1/sites", headers=auth(key), json={"name": "no url"})
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "invalid_request"
    assert "url" in r.json()["error"]["message"]
    r = await app_client().get("/v1/alerts?limit=500", headers=auth(key))
    assert r.status_code == 422 and r.json()["error"]["code"] == "invalid_request"


async def test_other_organizations_are_invisible(app_client: ClientFactory, db: Database) -> None:
    alice, bob = app_client(), app_client()
    key_a = await make_key(alice, await sign_up(alice, "alice@example.com", org="A"))
    key_b = await make_key(bob, await sign_up(bob, "bob@example.com", org="B"))
    api = app_client()
    r = await api.post("/v1/sites", headers=auth(key_a), json={"url": "https://a.example.com"})
    site_a = r.json()["id"]
    async with db.session() as s:
        site = await s.get(Site, site_a)
        s.add(Alert(org_id=site.org_id, site_id=site.id, kind="down", severity="high",
                    subject="A is down", body="", created_at=utcnow()))
        await s.commit()
    assert (await api.get(f"/v1/sites/{site_a}", headers=auth(key_b))).status_code == 404
    assert (await api.delete(f"/v1/sites/{site_a}", headers=auth(key_b))).status_code == 404
    assert (await api.get("/v1/sites", headers=auth(key_b))).json() == []
    assert (await api.get("/v1/alerts", headers=auth(key_b))).json()["alerts"] == []
    alerts = (await api.get("/v1/alerts", headers=auth(key_a))).json()
    assert [a["subject"] for a in alerts["alerts"]] == ["A is down"]
    assert alerts["next_before"] is None


async def test_alert_pages(app_client: ClientFactory, db: Database) -> None:
    web = app_client()
    key = await make_key(web, await sign_up(web, "owner@example.com"))
    api = app_client()
    async with db.session() as s:
        row = (await s.execute(ApiKey.__table__.select())).first()
        org_id = row.org_id
        now = utcnow()
        for i in range(5):
            s.add(Alert(org_id=org_id, kind="down", severity="high", subject=f"A{i}", body="",
                        created_at=now - timedelta(minutes=i)))
        await s.commit()
    page = (await api.get("/v1/alerts?limit=2", headers=auth(key))).json()
    assert [a["subject"] for a in page["alerts"]] == ["A0", "A1"]
    page = (await api.get("/v1/alerts", params={"limit": 2, "before": page["next_before"]},
                          headers=auth(key))).json()
    assert [a["subject"] for a in page["alerts"]] == ["A2", "A3"]


async def test_reference_and_openapi(app_client: ClientFactory) -> None:
    r = await app_client().get("/developers/docs")  # public, no login
    assert r.status_code == 200
    assert "GET /v1/sites" in r.text and "POST /v1/sites/{site_id}/scan" in r.text
    assert 'id="obj-SiteOut"' in r.text
    schema = (await app_client().get("/v1/openapi.json")).json()
    assert "/v1/sites" in schema["paths"] and "/v1/agent/report" not in schema["paths"]
    assert "/sites" not in schema["paths"]  # dashboard pages are not part of the API
