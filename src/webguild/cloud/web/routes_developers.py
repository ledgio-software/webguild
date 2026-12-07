"""Developers page: API keys (owners make and revoke them) and the API reference.

The reference is built from the API's own OpenAPI description, so it can't drift from the
code. /v1/openapi.json gives the same description to tools such as Postman or code
generators.
"""

from __future__ import annotations

from functools import cache
from typing import Annotated, Any

from fastapi import APIRouter, Form, Request, Response
from fastapi.openapi.utils import get_openapi
from fastapi.responses import JSONResponse
from sqlalchemy import select

from webguild.cloud import apikeys, protect
from webguild.cloud.models import ApiKey
from webguild.cloud.tenancy import get_owned
from webguild.cloud.web import routes_devapi, routes_protect
from webguild.cloud.web.deps import DB, CsrfUser, MaybeUser, User, app_state
from webguild.cloud.web.render import redirect, render
from webguild.core.models import utcnow

router = APIRouter()

API_VERSION = "1.0"
DESCRIPTION = (
    "Everything in your WebGuild dashboard, as JSON. Send your API key in the "
    "`Authorization: Bearer wg_...` header. Make keys on the Developers page."
)


@cache
def _schema(base_url: str) -> dict[str, Any]:
    schema = get_openapi(title="WebGuild API", version=API_VERSION, description=DESCRIPTION,
                         routes=[*routes_devapi.router.routes, *routes_protect.router.routes],
                         servers=[{"url": base_url}])
    schema.setdefault("components", {})["securitySchemes"] = {
        "apiKey": {"type": "http", "scheme": "bearer", "bearerFormat": "wg_..."}}
    schema["security"] = [{"apiKey": []}]
    return schema


def openapi(request: Request) -> dict[str, Any]:
    return _schema(app_state(request).settings.base_url.rstrip("/"))


@router.get("/v1/openapi.json", include_in_schema=False)
async def openapi_json(request: Request) -> Response:
    return JSONResponse(openapi(request))


def _type(prop: dict[str, Any]) -> str:
    """A short, readable type for the reference: "string", "list of Finding", ..."""
    if "$ref" in prop:
        return prop["$ref"].rsplit("/", 1)[-1]
    if "anyOf" in prop:
        kinds = [_type(p) for p in prop["anyOf"] if p.get("type") != "null"]
        nullable = any(p.get("type") == "null" for p in prop["anyOf"])
        return " or ".join(kinds) + (" (or null)" if nullable else "")
    if "enum" in prop:
        return " | ".join(f'"{v}"' for v in prop["enum"])
    if prop.get("type") == "array":
        return f"list of {_type(prop.get('items', {}))}"
    if prop.get("type") == "object":
        return "object"
    if prop.get("format") == "date-time":
        return "time (ISO 8601, UTC)"
    return str(prop.get("type", "any"))


def reference(schema: dict[str, Any]) -> dict[str, Any]:
    """The OpenAPI description, flattened for the docs template."""
    endpoints = []
    for path, methods in schema.get("paths", {}).items():
        for method, op in methods.items():
            ok = next((code for code in op.get("responses", {}) if code.startswith("2")), "200")
            content = op.get("responses", {}).get(ok, {}).get("content", {})
            returns = content.get("application/json", {}).get("schema")
            body = op.get("requestBody", {}).get("content", {}).get("application/json", {})
            endpoints.append({
                "method": method.upper(), "path": path, "tag": (op.get("tags") or ["Other"])[0],
                "summary": op.get("summary", ""), "description": op.get("description", ""),
                "write": op.get("x-scope") == "write", "status": ok,
                "params": [{"name": p["name"], "in": p["in"], "type": _type(p.get("schema", {})),
                            "description": p.get("description")
                            or p.get("schema", {}).get("description", "")}
                           for p in op.get("parameters", [])],
                "body": _type(body["schema"]) if body.get("schema") else None,
                "returns": _type(returns) if returns else None,
            })
    objects = {}
    for name, obj in schema.get("components", {}).get("schemas", {}).items():
        if name in ("HTTPValidationError", "ValidationError"):
            continue
        required = set(obj.get("required", []))
        objects[name] = [{"name": field, "type": _type(prop),
                          "description": prop.get("description", ""),
                          "optional": field not in required}
                         for field, prop in obj.get("properties", {}).items()]
    return {"endpoints": endpoints, "objects": objects}


@router.get("/developers/docs")
async def docs(request: Request, current: MaybeUser) -> Response:
    settings = app_state(request).settings
    return render(request, "developers_docs.html", {
        "ref": reference(openapi(request)), "base": settings.base_url.rstrip("/")})


# ------------------------------------------------------------------------------ keys


async def _keys(db: DB, org_id: str) -> list[ApiKey]:
    return list((await db.execute(
        select(ApiKey).where(ApiKey.org_id == org_id)
        .order_by(ApiKey.revoked_at.is_not(None), ApiKey.created_at.desc())
    )).scalars())


async def _page(request: Request, db: DB, current: User, **extra: Any) -> Response:
    return render(request, "developers.html", {
        "keys": await _keys(db, current.org.id),
        "guard": await protect.stats(db, current.org.id, utcnow()),
        "is_owner": current.user.role == "owner",
        "base": app_state(request).settings.base_url.rstrip("/"),
        **extra,
    }, status_code=400 if extra.get("error") else 200)


@router.get("/developers")
async def developers(request: Request, db: DB, current: User) -> Response:
    return await _page(request, db, current)


@router.post("/developers/keys")
async def create_key(
    request: Request, db: DB, current: CsrfUser,
    name: Annotated[str, Form(max_length=100)] = "",
    scope: Annotated[str, Form(max_length=10)] = "read",
) -> Response:
    if current.user.role != "owner":
        return await _page(request, db, current, error="Only the account owner can make keys.")
    if not current.user.email_verified_at:
        return await _page(request, db, current, error="Confirm your email first.")
    if scope not in apikeys.SCOPES:
        return await _page(request, db, current, error="Choose the key's access.")
    if await apikeys.active_count(db, current.org.id) >= apikeys.MAX_KEYS:
        return await _page(request, db, current,
                           error=f"You can have {apikeys.MAX_KEYS} keys. Revoke one first.")
    row, key = apikeys.create(current.org.id, name, scope, current.user.email)
    db.add(row)
    await db.commit()
    # Shown once, on this page only (not in a redirect, so it is never in a URL or cookie).
    return await _page(request, db, current, new_key=key, new_row=row)


@router.post("/developers/keys/{key_id}/revoke")
async def revoke_key(request: Request, db: DB, current: CsrfUser, key_id: str) -> Response:
    row = await get_owned(db, ApiKey, current.org.id, key_id)
    if current.user.role != "owner":
        return await _page(request, db, current, error="Only the account owner can revoke keys.")
    if row.revoked_at is None:
        row.revoked_at = utcnow()
        await db.commit()
    return redirect(request, "/developers", kind="success",
                    flash=f"The key {row.prefix}… no longer works.")
