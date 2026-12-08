"""Decoy routes (honeypots).

Real visitors never request these paths; automated scanners and curious attackers do. A hit
is a high-signal sign of probing, so we record a security event and answer with an ordinary
404 — the same page any unknown path gets — so the prober can't tell the trap from a miss.
"""

from __future__ import annotations

from fastapi import Request, Response
from fastapi.routing import APIRouter

from webguild.cloud import security_events
from webguild.cloud.web.deps import DB, app_state, client_ip
from webguild.cloud.web.render import render

router = APIRouter()

# Classic scan targets: secrets, admin panels, and framework defaults.
CANARY_PATHS = [
    "/.env",
    "/.git/config",
    "/wp-login.php",
    "/wp-admin/",
    "/phpmyadmin/",
    "/api/internal/debug",
    "/actuator/env",
    "/server-status",
]


async def _trap(request: Request, db: DB) -> Response:
    security_events.record(
        db, app_state(request).settings, kind=security_events.CANARY,
        ip=client_ip(request), path=request.url.path, method=request.method)
    await db.commit()
    return render(request, "error.html", {"message": "Not found."}, status_code=404)


for _path in CANARY_PATHS:
    router.add_api_route(_path, _trap, methods=["GET"], include_in_schema=False)
