"""A cap on request bodies under a path prefix, checked while the body arrives.

FastAPI reads a JSON body whole before any of our code runs, so the cap has to sit in front
of it: a huge or endless upload to the API is cut off at the limit instead of filling memory.
"""

from __future__ import annotations

import json

from starlette.exceptions import HTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send


class TooLarge(HTTPException):
    """Raised while the body is read; FastAPI passes HTTP errors through untouched."""

    def __init__(self, limit: int):
        super().__init__(413, f"The request body is over {limit:,} bytes.")


class BodyLimit:
    def __init__(self, app: ASGIApp, prefix: str, limit: int):
        self.app, self.prefix, self.limit = app, prefix, limit

    async def _refuse(self, send: Send) -> None:
        body = json.dumps({"error": {"code": "too_large", "message":
                                     f"The request body is over {self.limit:,} bytes."}})
        await send({"type": "http.response.start", "status": 413,
                    "headers": [(b"content-type", b"application/json")]})
        await send({"type": "http.response.body", "body": body.encode()})

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not scope["path"].startswith(self.prefix):
            await self.app(scope, receive, send)
            return
        length = dict(scope["headers"]).get(b"content-length")
        if length is not None and (not length.isdigit() or int(length) > self.limit):
            await self._refuse(send)
            return
        received = 0
        started = False

        async def limited_receive() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.limit:
                    raise TooLarge(self.limit)
            return message

        async def tracked_send(message: Message) -> None:
            nonlocal started
            started = started or message["type"] == "http.response.start"
            await send(message)

        try:
            await self.app(scope, limited_receive, tracked_send)
        except TooLarge:
            if not started:
                await self._refuse(send)
