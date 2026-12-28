"""The same two routes as ``fastapi_app.py`` using only the standard library.

For demos and tests without FastAPI. Any ASGI server can run it, but use FastAPI in production.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable
from typing import Any

from service import AosGateError, GuardedService, error_response

MAX_BODY = 1_000_000


def build(service: GuardedService) -> Callable[..., Awaitable[None]]:
    # path: (required string field, response field, handler)
    routes: dict[str, tuple[str, str, Callable[[str], str]]] = {
        "/chat": ("message", "reply", service.chat),
        "/tools/query": ("sql", "result", service.run_query),
    }

    async def respond(scope: dict[str, Any], receive: Callable[[], Awaitable[Any]]) -> tuple[int, dict[str, Any]]:
        route = routes.get(scope["path"])
        if route is None:
            return 404, {"detail": "Not Found"}
        if scope["method"] != "POST":
            return 405, {"detail": "Method Not Allowed"}
        raw, more = b"", True
        while more:
            event = await receive()
            raw, more = raw + event.get("body", b""), event.get("more_body", False)
            if len(raw) > MAX_BODY:
                return 413, {"detail": "Body too large"}
        field, output, handler = route
        try:
            payload = json.loads(raw)
        except ValueError:
            payload = None
        if not isinstance(payload, dict) or not isinstance(payload.get(field), str):
            return 422, {"detail": f"Expected a JSON object with a string {field!r}"}
        try:
            return 200, {output: await asyncio.to_thread(handler, payload[field])}
        except AosGateError as error:
            return error_response(error)

    async def app(scope: dict[str, Any], receive: Callable[..., Any], send: Callable[..., Any]) -> None:
        if scope["type"] == "lifespan":
            while True:
                event = await receive()
                await send({"type": f"{event['type']}.complete"})
                if event["type"] == "lifespan.shutdown":
                    return
        if scope["type"] != "http":
            raise RuntimeError(f"Unsupported scope: {scope['type']}")
        status, body = await respond(scope, receive)
        headers = [(b"content-type", b"application/json")]
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": json.dumps(body).encode()})

    return app
