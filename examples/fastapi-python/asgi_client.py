"""Calls an ASGI app in-process, for use when FastAPI's TestClient is not installed."""

from __future__ import annotations

import asyncio
import json
from typing import Any


def post(app: Any, path: str, payload: Any) -> tuple[int, Any]:
    """POST ``payload`` as JSON and return the status and the decoded JSON body."""
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": json.dumps(payload).encode(), "more_body": False}

    async def send(event: dict[str, Any]) -> None:
        sent.append(event)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "root_path": "",
        "headers": [(b"host", b"testserver"), (b"content-type", b"application/json")],
        "client": ("127.0.0.1", 1),
        "server": ("testserver", 80),
    }
    asyncio.run(app(scope, receive, send))
    body = b"".join(event.get("body", b"") for event in sent)
    return sent[0]["status"], json.loads(body)
