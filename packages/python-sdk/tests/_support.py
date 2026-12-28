"""Shared helpers. Importing this module makes ``src`` importable without installing the package."""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

PACKAGE = Path(__file__).resolve().parents[1]
REPO = PACKAGE.parents[1]
sys.path.insert(0, str(PACKAGE / "src"))

HAS_GATE = bool(shutil.which("node")) and (REPO / "gate.js").exists() and (REPO / "node_modules/express").exists()


class StubServer:
    """HTTP server whose responses come from ``respond(method, path, headers, body)``."""

    def __init__(self, respond: Callable[..., tuple[int, dict[str, str], bytes]]) -> None:
        self.requests: list[tuple[str, str, dict[str, str], Any]] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def _handle(self) -> None:
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
                body = json.loads(raw) if self.headers.get("Content-Type") == "application/json" and raw else raw
                headers = {k.lower(): v for k, v in self.headers.items()}
                outer.requests.append((self.command, self.path, headers, body))
                status, extra, payload = respond(self.command, self.path, headers, body)
                self.send_response(status)
                for key, value in extra.items():
                    self.send_header(key, value)
                self.end_headers()
                self.wfile.write(payload)

            do_GET = do_POST = _handle

            def log_message(self, *args: Any) -> None:
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._server.server_address[1]}"
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


def json_response(body: Any, status: int = 200) -> tuple[int, dict[str, str], bytes]:
    return status, {"Content-Type": "application/json"}, json.dumps(body).encode()


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class LiveGate:
    """Runs the repository's real gate.js with a temporary ledger inside the package directory."""

    PASSWORD = "test-only-password"

    def __init__(self, upstream: str) -> None:
        self.log_dir = tempfile.mkdtemp(prefix=".tmp-", dir=PACKAGE)
        ports = free_port(), free_port()
        self.url, self.dashboard_url = (f"http://127.0.0.1:{port}" for port in ports)
        env = {
            **os.environ,
            "GATE_PORT": str(ports[0]),
            "DASHBOARD_PORT": str(ports[1]),
            "LOG_DIR": self.log_dir,
            "POLICY_FILE": str(REPO / "policy.json"),
            "ADMIN_PASSWORD": self.PASSWORD,
            "OPENAI_API_URL": upstream,
        }
        self._process = subprocess.Popen(
            ["node", "gate.js"], cwd=REPO, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        deadline = time.monotonic() + 15
        for url in (f"{self.url}/health", f"{self.dashboard_url}/login"):
            while True:
                try:
                    urllib.request.urlopen(url, timeout=1).close()
                    break
                except OSError:
                    if time.monotonic() > deadline or self._process.poll() is not None:
                        self.close()
                        raise RuntimeError("gate.js did not start") from None
                    time.sleep(0.05)

    def close(self) -> None:
        self._process.terminate()
        self._process.wait(10)
        shutil.rmtree(self.log_dir, ignore_errors=True)
