from __future__ import annotations

import unittest
from typing import Any

from _support import StubServer, free_port, json_response

from aos_gate_sdk import (
    AosGateClient,
    AuthenticationError,
    GateConnectionError,
    GateHTTPError,
    GateResponseError,
    PolicyViolationError,
)

MESSAGES = [{"role": "user", "content": "hi"}]
CHAIN = {"verified": True, "filesChecked": 0, "totalEntries": 0, "genesisHash": "g", "fileResults": [], "errors": []}


class ClientTests(unittest.TestCase):
    def serve(self, respond: Any, **options: Any) -> tuple[AosGateClient, StubServer]:
        server = StubServer(respond)
        self.addCleanup(server.close)
        return AosGateClient(server.url, dashboard_url=server.url, **options), server

    def reply(self, status: int, body: bytes, **headers: str) -> AosGateClient:
        return self.serve(lambda *_: (status, headers, body), api_key="key")[0]

    def test_chat_request_shape(self) -> None:
        client, server = self.serve(lambda *_: json_response({"id": "1"}), api_key="key")
        self.assertEqual(client.chat_completions(model="gpt-4o", messages=MESSAGES, temperature=0), {"id": "1"})
        method, path, headers, body = server.requests[0]
        self.assertEqual((method, path, headers["authorization"]), ("POST", "/v1/chat/completions", "Bearer key"))
        self.assertEqual(body, {"model": "gpt-4o", "messages": MESSAGES, "temperature": 0})

    def test_gate_denial_is_distinct_from_upstream_403(self) -> None:
        denial = {"error": "Content blocked by policy", "gate": {"action": "BLOCKED", "reason": "why"}}
        client, _ = self.serve(lambda *_: json_response(denial, 403))
        with self.assertRaises(PolicyViolationError) as caught:
            client.chat_completions(model="m", messages=MESSAGES)
        self.assertEqual((caught.exception.action, caught.exception.reason), ("BLOCKED", "why"))

        client, _ = self.serve(lambda *_: json_response({"error": "region"}, 403))
        with self.assertRaises(GateHTTPError) as http_error:
            client.chat_completions(model="m", messages=MESSAGES)
        self.assertEqual((http_error.exception.status, http_error.exception.body), (403, {"error": "region"}))

    def test_stream(self) -> None:
        body = b': ping\r\n\r\ndata: {"n":1}\r\n\r\ndata: {"n":\ndata: 2}\n\ndata: [DONE]\n\ndata: {"n":3}\n\n'
        client, server = self.serve(lambda *_: (200, {"Content-Type": "text/event-stream"}, body))
        self.assertEqual(list(client.chat_completions(model="m", messages=MESSAGES, stream=True)), [{"n": 1}, {"n": 2}])
        self.assertIs(server.requests[0][3]["stream"], True)

    def test_stream_violation_after_chunks(self) -> None:
        body = b'data: {"n":1}\n\nevent: error\ndata: {"error":"Tool/Intent blocked by policy","violations":["SQL"]}\n\n'
        chunks = self.reply(200, body).chat_completions(model="m", messages=MESSAGES, stream=True)
        self.assertEqual(next(chunks), {"n": 1})
        with self.assertRaises(PolicyViolationError) as caught:
            next(chunks)
        self.assertEqual((caught.exception.action, caught.exception.violations), ("INTENT_BLOCKED", ("SQL",)))

    def test_stream_preflight_errors_raise_immediately(self) -> None:
        with self.assertRaises(GateHTTPError):
            self.reply(500, b"oops").chat_completions(model="m", messages=MESSAGES, stream=True)

    def test_unexpected_responses(self) -> None:
        for body in (b"<html>", b"[]", b"{}", b'{"allowed": true, "action": "BLOCKED"}'):
            with self.subTest(body), self.assertRaises(GateResponseError):
                self.reply(200, body).evaluate("x", model="m")

    def test_redirects_are_not_followed(self) -> None:
        client, server = self.serve(lambda *_: (302, {"Location": "/elsewhere"}, b""), api_key="key")
        with self.assertRaises(GateHTTPError):
            client.chat_completions(model="m", messages=MESSAGES)
        self.assertEqual(len(server.requests), 1)

    def test_connection_error_and_truncated_body(self) -> None:
        with self.assertRaises(GateConnectionError):
            AosGateClient(f"http://127.0.0.1:{free_port()}").health()
        with self.assertRaises(GateConnectionError):
            self.reply(200, b"{", **{"Content-Length": "100"}).health()

    def test_argument_validation(self) -> None:
        for url in ("file:///etc/passwd", "localhost:3100", ""):
            with self.subTest(url), self.assertRaises(ValueError):
                AosGateClient(url)
        for kwargs in ({}, {"prompt": "a", "messages": MESSAGES}):
            with self.subTest(kwargs), self.assertRaises(ValueError):
                AosGateClient().evaluate(model="m", **kwargs)  # type: ignore[arg-type]

    def test_verify_chain_renews_an_expired_session(self) -> None:
        current = ["one"]

        def respond(method: str, path: str, headers: dict[str, str], _body: Any) -> Any:
            if path == "/login":
                return 302, {"Location": "/", "Set-Cookie": f"aos_gate_session={current[0]}; HttpOnly"}, b""
            if headers.get("cookie") == f"aos_gate_session={current[0]}":
                return json_response(CHAIN)
            return 302, {"Location": "/login"}, b""

        client, server = self.serve(respond, admin_password="pw")
        client.verify_chain()
        client.verify_chain("2026-01-01")
        self.assertEqual([r[1] for r in server.requests], ["/login", "/api/verify-chain", "/api/verify-chain?date=2026-01-01"])
        current[0] = "two"
        self.assertTrue(client.verify_chain().verified)

    def test_verify_chain_authentication_errors(self) -> None:
        with self.assertRaises(AuthenticationError):
            AosGateClient().verify_chain()
        client, _ = self.serve(lambda *_: (302, {"Location": "/login"}, b""), admin_password="bad")
        with self.assertRaises(AuthenticationError):
            client.verify_chain()


if __name__ == "__main__":
    unittest.main()
