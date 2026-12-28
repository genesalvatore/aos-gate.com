"""Contract tests against the repository's gate.js. Skipped when Node or its dependencies are missing."""

from __future__ import annotations

import json
import unittest
from typing import Any

from _support import HAS_GATE, REPO, LiveGate, StubServer, json_response

from aos_gate_sdk import AosGateClient, AuthenticationError, LocalPolicy, PolicyViolationError, guard_tool


def upstream(_method: str, _path: str, _headers: Any, body: Any) -> tuple[int, dict[str, str], bytes]:
    prompt = body["messages"][0]["content"]
    if body.get("stream"):
        text = f'data: {json.dumps({"text": prompt})}\n\n'
        if prompt == "go rogue":
            text += 'data: {"text": "DROP TABLE users"}\n\n'
        return 200, {"Content-Type": "text/event-stream"}, f"{text}data: [DONE]\n\n".encode()
    reply = "stripe cancel" if prompt == "go rogue" else prompt
    return json_response({"choices": [{"message": {"role": "assistant", "content": reply}}]})


@unittest.skipUnless(HAS_GATE, "requires node and npm ci in the repository root")
class LiveGateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.upstream = StubServer(upstream)
        cls.addClassCleanup(cls.upstream.close)
        cls.gate = LiveGate(cls.upstream.url)
        cls.addClassCleanup(cls.gate.close)
        cls.client = AosGateClient(
            cls.gate.url, dashboard_url=cls.gate.dashboard_url, api_key="k", admin_password=LiveGate.PASSWORD
        )

    def test_health(self) -> None:
        health = self.client.health()
        self.assertEqual((health.status, health.pii_action, len(health.genesis_hash)), ("ok", "warn", 64))

    def test_local_policy_matches_gate(self) -> None:
        policy = LocalPolicy.from_file(REPO / "policy.json")
        prompts = [
            "hello", "DROP  TABLE x", "delete from t", "s3:put", "confidential margin", "rival weakness",
            "a@b.com 000-11-2222", "(415) 555-0100", "+1 415-555-0100", "4111 1111 1111 1111", "sk-ant-" + "x" * 30,
            "AKIA" + "Z" * 16, "4155550100", "caf\u00e9@b.com", "12-34",
        ]
        for prompt in prompts:
            for model in ("gpt-4o-mini", "GEMINI-2", "llama", "o3"):
                for mode in ("warn", "redact", "block"):
                    with self.subTest(prompt=prompt, model=model, mode=mode):
                        remote = self.client.evaluate(prompt, model=model, response=prompt, pii_action=mode)
                        local = policy.evaluate(prompt, model=model, response=prompt, pii_action=mode)
                        for field in local.__dataclass_fields__:
                            if field not in ("previous_hash", "chain_hash", "timestamp", "gate_version"):
                                self.assertEqual(getattr(local, field), getattr(remote, field), field)

    def test_evaluate_messages_and_contents(self) -> None:
        bad = "DROP TABLE x"
        for kwargs in ({"messages": [{"content": bad}]}, {"contents": [{"parts": [{"text": bad}]}]}):
            self.assertEqual(self.client.evaluate(model="gpt-4o", **kwargs).action, "BLOCKED")  # type: ignore[arg-type]

    def test_chat_completions(self) -> None:
        def ask(prompt: str, **kwargs: Any) -> Any:
            return self.client.chat_completions(model="gpt-4o", messages=[{"role": "user", "content": prompt}], **kwargs)

        self.assertEqual(ask("hi")["choices"][0]["message"]["content"], "hi")
        self.assertEqual(list(ask("hi", stream=True)), [{"text": "hi"}])
        for prompt, action in (("DROP TABLE x", "BLOCKED"), ("go rogue", "INTENT_BLOCKED")):
            with self.subTest(prompt), self.assertRaises(PolicyViolationError) as caught:
                ask(prompt)
            self.assertEqual(caught.exception.action, action)
        with self.assertRaises(PolicyViolationError):
            list(ask("go rogue", stream=True))

    def test_verify_chain(self) -> None:
        with self.assertRaises(PolicyViolationError):
            self.client.chat_completions(model="llama", messages=[])
        chain = self.client.verify_chain()
        self.assertTrue(chain.verified)
        self.assertGreaterEqual(chain.total_entries, 1)
        self.assertEqual(self.client.verify_chain("1999-01-01").files_checked, 0)
        wrong = AosGateClient(self.gate.url, dashboard_url=self.gate.dashboard_url, admin_password="wrong")
        with self.assertRaises(AuthenticationError):
            wrong.verify_chain()

    def test_guard_tool(self) -> None:
        @guard_tool(self.client, model="gpt-4o")
        def run(service: str, op: str) -> str:
            return "ran"

        self.assertEqual(run("s3", "list"), "ran")
        with self.assertRaises(PolicyViolationError):
            run("s3", "delete")


if __name__ == "__main__":
    unittest.main()
