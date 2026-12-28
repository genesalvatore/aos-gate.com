from __future__ import annotations

import asyncio
import inspect
import threading
import unittest
from dataclasses import dataclass
from typing import Any
from unittest import mock

import _support  # noqa: F401

from aos_gate_sdk import AosGateClient, GateConnectionError, LocalPolicy, PolicyViolationError, guard_tool

SQL = [{"label": "SQL", "pattern": r"DROP\s+TABLE"}, {"label": "S3", "pattern": r"s3[\s_:-]?delete"}]
POLICY = LocalPolicy(blocked_patterns=SQL)
REDACT = LocalPolicy(pii_action="redact")


class GuardToolTests(unittest.TestCase):
    def test_sync_allow_and_block(self) -> None:
        calls: list[str] = []

        @guard_tool(POLICY)
        def query(sql: str, limit: int = 5) -> str:
            """Doc."""
            calls.append(sql)
            return f"{sql}:{limit}"

        self.assertEqual(query("SELECT 1"), "SELECT 1:5")
        with self.assertRaises(PolicyViolationError) as caught:
            query(sql="drop table users")
        error = caught.exception
        self.assertEqual((error.tool, error.action, error.violations), ("query", "BLOCKED", ("SQL",)))
        self.assertEqual(calls, ["SELECT 1"])
        self.assertEqual((query.__name__, query.__doc__), ("query", "Doc."))

    def test_async_allow_and_block(self) -> None:
        calls: list[str] = []

        @guard_tool(POLICY)
        async def query(sql: str) -> str:
            calls.append(sql)
            return sql

        self.assertTrue(inspect.iscoroutinefunction(query))
        self.assertEqual(asyncio.run(query("ok")), "ok")
        with self.assertRaises(PolicyViolationError):
            asyncio.run(query("DROP TABLE x"))
        self.assertEqual(calls, ["ok"])

    def test_async_client_runs_off_the_event_loop(self) -> None:
        client = AosGateClient()
        threads: list[int] = []

        def evaluate(prompt: str, **_: Any) -> Any:
            threads.append(threading.get_ident())
            return POLICY.evaluate(prompt)

        @guard_tool(client, model="gpt-4o")
        async def tool(x: str) -> str:
            return x

        with mock.patch.object(client, "evaluate", evaluate):
            self.assertEqual(asyncio.run(tool("ok")), "ok")
        self.assertNotEqual(threads, [threading.get_ident()])

    def test_checks_defaults_varargs_and_nested_values(self) -> None:
        @dataclass
        class Query:
            sql: str

        @guard_tool(POLICY)
        def tool(*args: Any, extra: str = "", **kwargs: Any) -> str:
            return "ran"

        blocked: list[tuple[tuple[Any, ...], dict[str, Any]]] = [
            (("DROP TABLE x",), {}),
            (({"a": [("DROP TABLE x",)]},), {}),
            ((Query("DROP TABLE x"),), {}),
            ((b"DROP TABLE x",), {}),
            ((), {"extra": "DROP TABLE x"}),
            ((), {"other": {"DROP TABLE x": 1}}),
            ((), {"service": "s3", "op": "delete"}),
            (("DR\u200bOP TABLE x",), {}),
        ]
        for args, kwargs in blocked:
            with self.subTest(args=args, kwargs=kwargs), self.assertRaises(PolicyViolationError):
                tool(*args, **kwargs)
        self.assertEqual(tool("fine", extra="ok"), "ran")

        @guard_tool(POLICY)
        def defaulted(sql: str = "DROP TABLE x") -> None: ...

        with self.assertRaises(PolicyViolationError):
            defaulted()

    def test_tool_name_is_checked(self) -> None:
        @guard_tool(POLICY, name="s3_delete")
        def tool() -> None: ...

        with self.assertRaises(PolicyViolationError):
            tool()

    def test_methods_skip_self(self) -> None:
        class Service:
            def __str__(self) -> str:
                return "DROP TABLE x"

            @guard_tool(POLICY)
            def run(self, q: str) -> str:
                return q

        self.assertEqual(Service().run("ok"), "ok")
        with self.assertRaises(PolicyViolationError):
            Service().run("DROP TABLE x")

    def test_redaction(self) -> None:
        @guard_tool(REDACT)
        def tool(to: str, meta: dict[str, Any], *rest: str) -> tuple[Any, ...]:
            return to, meta, rest

        self.assertEqual(
            tool("a@b.com", {"ids": ["000-11-2222"], "n": 5}, "415-555-0100"),
            ("[REDACTED_EMAIL]", {"ids": ["[REDACTED_SSN]"], "n": 5}, ("[REDACTED_PHONE]",)),
        )

    def test_unredactable_pii_is_blocked(self) -> None:
        @guard_tool(REDACT)
        def tool(value: Any) -> None:
            self.fail("must not run")

        for value in ({"a@b.com": 1}, 4111111111111111):
            with self.subTest(value), self.assertRaises(PolicyViolationError) as caught:
                tool(value)
            self.assertEqual(caught.exception.action, "PII_BLOCKED")

    def test_fails_closed_when_gate_is_unreachable(self) -> None:
        client = AosGateClient(f"http://127.0.0.1:{_support.free_port()}")

        @guard_tool(client, model="gpt-4o")
        def tool() -> None:
            self.fail("must not run")

        with self.assertRaises(GateConnectionError):
            tool()

    def test_decoration_errors(self) -> None:
        with self.assertRaises(ValueError):
            guard_tool(AosGateClient())

        async def stream() -> Any:
            yield 1

        with self.assertRaises(TypeError):
            guard_tool(POLICY)(stream)


if __name__ == "__main__":
    unittest.main()
