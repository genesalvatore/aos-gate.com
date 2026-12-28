"""Guarded application logic, shared by the FastAPI app and the dependency-free ASGI app."""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Callable
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
try:
    import aos_gate_sdk  # noqa: F401
except ImportError:  # Not installed: use the copy in this repository.
    sys.path.insert(0, str(REPO / "packages/python-sdk/src"))

from aos_gate_sdk import AosGateClient, AosGateError, LocalPolicy, PolicyViolationError, guard_tool

Evaluator = AosGateClient | LocalPolicy
MODEL = "gpt-4o-mini"


def default_evaluator() -> Evaluator:
    """Use the gate at ``AOS_GATE_URL`` when set, else evaluate ``policy.json`` in this process."""
    url = os.environ.get("AOS_GATE_URL")
    if url:
        return AosGateClient(url, timeout=5)
    policy = json.loads((REPO / "policy.json").read_text(encoding="utf-8"))
    return LocalPolicy.from_dict({**policy, "piiAction": "redact"})


def echo_model(prompt: str) -> str:
    """Offline stand-in for a model call."""
    return f"You said: {prompt}"


class GuardedService:
    def __init__(self, evaluator: Evaluator, model: Callable[[str], str] = echo_model) -> None:
        self._evaluator = evaluator
        self._model = model
        self.queries: list[str] = []  # Every query that actually ran

        @guard_tool(evaluator, model=MODEL)
        def run_query(sql: str) -> str:
            self.queries.append(sql)
            return f"3 rows for: {sql}"

        self.run_query = run_query

    def chat(self, message: str) -> str:
        """Check the prompt, call the model with PII redacted, then check the reply."""
        checked = self._evaluator.evaluate(message, model=MODEL, pii_action="redact")
        if not checked.allowed:
            raise PolicyViolationError(checked.reason, action=checked.action, details=checked)
        prompt = checked.redacted_prompt
        reply = self._evaluator.evaluate(prompt, model=MODEL, response=self._model(prompt), pii_action="redact")
        if not reply.allowed:
            raise PolicyViolationError(reply.reason, action=reply.action, details=reply)
        return reply.redacted_response or ""


def error_response(error: AosGateError) -> tuple[int, dict[str, str]]:
    """Map SDK errors to HTTP. If the gate cannot answer, the request is refused."""
    if isinstance(error, PolicyViolationError):
        return 403, {"error": "Denied by policy", "action": error.action, "reason": error.reason}
    return 503, {"error": "Policy check unavailable"}
