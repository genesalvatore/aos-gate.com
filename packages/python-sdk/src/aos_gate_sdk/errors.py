"""Exceptions raised by the SDK."""

from __future__ import annotations

from typing import Any


class AosGateError(Exception):
    """Base class for every SDK error."""


class PolicyConfigError(AosGateError, ValueError):
    """A local policy is invalid."""


class GateConnectionError(AosGateError):
    """The gate could not be reached or the connection failed."""


class GateResponseError(AosGateError):
    """The gate returned a response the SDK could not interpret."""


class GateHTTPError(AosGateError):
    """The gate or its upstream provider returned an HTTP error."""

    def __init__(self, status: int, body: Any) -> None:
        super().__init__(f"HTTP {status}: {str(body)[:500]}")
        self.status = status
        self.body = body


class AuthenticationError(AosGateError):
    """Dashboard authentication failed or was not configured."""


class PolicyViolationError(AosGateError):
    """A request or tool call was denied by policy."""

    def __init__(
        self,
        reason: str,
        *,
        action: str,
        violations: tuple[str, ...] = (),
        tool: str | None = None,
        details: Any = None,
    ) -> None:
        super().__init__(f'Tool "{tool}" denied by policy: {reason}' if tool else reason)
        self.reason = reason
        self.action = action
        self.violations = violations
        self.tool = tool
        #: The ``EvaluationResult`` or raw gate response behind the denial.
        self.details = details
