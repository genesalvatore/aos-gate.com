"""Python SDK for AOS Gate."""

from .client import AosGateClient
from .errors import (
    AosGateError,
    AuthenticationError,
    GateConnectionError,
    GateHTTPError,
    GateResponseError,
    PolicyConfigError,
    PolicyViolationError,
)
from .guard import guard_tool
from .models import (
    ChainFileResult,
    ChainVerification,
    EvaluationResult,
    HealthStatus,
    PiiAction,
    PiiFinding,
)
from .policy import LocalPolicy, is_model_allowed, redact_pii, scan_pii

__version__ = "2.1.0"

__all__ = [
    "AosGateClient",
    "AosGateError",
    "AuthenticationError",
    "ChainFileResult",
    "ChainVerification",
    "EvaluationResult",
    "GateConnectionError",
    "GateHTTPError",
    "GateResponseError",
    "HealthStatus",
    "LocalPolicy",
    "PiiAction",
    "PiiFinding",
    "PolicyConfigError",
    "PolicyViolationError",
    "guard_tool",
    "is_model_allowed",
    "redact_pii",
    "scan_pii",
]
