"""Typed views of AOS Gate responses."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal

PiiAction = Literal["warn", "redact", "block"]

ALLOWED_ACTIONS = frozenset({"PASSED", "PII_REDACTED", "PII_WARNING"})
DENIED_ACTIONS = frozenset({"BLOCKED", "INTENT_BLOCKED", "PII_BLOCKED"})


@dataclass(frozen=True)
class PiiFinding:
    type: str
    count: int


@dataclass(frozen=True)
class EvaluationResult:
    """Result of ``POST /v1/evaluate`` or of a local evaluation."""

    allowed: bool
    action: str
    reason: str
    model: str
    model_allowed: bool
    pii_action: str
    prompt_pii: tuple[PiiFinding, ...]
    response_pii: tuple[PiiFinding, ...]
    prompt_blocked: tuple[str, ...]
    response_blocked: tuple[str, ...]
    redacted_prompt: str
    redacted_response: str | None = None
    #: Ledger fields are ``None`` for local evaluations.
    previous_hash: str | None = None
    chain_hash: str | None = None
    timestamp: str | None = None
    gate_version: str | None = None

    @property
    def violations(self) -> tuple[str, ...]:
        """Labels of every matched blocked pattern, without duplicates."""
        return tuple(dict.fromkeys(self.prompt_blocked + self.response_blocked))

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EvaluationResult:
        action = data["action"]
        allowed = data["allowed"]
        if action not in ALLOWED_ACTIONS | DENIED_ACTIONS or allowed is not (action in ALLOWED_ACTIONS):
            raise ValueError(f"inconsistent decision: action={action!r}, allowed={allowed!r}")
        pii = data["piiFindings"]
        blocked = data["blockedContent"]
        return cls(
            allowed=allowed,
            action=action,
            reason=data["reason"],
            model=data["model"],
            model_allowed=data["modelAllowed"],
            pii_action=data["piiAction"],
            prompt_pii=tuple(PiiFinding(f["type"], f["count"]) for f in pii["prompt"]),
            response_pii=tuple(PiiFinding(f["type"], f["count"]) for f in pii["response"]),
            prompt_blocked=tuple(blocked["prompt"]),
            response_blocked=tuple(blocked["response"]),
            redacted_prompt=data["redactedPrompt"],
            redacted_response=data.get("redactedResponse"),
            previous_hash=data["previousHash"],
            chain_hash=data["chainHash"],
            timestamp=data["timestamp"],
            gate_version=data["gateVersion"],
        )


@dataclass(frozen=True)
class HealthStatus:
    status: str
    version: str
    uptime: float
    policy: bool
    pii_action: str
    genesis_hash: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> HealthStatus:
        return cls(
            status=data["status"],
            version=data["version"],
            uptime=data["uptime"],
            policy=data["policy"],
            pii_action=data["piiAction"],
            genesis_hash=data["genesisHash"],
        )


@dataclass(frozen=True)
class ChainFileResult:
    file: str
    entries: int
    valid: bool
    last_hash: str | None


@dataclass(frozen=True)
class ChainVerification:
    """Result of ``GET /api/verify-chain``.

    ``verified`` is also true when no ledger files matched, so check ``files_checked`` as well.
    """

    verified: bool
    files_checked: int
    total_entries: int
    genesis_hash: str
    file_results: tuple[ChainFileResult, ...]
    errors: tuple[dict[str, Any], ...]

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ChainVerification:
        return cls(
            verified=data["verified"],
            files_checked=data["filesChecked"],
            total_entries=data["totalEntries"],
            genesis_hash=data["genesisHash"],
            file_results=tuple(
                ChainFileResult(f["file"], f["entries"], f["valid"], f.get("lastHash"))
                for f in data["fileResults"]
            ),
            errors=tuple(data["errors"]),
        )
