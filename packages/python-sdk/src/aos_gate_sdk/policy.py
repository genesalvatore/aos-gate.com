"""Local policy evaluation that mirrors ``POST /v1/evaluate`` without a network call."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from os import PathLike
from typing import Any

from .errors import PolicyConfigError
from .models import ALLOWED_ACTIONS, EvaluationResult, PiiAction, PiiFinding

# Kept identical to PII_PATTERNS in gate.js. re.ASCII matches JavaScript \d, \w, and \b semantics.
_PII_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = tuple(
    (name, re.compile(pattern, re.ASCII), token)
    for name, pattern, token in (
        ("SSN", r"\b\d{3}-\d{2}-\d{4}\b", "[REDACTED_SSN]"),
        ("Credit Card", r"\b(?:\d{4}[- ]?){3}\d{4}\b", "[REDACTED_CARD]"),
        ("Email", r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b", "[REDACTED_EMAIL]"),
        ("Phone (US)", r"\b(?:\+1[- ]?)?\(?\d{3}\)?[- ]?\d{3}[- ]?\d{4}\b", "[REDACTED_PHONE]"),
        ("AWS Access Key", r"\bAKIA[0-9A-Z]{16}\b", "[REDACTED_KEY]"),
        ("API Secret Key", r"\bsk-(?:ant-|proj-)?[a-zA-Z0-9_-]{20,}\b", "[REDACTED_KEY]"),
    )
)

_PII_ACTIONS: tuple[PiiAction, ...] = ("warn", "redact", "block")
_JS_FLAGS = {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL, "g": 0, "u": 0}


def scan_pii(text: str) -> tuple[PiiFinding, ...]:
    """Count PII matches by type."""
    counts = ((name, sum(1 for _ in pattern.finditer(text))) for name, pattern, _ in _PII_PATTERNS)
    return tuple(PiiFinding(name, count) for name, count in counts if count)


def redact_pii(text: str) -> str:
    """Replace PII matches with the same tokens AOS Gate uses."""
    for _, pattern, token in _PII_PATTERNS:
        text = pattern.sub(token, text)
    return text


def is_model_allowed(model: str, allowed_models: Sequence[str]) -> bool:
    """Case-insensitive glob match with the semantics of ``isModelAllowed`` in gate.js."""
    if not allowed_models or "*" in allowed_models:
        return True
    if not model:
        return False
    any_char = "[^\n\r\u2028\u2029]"
    for glob in allowed_models:
        source = re.escape(glob).replace(r"\*", f"{any_char}*").replace(r"\?", any_char)
        if glob == model or re.fullmatch(source, model, re.IGNORECASE):
            return True
    return False


def parse_pii_action(value: object) -> PiiAction:
    lowered = str(value).lower()
    for action in _PII_ACTIONS:
        if lowered == action:
            return action
    raise PolicyConfigError(f"Invalid piiAction {value!r}: expected warn, redact, or block")


def describe_pii(findings: Sequence[PiiFinding]) -> str:
    return ", ".join(f"{f.type} ({f.count})" for f in findings)


class LocalPolicy:
    """An in-process policy using the ``policy.json`` format.

    Patterns must be valid in both JavaScript and Python. An invalid pattern raises
    ``PolicyConfigError`` here, while the gate logs a warning and skips it.
    """

    def __init__(
        self,
        *,
        blocked_patterns: Sequence[Mapping[str, str]] = (),
        allowed_models: Sequence[str] = (),
        pii_action: PiiAction = "warn",
    ) -> None:
        self.pii_action: PiiAction = parse_pii_action(pii_action)
        self.allowed_models: tuple[str, ...] = tuple(allowed_models)
        self._blocked: list[tuple[str, re.Pattern[str]]] = []
        for entry in blocked_patterns:
            flags = 0
            try:
                pattern = entry["pattern"]
                for flag in entry.get("flags") or "gi":
                    flags |= _JS_FLAGS[flag]
                self._blocked.append((entry.get("label") or pattern, re.compile(pattern, flags)))
            except (KeyError, re.error) as exc:
                raise PolicyConfigError(f"Invalid blocked pattern {dict(entry)!r}: {exc}") from exc

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> LocalPolicy:
        """Build a policy from parsed ``policy.json`` content."""
        return cls(
            blocked_patterns=data.get("blockedPatterns") or (),
            allowed_models=data.get("allowedModels") or (),
            pii_action=parse_pii_action(data.get("piiAction") or "warn"),
        )

    @classmethod
    def from_file(cls, path: str | PathLike[str]) -> LocalPolicy:
        """Load a ``policy.json`` file."""
        try:
            with open(path, encoding="utf-8") as handle:
                data = json.load(handle)
        except ValueError as exc:
            raise PolicyConfigError(f"Could not parse {path}: {exc}") from exc
        if not isinstance(data, dict):
            raise PolicyConfigError(f"{path} must contain a JSON object")
        return cls.from_dict(data)

    def scan_blocked(self, text: str) -> tuple[str, ...]:
        """Return the label of every blocked pattern found in ``text``."""
        return tuple(label for label, pattern in self._blocked if pattern.search(text))

    def evaluate(
        self,
        prompt: str = "",
        *,
        model: str | None = None,
        response: str | None = None,
        pii_action: PiiAction | None = None,
    ) -> EvaluationResult:
        """Evaluate text with the gate's rule order. The model check is skipped when ``model`` is ``None``."""
        mode = self.pii_action if pii_action is None else parse_pii_action(pii_action)
        model_allowed = model is None or is_model_allowed(model, self.allowed_models)
        prompt_pii = scan_pii(prompt)
        response_pii = scan_pii(response) if response else ()
        prompt_blocked = self.scan_blocked(prompt)
        response_blocked = self.scan_blocked(response) if response else ()

        action, reason = "PASSED", ""
        findings = prompt_pii + response_pii
        if not model_allowed:
            action, reason = "BLOCKED", f'Model "{model}" not in allowlist'
        elif prompt_blocked:
            action, reason = "BLOCKED", f"Content policy violation: {', '.join(prompt_blocked)}"
        elif response_blocked:
            action = "INTENT_BLOCKED"
            reason = f"Tool/Intent policy violation: {', '.join(response_blocked)}"
        elif findings:
            action, prefix = {
                "block": ("PII_BLOCKED", "PII blocked by policy"),
                "redact": ("PII_REDACTED", "PII redacted"),
                "warn": ("PII_WARNING", "PII detected"),
            }[mode]
            reason = f"{prefix}: {describe_pii(findings)}"

        return EvaluationResult(
            allowed=action in ALLOWED_ACTIONS,
            action=action,
            reason=reason,
            model=model or "",
            model_allowed=model_allowed,
            pii_action=mode,
            prompt_pii=prompt_pii,
            response_pii=response_pii,
            prompt_blocked=prompt_blocked,
            response_blocked=response_blocked,
            redacted_prompt=redact_pii(prompt),
            redacted_response=redact_pii(response) if response else None,
        )
