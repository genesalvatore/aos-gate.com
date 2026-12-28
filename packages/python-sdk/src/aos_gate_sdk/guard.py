"""Decorator that evaluates a tool call before the tool runs."""

from __future__ import annotations

import asyncio
import dataclasses
import functools
import inspect
import re
import unicodedata
from collections.abc import Callable, Mapping
from typing import Any, TypeVar, cast

from .client import AosGateClient
from .errors import PolicyViolationError
from .models import EvaluationResult
from .policy import LocalPolicy, describe_pii, redact_pii, scan_pii

F = TypeVar("F", bound=Callable[..., Any])

_INVISIBLE = re.compile("[\u00ad\u200b-\u200f\u202a-\u202e\u2060\ufeff]")


def _collect(node: Any, everything: list[str], values: list[str], seen: frozenset[int]) -> None:
    if node is None:
        return
    if isinstance(node, (str, int, float)):
        everything.append(str(node))
        values.append(str(node))
        return
    if isinstance(node, (bytes, bytearray)):
        _collect(bytes(node).decode("utf-8", "replace"), everything, values, seen)
        return
    if id(node) in seen:
        return
    seen = seen | {id(node)}
    if isinstance(node, Mapping):
        for key, value in node.items():
            everything.append(str(key))
            _collect(value, everything, values, seen)
    elif isinstance(node, (list, tuple, set, frozenset)):
        for item in node:
            _collect(item, everything, values, seen)
    elif dataclasses.is_dataclass(node) or hasattr(node, "model_dump"):
        # Dataclass and Pydantic model instances
        _collect(vars(node), everything, values, seen)
    else:
        # Opaque objects such as sessions are not expanded, to avoid sending their internals to the gate.
        _collect(str(node), everything, values, seen)


def _scan_text(name: str, arguments: Mapping[str, Any]) -> tuple[str, str]:
    """Return the full call text, and alternate views that catch split or Unicode-obfuscated intent."""
    everything, values = [name], [name]
    _collect(arguments, everything, values, frozenset())
    full, values_only = "\n".join(everything), "\n".join(values)
    normalized = (_INVISIBLE.sub("", unicodedata.normalize("NFKC", text)) for text in (full, values_only))
    alternates = [text for text in dict.fromkeys((values_only, *normalized)) if text != full]
    return full, "\n".join(alternates)


def _redact(node: Any) -> Any:
    if isinstance(node, str):
        return redact_pii(node)
    if type(node) is dict:
        return {key: _redact(value) for key, value in node.items()}
    if type(node) in (list, tuple, set, frozenset):
        return type(node)(_redact(item) for item in node)
    return node


def guard_tool(
    evaluator: AosGateClient | LocalPolicy,
    *,
    model: str | None = None,
    name: str | None = None,
) -> Callable[[F], F]:
    """Evaluate every call to the decorated function before its body runs.

    Works with sync functions, async functions, and methods. Gate calls made for async functions run
    in a worker thread. In ``redact`` mode the function receives redacted arguments. If evaluation
    itself fails, the error propagates and the function does not run.

    Args:
        evaluator: An ``AosGateClient`` or a ``LocalPolicy``.
        model: Model checked against the allowlist. Required with ``AosGateClient``.
        name: Tool name used in the evaluation. Defaults to the function name.

    Raises:
        PolicyViolationError: From the decorated function, when policy denies the call.
    """
    if not isinstance(evaluator, LocalPolicy) and not model:
        raise ValueError("guard_tool requires model when used with AosGateClient")

    def run_evaluation(prompt: str, alternates: str) -> EvaluationResult:
        # PII is removed from the alternates so that it is not counted twice.
        response = redact_pii(alternates) or None
        if isinstance(evaluator, LocalPolicy):
            return evaluator.evaluate(prompt, model=model, response=response)
        return evaluator.evaluate(prompt, model=cast(str, model), response=response)

    def decorate(function: F) -> F:
        if inspect.isasyncgenfunction(function):
            raise TypeError("guard_tool does not support async generator functions")
        tool = name or function.__name__
        signature = inspect.signature(function)
        first = next(iter(signature.parameters), None)

        def bind(args: tuple[Any, ...], kwargs: dict[str, Any]) -> tuple[inspect.BoundArguments, dict[str, Any]]:
            bound = signature.bind(*args, **kwargs)
            bound.apply_defaults()
            checked = {k: v for k, v in bound.arguments.items() if not (k == first and k in ("self", "cls"))}
            return bound, checked

        def enforce(result: EvaluationResult, bound: inspect.BoundArguments, checked: dict[str, Any]) -> None:
            def violation(action: str, reason: str) -> PolicyViolationError:
                return PolicyViolationError(
                    reason, action=action, violations=result.violations, tool=tool, details=result
                )

            if not result.allowed:
                raise violation(result.action, result.reason)
            if result.action == "PII_REDACTED":
                redacted = {key: _redact(value) for key, value in checked.items()}
                # Mapping keys, numbers, and custom objects cannot be redacted safely.
                residual = scan_pii(_scan_text(tool, redacted)[0])
                if residual:
                    raise violation("PII_BLOCKED", f"PII could not be redacted: {describe_pii(residual)}")
                bound.arguments.update(redacted)

        if inspect.iscoroutinefunction(function):

            @functools.wraps(function)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                bound, checked = bind(args, kwargs)
                text = _scan_text(tool, checked)
                if isinstance(evaluator, LocalPolicy):
                    result = run_evaluation(*text)
                else:
                    result = await asyncio.to_thread(run_evaluation, *text)
                enforce(result, bound, checked)
                return await function(*bound.args, **bound.kwargs)

            return cast(F, async_wrapper)

        @functools.wraps(function)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            bound, checked = bind(args, kwargs)
            enforce(run_evaluation(*_scan_text(tool, checked)), bound, checked)
            return function(*bound.args, **bound.kwargs)

        return cast(F, wrapper)

    return decorate
