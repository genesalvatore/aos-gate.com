"""HTTP client for a running AOS Gate, built on the standard library."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterator, Mapping, Sequence
from http.client import HTTPException, HTTPResponse
from typing import Any, Literal, TypeVar, overload

from .errors import (
    AuthenticationError,
    GateConnectionError,
    GateHTTPError,
    GateResponseError,
    PolicyViolationError,
)
from .models import ChainVerification, EvaluationResult, HealthStatus, PiiAction

T = TypeVar("T")
Message = Mapping[str, Any]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Surface redirects as errors so credentials are never re-sent to another location."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def _base_url(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ValueError(f"Expected an http or https URL, got {url!r}")
    return url.rstrip("/")


class AosGateClient:
    """Client for the AOS Gate proxy (port 3100) and dashboard (port 3101).

    Args:
        base_url: Proxy base URL.
        dashboard_url: Dashboard base URL, used only by ``verify_chain``.
        api_key: Upstream provider key, sent as a bearer token by ``chat_completions``.
        admin_password: Dashboard password, used only by ``verify_chain``.
        timeout: Socket timeout in seconds.
    """

    def __init__(
        self,
        base_url: str = "http://localhost:3100",
        *,
        dashboard_url: str = "http://localhost:3101",
        api_key: str | None = None,
        admin_password: str | None = None,
        timeout: float = 30.0,
    ) -> None:
        self.base_url = _base_url(base_url)
        self.dashboard_url = _base_url(dashboard_url)
        self.timeout = timeout
        self._api_key = api_key
        self._admin_password = admin_password
        self._session_cookie: str | None = None
        self._opener = urllib.request.build_opener(_NoRedirect)

    def health(self) -> HealthStatus:
        """Call ``GET /health``."""
        return _parse(HealthStatus.from_dict, self._json("GET", f"{self.base_url}/health"))

    def evaluate(
        self,
        prompt: str | None = None,
        *,
        model: str,
        messages: Sequence[Message] | None = None,
        contents: Sequence[Message] | None = None,
        response: str | None = None,
        pii_action: PiiAction | None = None,
    ) -> EvaluationResult:
        """Call ``POST /v1/evaluate``. A denial is returned, not raised.

        Provide exactly one of ``prompt``, ``messages`` (OpenAI or Anthropic), or ``contents`` (Gemini).
        ``pii_action`` overrides the gate's configured mode for this call.
        """
        if sum(value is not None for value in (prompt, messages, contents)) != 1:
            raise ValueError("Provide exactly one of prompt, messages, or contents")
        body = {
            "model": model,
            "prompt": prompt,
            "messages": messages,
            "contents": contents,
            "response": response,
            "piiAction": pii_action,
        }
        payload = {key: value for key, value in body.items() if value is not None}
        return _parse(EvaluationResult.from_dict, self._json("POST", f"{self.base_url}/v1/evaluate", payload))

    @overload
    def chat_completions(
        self, *, model: str, messages: Sequence[Message], stream: Literal[False] = False, **params: Any
    ) -> dict[str, Any]: ...

    @overload
    def chat_completions(
        self, *, model: str, messages: Sequence[Message], stream: Literal[True], **params: Any
    ) -> Iterator[dict[str, Any]]: ...

    def chat_completions(
        self, *, model: str, messages: Sequence[Message], stream: bool = False, **params: Any
    ) -> dict[str, Any] | Iterator[dict[str, Any]]:
        """Call ``POST /v1/chat/completions``.

        Returns the completion, or an iterator of chunks when ``stream`` is true. Extra keyword
        arguments are sent as request fields.

        Raises:
            PolicyViolationError: The gate denied the request or response. For streams this can
                also be raised during iteration, after some chunks were delivered.
        """
        payload = {**params, "model": model, "messages": messages}
        headers = {"Authorization": f"Bearer {self._api_key}"} if self._api_key else {}
        url = f"{self.base_url}/v1/chat/completions"
        if not stream:
            return self._json("POST", url, payload, headers)
        payload["stream"] = True
        # Open now so that a pre-flight denial is raised here and not on first iteration.
        return _iter_sse(self._open("POST", url, payload, headers))

    def verify_chain(self, date: str | None = None) -> ChainVerification:
        """Call ``GET /api/verify-chain`` on the dashboard, logging in when needed.

        Args:
            date: Restrict the check to one ``YYYY-MM-DD`` ledger file.
        """
        query = f"?{urllib.parse.urlencode({'date': date})}" if date else ""
        url = f"{self.dashboard_url}/api/verify-chain{query}"
        had_session = self._session_cookie is not None
        if not had_session:
            self._login()
        try:
            data = self._json("GET", url, headers={"Cookie": self._session_cookie or ""})
        except GateHTTPError as exc:
            # The dashboard redirects unauthenticated requests to its login page.
            if exc.status != 302:
                raise
            if not had_session:
                raise AuthenticationError("Dashboard rejected a new session") from exc
            self._login()
            data = self._json("GET", url, headers={"Cookie": self._session_cookie or ""})
        return _parse(ChainVerification.from_dict, data)

    def _login(self) -> None:
        self._session_cookie = None
        if not self._admin_password:
            raise AuthenticationError("verify_chain requires admin_password")
        request = urllib.request.Request(
            f"{self.dashboard_url}/login",
            data=urllib.parse.urlencode({"password": self._admin_password}).encode(),
            method="POST",
        )
        cookies: list[str] = []
        try:
            with self._send(request):
                pass
        except urllib.error.HTTPError as exc:
            # Success and failure are both redirects. Only success sets a cookie.
            cookies = exc.headers.get_all("Set-Cookie") or []
            exc.close()
        for cookie in cookies:
            pair = cookie.split(";", 1)[0].strip()
            if pair.startswith("aos_gate_session=") and pair != "aos_gate_session=":
                self._session_cookie = pair
                return
        raise AuthenticationError("Dashboard login failed: wrong password, or ADMIN_PASSWORD is not set on the gate")

    def _send(self, request: urllib.request.Request) -> HTTPResponse:
        try:
            response: HTTPResponse = self._opener.open(request, timeout=self.timeout)
            return response
        except urllib.error.HTTPError:
            raise
        except (OSError, HTTPException) as exc:
            raise GateConnectionError(f"Could not reach {request.full_url}: {exc}") from exc

    def _open(
        self,
        method: str,
        url: str,
        payload: Mapping[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> HTTPResponse:
        request = urllib.request.Request(url, method=method, headers=dict(headers or {}))
        if payload is not None:
            request.data = json.dumps(payload, allow_nan=False).encode()
            request.add_header("Content-Type", "application/json")
        try:
            return self._send(request)
        except urllib.error.HTTPError as exc:
            with exc:
                raw = _read(exc)
            try:
                body = json.loads(raw)
            except ValueError:
                body = raw.decode("utf-8", "replace")
            # Only the gate adds a "gate" object. An upstream 403 passes through without one.
            if exc.code == 403 and isinstance(body, dict) and isinstance(body.get("gate"), dict):
                entry = body["gate"]
                raise PolicyViolationError(
                    str(entry.get("reason") or body.get("error")),
                    action=str(entry.get("action")),
                    details=body,
                ) from None
            raise GateHTTPError(exc.code, body) from None

    def _json(
        self,
        method: str,
        url: str,
        payload: Mapping[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        with self._open(method, url, payload, headers) as response:
            raw = _read(response)
        try:
            data = json.loads(raw)
        except ValueError as exc:
            raise GateResponseError(f"Expected JSON from {url}") from exc
        if not isinstance(data, dict):
            raise GateResponseError(f"Expected a JSON object from {url}")
        return data


def _read(response: HTTPResponse | urllib.error.HTTPError) -> bytes:
    try:
        return response.read()
    except (OSError, HTTPException) as exc:
        raise GateConnectionError(f"Connection failed while reading the response: {exc}") from exc


def _parse(parser: Callable[[Mapping[str, Any]], T], data: Mapping[str, Any]) -> T:
    try:
        return parser(data)
    except (KeyError, TypeError, ValueError) as exc:
        raise GateResponseError(f"Unexpected response from the gate: {exc!r}") from exc


def _iter_sse(response: HTTPResponse) -> Iterator[dict[str, Any]]:
    event = ""
    data: list[str] = []
    with response:
        try:
            for raw in response:
                line = raw.decode("utf-8", "replace").rstrip("\r\n")
                if line.startswith("event:"):
                    event = line[6:].strip()
                elif line.startswith("data:"):
                    data.append(line[5:].removeprefix(" "))
                elif not line and data:
                    text = "\n".join(data)
                    if text == "[DONE]":
                        return
                    yield _parse_sse(event, text)
                    event, data = "", []
        except (OSError, HTTPException) as exc:
            raise GateConnectionError(f"Stream interrupted: {exc}") from exc


def _parse_sse(event: str, text: str) -> dict[str, Any]:
    try:
        chunk = json.loads(text)
    except ValueError as exc:
        raise GateResponseError(f"Invalid JSON in stream: {text[:200]}") from exc
    if not isinstance(chunk, dict):
        raise GateResponseError("Expected a JSON object in stream")
    if event == "error" and isinstance(chunk.get("violations"), list):
        violations = tuple(str(label) for label in chunk["violations"])
        raise PolicyViolationError(
            f"{chunk.get('error')}: {', '.join(violations)}",
            action="INTENT_BLOCKED",
            violations=violations,
            details=chunk,
        )
    return chunk
