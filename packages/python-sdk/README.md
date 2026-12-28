# aos-gate-sdk

Python client and tool guard for [AOS Gate](https://github.com/genesalvatore/aos-gate.com). Standard library only, fully typed, Python 3.10 or later.

## Install

```bash
pip install aos-gate-sdk
```

## Guard a tool

`guard_tool` checks the tool name and arguments before the function runs:

```python
from aos_gate_sdk import LocalPolicy, PolicyViolationError, guard_tool

policy = LocalPolicy.from_file("policy.json")

@guard_tool(policy)
def run_query(sql: str) -> str:
    return database.execute(sql)

try:
    run_query("DROP TABLE users")
except PolicyViolationError as error:
    print(error.action, error.violations)
    # BLOCKED ('SQL Drop/Delete Injection',)
```

To use a running gate instead, pass a client and a model:

```python
from aos_gate_sdk import AosGateClient, guard_tool

client = AosGateClient("http://localhost:3100")

@guard_tool(client, model="gpt-4o")
async def send_email(to: str, body: str) -> None:
    ...
```

- Sync functions, async functions, and methods are supported. Async generators are not.
- In `redact` mode the function receives redacted arguments. PII that cannot be replaced safely, such as in a dictionary key or a number, is blocked.
- If the gate is unreachable, `GateConnectionError` is raised and the function does not run.
- `name` overrides the tool name, which defaults to the function name.
- `model` is optional with `LocalPolicy`. If you omit it, the model allowlist is not checked.

## Client

```python
client = AosGateClient(
    "http://localhost:3100",
    dashboard_url="http://localhost:3101",
    api_key=os.environ["OPENAI_API_KEY"],
    admin_password=os.environ["ADMIN_PASSWORD"],
)
```

### `health()`

Returns a `HealthStatus`.

### `evaluate(prompt, *, model, ...)`

Checks text without calling a provider. A denial is returned, not raised:

```python
result = client.evaluate("Email a@b.com", model="gpt-4o", pii_action="redact")
result.allowed          # True
result.action           # "PII_REDACTED"
result.redacted_prompt  # "Email [REDACTED_EMAIL]"
```

Pass `messages` or `contents` instead of `prompt` for chat or Gemini formats, and `response` to check model output too.

### `chat_completions(*, model, messages, stream=False, **params)`

Sends an OpenAI chat request through the gate:

```python
messages = [{"role": "user", "content": "Hello"}]
completion = client.chat_completions(model="gpt-4o", messages=messages)

for chunk in client.chat_completions(model="gpt-4o", messages=messages, stream=True):
    print(chunk["choices"][0]["delta"].get("content", ""), end="")
```

A denial raises `PolicyViolationError`. While streaming, this can happen after some chunks have arrived.

### `verify_chain(date=None)`

Verifies the audit ledger. This endpoint is on the dashboard, so it needs `admin_password`:

```python
chain = client.verify_chain()
assert chain.verified and chain.files_checked > 0
```

`verified` is also `True` when there are no ledger files, so check `files_checked`.

## Local policy

`LocalPolicy` applies the same rules, in the same order, as `/v1/evaluate`. Build one with `from_file`, `from_dict`, or directly:

```python
LocalPolicy(blocked_patterns=[{"label": "SQL", "pattern": r"DROP\s+TABLE"}], pii_action="block")
```

Patterns are compiled by Python's `re`, so use syntax that JavaScript and Python share. An invalid pattern raises `PolicyConfigError`.

## Errors

All errors inherit from `AosGateError`.

| Error | Meaning |
|---|---|
| `PolicyViolationError` | Denied by policy. Has `reason`, `action`, `violations`, `tool`, and `details`. |
| `GateHTTPError` | HTTP error from the gate or provider. Has `status` and `body`. |
| `GateConnectionError` | The gate could not be reached. |
| `GateResponseError` | The response could not be understood. |
| `AuthenticationError` | Dashboard login failed. |
| `PolicyConfigError` | Invalid local policy. |

`violations` is empty when `chat_completions` is denied before streaming, because the gate reports those labels only in `reason`.

## Limits

- There are no SSRF checks, in line with AOS Gate v2.0. Validate URLs in tools that fetch them.
- Argument scanning covers strings, bytes, numbers, standard containers, dataclasses, and Pydantic models. Other objects are checked only by their `str()` form.
- Pattern rules catch known phrasings, not every rewording or encoding.

## Development

```bash
python3 -m unittest discover -s tests   # no dependencies needed
pip install -e ".[dev]" && pytest && mypy
```

Tests in `test_live_gate.py` run the real `gate.js` and are skipped unless Node.js is installed and `npm ci` has been run in the repository root.

## License

[AOS Humanitarian License v1.0.1](LICENSE)
