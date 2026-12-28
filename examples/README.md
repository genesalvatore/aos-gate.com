# AOS Gate examples

Four integrations that run offline. They need no API keys: a scripted mock replaces the model, and tools only pretend to act.

| Example | Shows |
|---|---|
| [`mcp-stdio`](mcp-stdio) | A stdio proxy that guards any MCP server using `packages/mcp-guard` |
| [`langchain`](langchain) | LangChain tools and callbacks, with model calls sent through the gate |
| [`openai-agents-sdk`](openai-agents-sdk) | An input guardrail, a model provider behind the gate, and guarded tools |
| [`fastapi-python`](fastapi-python) | FastAPI routes guarded by `packages/python-sdk` |

## Setup

You need Node.js 22.18 or later, and Python 3.10 or later for the FastAPI example. Run every command from the repository root.

```bash
npm ci
```

The JavaScript examples import `packages/mcp-guard/src` directly, so there is no build step. In your own project, import `@aos-gate/mcp-guard` instead.

## Run

```bash
node examples/mcp-stdio/client.mjs
node examples/langchain/index.mjs
node examples/openai-agents-sdk/index.mjs
python3 examples/fastapi-python/app.py
```

Each one prints its scenarios with the decision made and exits with a nonzero code if any result is unexpected.

### Smoke tests

Add `--smoke` to any command to get the results as JSON on the last line of output. To run all the tests:

```bash
npm run test:examples
python3 -m unittest discover -s examples/fastapi-python -v
```

### Use the real SDKs

By default, small stand-ins replace LangChain, the OpenAI Agents SDK, and FastAPI. The scenarios are the same with the real packages, and still run offline:

```bash
npm --prefix examples/langchain ci
node examples/langchain/index.mjs --sdk

npm --prefix examples/openai-agents-sdk ci
node examples/openai-agents-sdk/index.mjs --sdk

python3 -m pip install -r examples/fastapi-python/requirements.txt
python3 examples/fastapi-python/app.py
```

The FastAPI example uses FastAPI automatically when it is installed.

## mcp-stdio

`client.mjs` starts `guard-proxy.mjs`, which starts `server.mjs`. The proxy checks each `tools/call`, answers denied calls itself, and forwards the rest with PII redacted.

To guard your own server, put the proxy in front of its command in your MCP client configuration:

```json
{
  "mcpServers": {
    "guarded": {
      "command": "node",
      "args": ["/path/to/aos-gate.com/examples/mcp-stdio/guard-proxy.mjs", "your-server-command", "--its-args"]
    }
  }
}
```

Set `AOS_GATE_URL` to also check calls with a running gate. If that gate is unreachable, calls are denied. Tool results are not checked.

## langchain

The example starts the real `gate.js` in its own process, in front of the mock model. Prompts and model replies are checked by the gate, and tool arguments by `guardLangChainTool`. `createLangChainGuardCallback` covers tools that you cannot wrap, but it blocks calls that need redaction because callbacks cannot change tool input.

To use a real model, start the gate with `npm start` and point LangChain at it:

```js
const model = new ChatOpenAI({ model: 'gpt-4o-mini', configuration: { baseURL: 'http://localhost:3100/v1' } });
```

LangChain prints an `Error in handler` line when the callback blocks a call. This is expected.

## openai-agents-sdk

The example runs the gate with `piiAction: "redact"`, so the model only sees redacted text. A second agent uses the guardrail in `block` mode, which rejects input that contains PII.

Two settings matter in your own code:

- `runInParallel: false` makes the guardrail finish before the first model call.
- `tracingDisabled: true` stops the SDK from sending traces to OpenAI, which would bypass the gate.

`useResponses: false` is also required, because the gate proxies chat completions and not the Responses API.

## fastapi-python

`service.py` holds the guarded logic. `fastapi_app.py` and `minimal_asgi.py` expose it over the same two routes, `POST /chat` and `POST /tools/query`. To serve it after installing the requirements:

```bash
python3 -m uvicorn --app-dir examples/fastapi-python app:app
curl -X POST localhost:8000/tools/query -H 'Content-Type: application/json' -d '{"sql": "DROP TABLE users"}'
```

Policy denials return 403. By default the policy is evaluated in-process from `policy.json`. Set `AOS_GATE_URL` to use a running gate instead. If it is unreachable, requests return 503 and nothing runs. In that mode, tool calls follow the gate's own `piiAction`.
