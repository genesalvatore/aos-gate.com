# @aos-gate/mcp-guard

Deterministic policy checks for MCP tool calls. No runtime dependencies.

- **MCP interceptor**: checks each `tools/call` request for blocked patterns, SSRF targets, and PII, and answers denied calls with a JSON-RPC error.
- **Receipt verifier**: verifies Ed25519-signed decision receipts offline.
- **Adapters**: guard LangChain tools and OpenAI Agents SDK function tools.

Policies run locally, through a running [AOS Gate](https://github.com/genesalvatore/aos-gate.com), or both.

## Install

```bash
npm install @aos-gate/mcp-guard
```

Requires Node.js 22.18 or later. The package is ESM only.

## Quickstart

```ts
import { McpGuard } from '@aos-gate/mcp-guard';

const guard = new McpGuard();

const result = await guard.intercept({
  jsonrpc: '2.0',
  id: 1,
  method: 'tools/call',
  params: { name: 'query', arguments: { sql: 'DROP TABLE users' } },
});
```

The result says what to do with the message:

```ts
if (result.kind === 'forward') sendToServer(result.message); // may contain redacted arguments
if (result.kind === 'respond') sendToClient(result.response); // denied or malformed
// 'drop': a denied notification, which must not be answered
```

Always forward `result.message`, not the original. `guard.wrapHandler(handler)` does this routing for you.

The denied call above produces:

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "error": {
    "code": -32050,
    "message": "Tool call denied by policy",
    "data": {
      "tool": "query",
      "action": "BLOCKED",
      "reason": "Content policy violation: SQL Drop/Delete Injection",
      "violations": ["SQL Drop/Delete Injection"],
      "piiFindings": []
    }
  }
}
```

## Policy

The policy format extends the AOS Gate `policy.json`, so you can load that file directly:

```ts
const policy = JSON.parse(await readFile('policy.json', 'utf8'));
const guard = new McpGuard({
  policy: { ...policy, piiAction: 'redact', allowedTools: ['search_*'], ssrf: { allowHosts: ['redis'] } },
});
```

| Field | Default | Effect |
|---|---|---|
| `blockedPatterns` | `[]` | `{ label, pattern, flags }` regex rules. An invalid regex throws at construction. |
| `piiAction` | `warn` | `warn` allows, `redact` replaces PII in argument values, `block` denies. |
| `allowedTools`, `blockedTools` | `[]` | Tool name globs. `blockedTools` wins. |
| `allowedModels` | `[]` | Checked only when the guard has a `model`. |
| `ssrf` | `true` | `false` disables SSRF checks. `{ allowHosts }` exempts hosts. |

Without a `policy` or `gate` option, the guard uses `DEFAULT_BLOCKED_PATTERNS`, which matches the `policy.json` shipped with AOS Gate.

### Use a running AOS Gate

```ts
const guard = new McpGuard({
  model: 'gpt-4o',
  gate: { url: 'http://localhost:3100', timeoutMs: 2000 },
});
```

Local checks run first. Calls that pass are then sent to `POST /v1/evaluate`, and either side can deny. SSRF checks always run locally because AOS Gate v2.0 does not have them. `model` is required because the gate denies an empty model when it has an allowlist.

The guard fails closed. If the gate is unreachable, times out, or returns something unexpected, the call is denied with action `GUARD_ERROR`.

## LangChain

```ts
import { guardLangChainTool } from '@aos-gate/mcp-guard';

const safeTool = guardLangChainTool(searchTool, guard);
```

A denied call throws `PolicyViolationError` before the tool body runs. The original tool stays unguarded, so give only the guarded one to your agent.

To guard every tool in a run, use the callback handler:

```ts
await agent.invoke(input, { callbacks: [createLangChainGuardCallback(guard)] });
```

Callbacks cannot change tool input, so the handler also blocks calls that would need redaction.

## OpenAI Agents SDK

```ts
import { guardOpenAIAgentsTool } from '@aos-gate/mcp-guard';

const agent = new Agent({
  name: 'Assistant',
  tools: [guardOpenAIAgentsTool(searchTool, guard, { onDeny: 'message' })],
});
```

`onDeny: 'throw'` (default) ends the run with `PolicyViolationError`. `'message'` returns the denial to the model as tool output so the run can continue.

## Decision receipts

A receipt is a signed record of a policy decision:

```json
{
  "type": "aos-gate.decision-receipt",
  "version": 1,
  "alg": "Ed25519",
  "keyId": "prod-1",
  "payload": {
    "allowed": true,
    "action": "PASSED",
    "reason": "",
    "model": "gpt-4o",
    "timestamp": "2026-01-31T12:00:00.000Z",
    "previousHash": "<64 hex characters>",
    "chainHash": "<64 hex characters>",
    "requestHash": "<optional, 64 hex characters>"
  },
  "signature": "<base64url>"
}
```

The signature covers the [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) canonical JSON of every field except `signature`.

> AOS Gate v2.0 does not issue receipts. This package defines the format. To issue them, sign `/v1/evaluate` responses with `signReceipt` in a service that holds the private key.

```ts
import { hashRequest, verifyReceipt } from '@aos-gate/mcp-guard';

const result = verifyReceipt(receipt, {
  publicKey: process.env.AOS_PUBLIC_KEY!,
  expectedRequestHash: hashRequest(request),
  maxAgeMs: 60_000,
});
if (!result.valid) throw new Error(`${result.code}: ${result.message}`);
```

`publicKey` accepts a `KeyObject`, PEM, JWK (object or JSON), or the 32 raw bytes as a `Uint8Array`, hex, base64, or base64url. Private keys and other key types throw.

Failure codes: `MALFORMED_RECEIPT`, `SIGNATURE_INVALID`, `CHAIN_HASH_MISMATCH`, `KEY_ID_MISMATCH`, `REQUEST_HASH_MISMATCH`, `EXPIRED`, `NOT_YET_VALID`.

A valid receipt can be replayed. Use `expectedRequestHash` and `maxAgeMs` to limit that.

## API

| Export | Purpose |
|---|---|
| `new McpGuard({ policy?, gate?, model? })` | Create a guard. |
| `guard.evaluate({ name, arguments })` | Return a `Decision`. Denials are returned, not thrown. |
| `guard.intercept(message)` | Return `forward`, `respond`, or `drop` for a parsed JSON-RPC message. |
| `guard.wrapHandler(handler)` | Wrap a message handler. |
| `guardLangChainTool`, `createLangChainGuardCallback` | LangChain adapters. |
| `guardOpenAIAgentsTool` | OpenAI Agents SDK adapter. |
| `verifyReceipt`, `signReceipt`, `parsePublicKey` | Receipts. |
| `canonicalJson`, `hashRequest`, `computeChainHash` | Hashing helpers. |
| `scanSsrf`, `scanPii`, `redactPii` | Individual checks. |
| `PolicyViolationError`, `JSON_RPC_ERRORS`, `DEFAULT_BLOCKED_PATTERNS` | Error type and constants. |

`Decision.action` is one of the AOS Gate actions (`PASSED`, `BLOCKED`, `INTENT_BLOCKED`, `PII_BLOCKED`, `PII_REDACTED`, `PII_WARNING`) or `TOOL_BLOCKED`, `SSRF_BLOCKED`, or `GUARD_ERROR`.

## Limits

- SSRF checks are syntactic and do no DNS lookups. A public hostname that resolves to a private address is not caught, so also restrict egress at the network layer.
- Pattern rules catch known phrasings, not every rewording or encoding. Prefer `allowedTools` when you can list the tools you need.
- Only the tool name and `arguments` of client requests are checked. `_meta` and tool results are not.
- JSON-RPC batches are refused. MCP removed them in its 2025-06-18 revision.

## Development

```bash
npm ci
npm run typecheck
npm test
npm run build
```

## License

[AOS Humanitarian License v1.0.1](LICENSE)
