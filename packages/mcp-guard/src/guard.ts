import {
  compilePolicy,
  DEFAULT_BLOCKED_PATTERNS,
  matchesGlob,
  redactPii,
  scanBlocked,
  scanPii,
  type CompiledPolicy,
  type GuardPolicy,
  type PiiFinding,
} from './policy.ts';
import { scanSsrf } from './ssrf.ts';

export type DecisionAction =
  // Actions shared with AOS Gate
  | 'PASSED'
  | 'BLOCKED'
  | 'INTENT_BLOCKED'
  | 'PII_BLOCKED'
  | 'PII_REDACTED'
  | 'PII_WARNING'
  // Actions specific to this package
  | 'TOOL_BLOCKED'
  | 'SSRF_BLOCKED'
  | 'GUARD_ERROR';

export interface ToolCall {
  name: string;
  arguments?: Record<string, unknown>;
}

/** Response body of AOS Gate `POST /v1/evaluate`. */
export interface GateEvaluation {
  allowed: boolean;
  action: string;
  reason: string;
  model: string;
  modelAllowed: boolean;
  piiAction: string;
  piiFindings: { prompt: PiiFinding[]; response: PiiFinding[] };
  blockedContent: { prompt: string[]; response: string[] };
  redactedPrompt: string;
  redactedResponse?: string;
  previousHash: string;
  chainHash: string;
  timestamp: string;
  gateVersion: string;
}

export interface Decision {
  allowed: boolean;
  action: DecisionAction;
  reason: string;
  tool: string;
  /** Labels of the rules that caused a denial. */
  violations: string[];
  piiFindings: PiiFinding[];
  /** Arguments that are safe to forward. Redacted when `action` is `PII_REDACTED`. */
  arguments: Record<string, unknown>;
  /** Which evaluator made the final decision. */
  source: 'local' | 'gate';
  /** Raw gate response, present when the gate was consulted successfully. */
  gate?: GateEvaluation;
}

export interface GateOptions {
  /** Proxy base URL, for example `http://localhost:3100`. */
  url: string;
  timeoutMs?: number;
  fetch?: typeof fetch;
}

export interface McpGuardOptions {
  /** Local policy. Defaults to the AOS Gate default blocked patterns when `gate` is not set. */
  policy?: GuardPolicy;
  /** Also evaluate every call that passes local checks with AOS Gate `/v1/evaluate`. */
  gate?: GateOptions;
  /** Model to check against `allowedModels`. Required with `gate`, which rejects an empty model. */
  model?: string;
}

export type JsonRpcId = string | number | null;

export interface JsonRpcErrorResponse {
  jsonrpc: '2.0';
  id: JsonRpcId;
  error: { code: number; message: string; data?: Record<string, unknown> };
}

export type InterceptResult =
  /** Send `message` to the MCP server. Never forward the original, which may be unredacted. */
  | { kind: 'forward'; message: unknown; decision?: Decision }
  /** Return `response` to the MCP client. */
  | { kind: 'respond'; response: JsonRpcErrorResponse; decision?: Decision }
  /** A denied notification. JSON-RPC forbids replying to it, so discard it. */
  | { kind: 'drop'; decision?: Decision };

/** JSON-RPC error codes. `POLICY_DENIED` is in the implementation-defined server error range. */
export const JSON_RPC_ERRORS = {
  INVALID_REQUEST: -32600,
  INVALID_PARAMS: -32602,
  POLICY_DENIED: -32050,
} as const;

export class PolicyViolationError extends Error {
  readonly decision: Decision;
  constructor(decision: Decision) {
    super(`Tool "${decision.tool}" denied by policy: ${decision.reason}`);
    this.name = 'PolicyViolationError';
    this.decision = decision;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

const INVISIBLE = /[\u00ad\u200b-\u200f\u202a-\u202e\u2060\ufeff]/g;
const normalize = (text: string) => text.normalize('NFKC').replace(INVISIBLE, '');

interface ScanText {
  /** Tool name, keys, and values, separated by newlines. */
  full: string;
  /** Alternate views: values only, which catches intent split across fields, and Unicode-normalized text. */
  alternates: string;
  strings: string[];
}

function buildScanText(call: Required<ToolCall>): ScanText {
  const all: string[] = [call.name];
  const values: string[] = [call.name];
  const visit = (node: unknown): void => {
    if (Array.isArray(node)) node.forEach(visit);
    else if (isRecord(node)) {
      for (const [key, value] of Object.entries(node)) {
        all.push(key);
        visit(value);
      }
    } else if (node !== null && node !== undefined) {
      all.push(String(node));
      values.push(String(node));
    }
  };
  visit(call.arguments);
  const full = all.join('\n');
  const valuesOnly = values.join('\n');
  const alternates = new Set([valuesOnly, normalize(full), normalize(valuesOnly)]);
  alternates.delete(full);
  return { full, alternates: [...alternates].join('\n'), strings: all };
}

function redactValue(node: unknown): unknown {
  if (typeof node === 'string') return redactPii(node);
  if (typeof node === 'number') {
    const text = String(node);
    const redacted = redactPii(text);
    return redacted === text ? node : redacted;
  }
  if (Array.isArray(node)) return node.map(redactValue);
  if (isRecord(node)) return Object.fromEntries(Object.entries(node).map(([k, v]) => [k, redactValue(v)]));
  return node;
}

const describePii = (findings: PiiFinding[]) => findings.map((f) => `${f.type} (${f.count})`).join(', ');

function deny(
  call: Required<ToolCall>,
  action: DecisionAction,
  reason: string,
  extra: Partial<Decision> = {},
): Decision {
  return {
    allowed: false,
    action,
    reason,
    tool: call.name,
    violations: [],
    piiFindings: [],
    arguments: call.arguments,
    source: 'local',
    ...extra,
  };
}

/** Redacts argument values. PII in an argument key or the tool name cannot be redacted safely, so it is denied. */
function redactOrDeny(call: Required<ToolCall>, piiFindings: PiiFinding[], extra: Partial<Decision> = {}): Decision {
  const redacted = redactValue(call.arguments) as Record<string, unknown>;
  const residual = scanPii(buildScanText({ name: call.name, arguments: redacted }).full);
  if (residual.length > 0) {
    return deny(call, 'PII_BLOCKED', `PII could not be redacted: ${describePii(residual)}`, {
      piiFindings,
      ...extra,
    });
  }
  return {
    allowed: true,
    action: 'PII_REDACTED',
    reason: `PII redacted: ${describePii(piiFindings)}`,
    tool: call.name,
    violations: [],
    piiFindings,
    arguments: redacted,
    source: 'local',
    ...extra,
  };
}

function evaluateLocally(policy: CompiledPolicy, call: Required<ToolCall>, model: string | undefined): Decision {
  const { name } = call;
  if (matchesGlob(name, policy.blockedTools)) {
    return deny(call, 'TOOL_BLOCKED', `Tool "${name}" is blocked`);
  }
  if (policy.allowedTools.length > 0 && !matchesGlob(name, policy.allowedTools)) {
    return deny(call, 'TOOL_BLOCKED', `Tool "${name}" not in allowlist`);
  }
  if (model !== undefined && policy.allowedModels.length > 0 && !matchesGlob(model, policy.allowedModels)) {
    return deny(call, 'BLOCKED', `Model "${model}" not in allowlist`);
  }

  const text = buildScanText(call);
  const violations = [
    ...new Set([...scanBlocked(text.full, policy), ...scanBlocked(text.alternates, policy)]),
  ];
  if (violations.length > 0) {
    return deny(call, 'BLOCKED', `Content policy violation: ${violations.join(', ')}`, { violations });
  }

  const { ssrfAllowHosts } = policy;
  if (ssrfAllowHosts) {
    const targets = [...new Set(text.strings.flatMap((s) => scanSsrf(s, ssrfAllowHosts)))];
    if (targets.length > 0) {
      return deny(call, 'SSRF_BLOCKED', `SSRF policy violation: ${targets.join(', ')}`, { violations: targets });
    }
  }

  const piiFindings = scanPii(text.full);
  if (piiFindings.length > 0) {
    if (policy.piiAction === 'block') {
      return deny(call, 'PII_BLOCKED', `PII blocked by policy: ${describePii(piiFindings)}`, { piiFindings });
    }
    if (policy.piiAction === 'redact') return redactOrDeny(call, piiFindings);
  }
  return {
    allowed: true,
    action: piiFindings.length > 0 ? 'PII_WARNING' : 'PASSED',
    reason: piiFindings.length > 0 ? `PII detected: ${describePii(piiFindings)}` : '',
    tool: name,
    violations: [],
    piiFindings,
    arguments: call.arguments,
    source: 'local',
  };
}

const GATE_ACTIONS: ReadonlySet<string> = new Set([
  'PASSED',
  'BLOCKED',
  'INTENT_BLOCKED',
  'PII_BLOCKED',
  'PII_REDACTED',
  'PII_WARNING',
]);
const GATE_ALLOWED: ReadonlySet<string> = new Set(['PASSED', 'PII_REDACTED', 'PII_WARNING']);

function parseGateEvaluation(body: unknown): GateEvaluation {
  if (
    !isRecord(body) ||
    typeof body.action !== 'string' ||
    !GATE_ACTIONS.has(body.action) ||
    body.allowed !== GATE_ALLOWED.has(body.action) ||
    typeof body.reason !== 'string' ||
    !isRecord(body.piiFindings) ||
    !Array.isArray(body.piiFindings.prompt) ||
    !isRecord(body.blockedContent) ||
    !Array.isArray(body.blockedContent.prompt) ||
    !Array.isArray(body.blockedContent.response)
  ) {
    throw new Error('unexpected response body');
  }
  return body as unknown as GateEvaluation;
}

/**
 * Evaluates MCP tool calls against a local policy and, optionally, a running AOS Gate.
 * Fails closed: if evaluation errors or the gate is unreachable, the call is denied.
 */
export class McpGuard {
  readonly #policy: CompiledPolicy;
  readonly #gate: GateOptions | undefined;
  readonly #evaluateUrl: string;
  readonly #model: string | undefined;

  constructor(options: McpGuardOptions = {}) {
    const { policy, gate, model } = options;
    if (gate && !model) throw new TypeError('McpGuard requires "model" when "gate" is configured');
    this.#policy = compilePolicy(policy ?? (gate ? {} : { blockedPatterns: [...DEFAULT_BLOCKED_PATTERNS] }));
    this.#gate = gate;
    this.#evaluateUrl = gate ? new URL(`${gate.url.replace(/\/+$/, '')}/v1/evaluate`).href : '';
    this.#model = model;
  }

  /** Decides whether a tool call may run. Policy outcomes and evaluation errors are returned, never thrown. */
  async evaluate(call: ToolCall): Promise<Decision> {
    let snapshot: Required<ToolCall> = { name: String(call.name), arguments: {} };
    try {
      // A JSON snapshot means the value checked is exactly the value forwarded.
      const args: unknown = JSON.parse(JSON.stringify(call.arguments ?? {}));
      if (!isRecord(args)) throw new TypeError('arguments must be an object');
      snapshot = { name: snapshot.name, arguments: args };
      const local = evaluateLocally(this.#policy, snapshot, this.#model);
      return local.allowed && this.#gate ? await this.#evaluateRemotely(this.#gate, local) : local;
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      return deny(snapshot, 'GUARD_ERROR', `Evaluation failed: ${detail}`);
    }
  }

  async #evaluateRemotely(options: GateOptions, local: Decision): Promise<Decision> {
    const call = { name: local.tool, arguments: local.arguments };
    const text = buildScanText(call);
    let gate: GateEvaluation;
    try {
      const response = await (options.fetch ?? fetch)(this.#evaluateUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        // Alternate views go in `response` with PII removed so the gate does not count PII twice.
        body: JSON.stringify({ model: this.#model, prompt: text.full, response: redactPii(text.alternates) }),
        redirect: 'error',
        signal: AbortSignal.timeout(options.timeoutMs ?? 5000),
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      gate = parseGateEvaluation(await response.json());
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      return deny(call, 'GUARD_ERROR', `AOS Gate evaluation failed: ${detail}`, { source: 'gate' });
    }

    const piiFindings = gate.piiFindings.prompt;
    if (!gate.allowed) {
      const violations = [...new Set([...gate.blockedContent.prompt, ...gate.blockedContent.response])];
      return deny(call, gate.action as DecisionAction, gate.reason, {
        violations,
        piiFindings,
        source: 'gate',
        gate,
      });
    }
    if (gate.action === 'PII_REDACTED') return redactOrDeny(call, piiFindings, { source: 'gate', gate });
    // Keep a local PII_REDACTED result, since the gate only saw the redacted text.
    if (gate.action === 'PASSED') return { ...local, source: 'gate', gate };
    return { ...local, action: 'PII_WARNING', reason: gate.reason, piiFindings, source: 'gate', gate };
  }

  /** Inspects one parsed JSON-RPC message travelling from an MCP client to a server. */
  async intercept(message: unknown): Promise<InterceptResult> {
    // MCP removed batching in 2025-06-18. Refusing batches prevents smuggling calls inside one.
    if (Array.isArray(message)) return invalid(null, 'JSON-RPC batches are not supported');
    if (!isRecord(message) || message.jsonrpc !== '2.0') return invalid(null, 'Invalid JSON-RPC 2.0 message');
    if (message.method !== 'tools/call') return { kind: 'forward', message };

    const isNotification = !Object.hasOwn(message, 'id');
    const id = message.id;
    if (!isNotification && typeof id !== 'string' && typeof id !== 'number') {
      return invalid(null, 'Request id must be a string or number');
    }
    const requestId = id as string | number;

    const { params } = message;
    if (
      !isRecord(params) ||
      typeof params.name !== 'string' ||
      params.name === '' ||
      (params.arguments !== undefined && !isRecord(params.arguments))
    ) {
      if (isNotification) return { kind: 'drop' };
      return invalid(
        requestId,
        'tools/call requires a string "name" and optional object "arguments"',
        JSON_RPC_ERRORS.INVALID_PARAMS,
      );
    }

    const call: ToolCall = { name: params.name };
    if (params.arguments !== undefined) call.arguments = params.arguments;
    const decision = await this.evaluate(call);
    if (decision.allowed) {
      const forwarded: Record<string, unknown> = { ...params, name: decision.tool };
      if (params.arguments !== undefined) forwarded.arguments = decision.arguments;
      return { kind: 'forward', message: { ...message, params: forwarded }, decision };
    }
    if (isNotification) return { kind: 'drop', decision };
    return {
      kind: 'respond',
      decision,
      response: {
        jsonrpc: '2.0',
        id: requestId,
        error: {
          code: JSON_RPC_ERRORS.POLICY_DENIED,
          message: 'Tool call denied by policy',
          data: {
            tool: decision.tool,
            action: decision.action,
            reason: decision.reason,
            violations: decision.violations,
            piiFindings: decision.piiFindings,
          },
        },
      },
    };
  }

  /** Wraps a JSON-RPC message handler so denied calls never reach it. Resolves to `undefined` when dropped. */
  wrapHandler<R>(
    handler: (message: unknown) => R | Promise<R>,
  ): (message: unknown) => Promise<R | JsonRpcErrorResponse | undefined> {
    return async (message) => {
      const result = await this.intercept(message);
      if (result.kind === 'forward') return handler(result.message);
      return result.kind === 'respond' ? result.response : undefined;
    };
  }
}

function invalid(
  id: JsonRpcId,
  message: string,
  code: number = JSON_RPC_ERRORS.INVALID_REQUEST,
): InterceptResult {
  return { kind: 'respond', response: { jsonrpc: '2.0', id, error: { code, message } } };
}
