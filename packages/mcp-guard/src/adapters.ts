import { PolicyViolationError, type Decision, type McpGuard } from './guard.ts';

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Evaluates any tool input. Non-object inputs are wrapped for evaluation and unwrapped afterwards. */
async function guardInput(guard: McpGuard, name: string, input: unknown): Promise<{ decision: Decision; input: unknown }> {
  if (isRecord(input)) {
    const decision = await guard.evaluate({ name, arguments: input });
    // Keep the original object unless it was redacted, because parsed inputs can hold non-JSON values.
    return { decision, input: decision.action === 'PII_REDACTED' ? decision.arguments : input };
  }
  const decision = await guard.evaluate({ name, arguments: { input } });
  return { decision, input: decision.action === 'PII_REDACTED' ? decision.arguments.input : input };
}

/** The parts of a LangChain tool this adapter relies on. */
export interface LangChainToolLike {
  name: string;
  invoke(input: any, config?: any): Promise<any>;
}

/**
 * Returns a guarded view of a LangChain tool. Denied calls throw `PolicyViolationError` before the
 * tool body runs. The original tool is not modified and stays unguarded.
 */
export function guardLangChainTool<T extends LangChainToolLike>(tool: T, guard: McpGuard): T {
  const guarded = Object.create(tool) as T & { _call?: unknown };
  const original = (tool as { _call?: unknown })._call;
  if (typeof original === 'function') {
    // LangChain routes invoke, call, batch, and stream through _call after schema validation.
    Object.defineProperty(guarded, '_call', {
      value: async function (this: unknown, input: unknown, ...rest: unknown[]) {
        const result = await guardInput(guard, tool.name, input);
        if (!result.decision.allowed) throw new PolicyViolationError(result.decision);
        return original.call(this, result.input, ...rest);
      },
    });
    return guarded;
  }
  Object.defineProperty(guarded, 'invoke', {
    value: async (input: unknown, ...rest: [config?: unknown]) => {
      const isToolCall = isRecord(input) && input.type === 'tool_call' && 'args' in input;
      const result = await guardInput(guard, tool.name, isToolCall ? input.args : input);
      if (!result.decision.allowed) throw new PolicyViolationError(result.decision);
      return tool.invoke(isToolCall ? { ...input, args: result.input } : result.input, ...rest);
    },
  });
  return guarded;
}

export interface LangChainGuardCallback {
  name: string;
  raiseError: true;
  awaitHandlers: true;
  handleToolStart(
    tool: unknown,
    input: string,
    runId: string,
    parentRunId?: string,
    tags?: string[],
    metadata?: Record<string, unknown>,
    runName?: string,
  ): Promise<void>;
}

/**
 * Creates a LangChain callback handler that blocks denied tool calls. Callbacks cannot rewrite tool
 * input, so a call that needs redaction is also blocked. Prefer `guardLangChainTool` for redaction.
 */
export function createLangChainGuardCallback(guard: McpGuard): LangChainGuardCallback {
  return {
    name: 'aos_gate_mcp_guard',
    raiseError: true,
    awaitHandlers: true,
    async handleToolStart(tool, input, _runId, _parentRunId, _tags, _metadata, runName) {
      const serialized = isRecord(tool) ? tool : {};
      const id = Array.isArray(serialized.id) ? serialized.id.at(-1) : undefined;
      const name = String(runName ?? serialized.name ?? id ?? 'unknown_tool');
      const { decision } = await guardInput(guard, name, parseJson(input));
      if (decision.action === 'PII_REDACTED') {
        throw new PolicyViolationError({
          ...decision,
          allowed: false,
          action: 'PII_BLOCKED',
          reason: `Callback cannot redact tool input. ${decision.reason}`,
        });
      }
      if (!decision.allowed) throw new PolicyViolationError(decision);
    },
  };
}

function parseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

/** The parts of an OpenAI Agents SDK function tool this adapter relies on. */
export interface OpenAIAgentsToolLike {
  type: 'function';
  name: string;
  invoke(runContext: any, input: string, details?: any): Promise<any>;
}

export interface OpenAIAgentsGuardOptions {
  /**
   * `throw` (default) rejects with `PolicyViolationError`, which ends the run.
   * `message` returns the denial to the model as the tool output so the run can continue.
   */
  onDeny?: 'throw' | 'message';
}

/** Returns a guarded copy of an OpenAI Agents SDK function tool. The original stays unguarded. */
export function guardOpenAIAgentsTool<T extends OpenAIAgentsToolLike>(
  tool: T,
  guard: McpGuard,
  options: OpenAIAgentsGuardOptions = {},
): T {
  return {
    ...tool,
    invoke: async (runContext: unknown, input: string, ...rest: [details?: unknown]) => {
      const parsed = parseJson(input);
      const result = await guardInput(guard, tool.name, parsed);
      if (!result.decision.allowed) {
        const error = new PolicyViolationError(result.decision);
        if (options.onDeny === 'message') return error.message;
        throw error;
      }
      const redacted = result.decision.action === 'PII_REDACTED';
      const next = !redacted ? input : parsed === input ? String(result.input) : JSON.stringify(result.input);
      return tool.invoke(runContext, next, ...rest);
    },
  };
}
