import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  createLangChainGuardCallback, guardLangChainTool, guardOpenAIAgentsTool, McpGuard, PolicyViolationError,
} from '../src/index.ts';

const guard = new McpGuard();
const redacting = new McpGuard({ policy: { piiAction: 'redact' } });

class FakeStructuredTool {
  name = 'fake';
  seen: unknown[] = [];
  async invoke(input: any): Promise<unknown> {
    return this._call(input?.type === 'tool_call' ? input.args : input);
  }
  async _call(input: unknown): Promise<unknown> {
    this.seen.push(input);
    return 'ran';
  }
}

test('LangChain: guards _call and preserves the instance type', async () => {
  const tool = new FakeStructuredTool();
  const guarded = guardLangChainTool(tool, guard);
  assert.ok(guarded instanceof FakeStructuredTool);
  assert.equal(await guarded.invoke({ q: 'hi' }), 'ran');
  await assert.rejects(guarded.invoke({ type: 'tool_call', args: { q: 'DROP TABLE a' } }), PolicyViolationError);
  assert.equal(tool.seen.length, 1);
});

test('LangChain: redacts object and string input', async () => {
  const tool = new FakeStructuredTool();
  const guarded = guardLangChainTool(tool, redacting);
  await guarded.invoke({ to: 'a@b.com' });
  await guarded.invoke('mail a@b.com');
  assert.deepEqual(tool.seen, [{ to: '[REDACTED_EMAIL]' }, 'mail [REDACTED_EMAIL]']);
});

test('LangChain: guards invoke when the tool has no _call', async () => {
  const seen: unknown[] = [];
  const guarded = guardLangChainTool({ name: 'plain', invoke: async (input: unknown) => { seen.push(input); } }, redacting);
  await guarded.invoke({ type: 'tool_call', id: '1', args: { to: 'a@b.com' } });
  assert.deepEqual(seen, [{ type: 'tool_call', id: '1', args: { to: '[REDACTED_EMAIL]' } }]);
  await assert.rejects(guarded.invoke({ u: 'http://127.0.0.1' }), PolicyViolationError);
  assert.equal(seen.length, 1);
});

test('LangChain: callback blocks denials and anything that needs redaction', async () => {
  const start = (g: McpGuard, input: string, runName?: string) =>
    createLangChainGuardCallback(g).handleToolStart({ id: ['langchain', 'X'] }, input, 'r', undefined, [], {}, runName);
  await start(guard, '{"q":"hi"}');
  await assert.rejects(start(guard, '{"q":"DROP\\nTABLE a"}'), PolicyViolationError);
  await assert.rejects(start(guard, '{}', 's3_delete'), PolicyViolationError);
  await assert.rejects(start(redacting, 'a@b.com'), /Callback cannot redact/);
});

function agentsTool() {
  const seen: string[] = [];
  return { seen, tool: { type: 'function' as const, name: 'send', strict: true, invoke: async (_ctx: unknown, input: string) => { seen.push(input); return 'ran'; } } };
}

test('OpenAI Agents: allows, throws, and leaves the original untouched', async () => {
  const { seen, tool } = agentsTool();
  const guarded = guardOpenAIAgentsTool(tool, guard);
  assert.equal(guarded.strict, true);
  assert.equal(await guarded.invoke({}, '{"q": "hi"}'), 'ran');
  await assert.rejects(guarded.invoke({}, '{"q":"DROP TABLE a"}'), PolicyViolationError);
  assert.deepEqual(seen, ['{"q": "hi"}']);
});

test('OpenAI Agents: onDeny message returns text to the model', async () => {
  const { seen, tool } = agentsTool();
  const output = await guardOpenAIAgentsTool(tool, guard, { onDeny: 'message' }).invoke({}, '{"q":"DROP TABLE a"}');
  assert.match(output, /denied by policy/);
  assert.equal(seen.length, 0);
});

test('OpenAI Agents: redacts JSON and non-JSON input', async () => {
  const { seen, tool } = agentsTool();
  const guarded = guardOpenAIAgentsTool(tool, redacting);
  await guarded.invoke({}, '{"to":"a@b.com"}');
  await guarded.invoke({}, 'to a@b.com');
  assert.deepEqual(seen, ['{"to":"[REDACTED_EMAIL]"}', 'to [REDACTED_EMAIL]']);
});
