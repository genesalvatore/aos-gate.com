import assert from 'node:assert/strict';
import { test } from 'node:test';
import { JSON_RPC_ERRORS, McpGuard, scanSsrf, type GuardPolicy, type InterceptResult } from '../src/index.ts';

const call = (args: unknown, name = 'run', id: unknown = 1) => ({
  jsonrpc: '2.0',
  id,
  method: 'tools/call',
  params: { name, arguments: args },
});
const local = (policy: GuardPolicy = {}) => new McpGuard({ policy });

function responseOf(result: InterceptResult) {
  assert.equal(result.kind, 'respond');
  return (result as Extract<InterceptResult, { kind: 'respond' }>).response;
}

function gateBody(overrides: Record<string, unknown> = {}) {
  return {
    allowed: true, action: 'PASSED', reason: '', model: 'gpt-4o', modelAllowed: true, piiAction: 'warn',
    piiFindings: { prompt: [], response: [] }, blockedContent: { prompt: [], response: [] },
    redactedPrompt: '', previousHash: 'a', chainHash: 'b', timestamp: '2026-01-01T00:00:00.000Z', gateVersion: '2.0.0',
    ...overrides,
  };
}

function withGate(respond: (body: any, url: string) => Response | Promise<Response>, policy?: GuardPolicy) {
  const fetchStub = (async (url: string, init: RequestInit) => respond(JSON.parse(String(init.body)), url)) as typeof fetch;
  return new McpGuard({ model: 'gpt-4o', gate: { url: 'http://gate:3100/', fetch: fetchStub }, ...(policy ? { policy } : {}) });
}

test('forwards a clean call unchanged', async () => {
  const message = { ...call({ q: 'weather' }), params: { name: 'run', arguments: { q: 'weather' }, _meta: { progressToken: 7 } } };
  const result = await new McpGuard().intercept(message);
  assert.equal(result.kind, 'forward');
  assert.deepEqual((result as any).message, message);
});

test('denies with a structured JSON-RPC error', async () => {
  const response = responseOf(await new McpGuard().intercept(call({ sql: 'drop table users' }, 'query', 'abc')));
  assert.deepEqual(response, {
    jsonrpc: '2.0',
    id: 'abc',
    error: {
      code: -32050,
      message: 'Tool call denied by policy',
      data: {
        tool: 'query',
        action: 'BLOCKED',
        reason: 'Content policy violation: SQL Drop/Delete Injection',
        violations: ['SQL Drop/Delete Injection'],
        piiFindings: [],
      },
    },
  });
});

test('forwards other methods and client responses', async () => {
  for (const message of [
    { jsonrpc: '2.0', id: 1, method: 'tools/list' },
    { jsonrpc: '2.0', id: 1, result: { text: 'DROP TABLE x' } },
  ]) {
    assert.deepEqual(await new McpGuard().intercept(message), { kind: 'forward', message });
  }
});

test('rejects batches and malformed messages', async () => {
  for (const message of [[call({})], null, 'x', { method: 'tools/call' }, call({}, 'run', null), call({}, 'run', {})]) {
    assert.equal(responseOf(await new McpGuard().intercept(message)).error.code, JSON_RPC_ERRORS.INVALID_REQUEST);
  }
});

test('rejects invalid params', async () => {
  for (const message of [call([]), call('x'), call({}, ''), { ...call({}), params: undefined }]) {
    assert.equal(responseOf(await new McpGuard().intercept(message)).error.code, JSON_RPC_ERRORS.INVALID_PARAMS);
  }
});

test('drops denied notifications without a response', async () => {
  const { id: _id, ...notification } = call({ sql: 'DELETE FROM users' });
  assert.equal((await new McpGuard().intercept(notification)).kind, 'drop');
  assert.equal((await new McpGuard().intercept({ jsonrpc: '2.0', method: 'tools/call' })).kind, 'drop');
});

test('detects intent in names, nested values, split fields, and obfuscated Unicode', async () => {
  const guard = new McpGuard();
  const calls = [
    { name: 's3_delete' },
    { name: 'x', arguments: { a: [{ b: 'DROP\nTABLE users' }] } },
    { name: 'x', arguments: { service: 's3', op: 'delete' } },
    { name: 'x', arguments: { s3: 'delete' } },
    { name: 'x', arguments: { q: 'DR\u200bOP TABLE users' } },
    { name: 'x', arguments: { q: '\uff24\uff32\uff2f\uff30 TABLE users' } },
  ];
  for (const input of calls) assert.equal((await guard.evaluate(input)).action, 'BLOCKED', JSON.stringify(input));
});

test('applies tool allowlists and blocklists', async () => {
  const guard = local({ allowedTools: ['fs_*'], blockedTools: ['fs_delete*'] });
  assert.equal((await guard.evaluate({ name: 'fs_read' })).action, 'PASSED');
  assert.equal((await guard.evaluate({ name: 'fs_delete_all' })).action, 'TOOL_BLOCKED');
  assert.equal((await guard.evaluate({ name: 'shell' })).action, 'TOOL_BLOCKED');
});

test('checks the model only when one is configured', async () => {
  const policy = { allowedModels: ['gpt-4o*'] };
  assert.equal((await new McpGuard({ policy }).evaluate({ name: 'x' })).allowed, true);
  assert.equal((await new McpGuard({ policy, model: 'llama' }).evaluate({ name: 'x' })).action, 'BLOCKED');
});

test('PII warn, redact, and block modes', async () => {
  const args = { to: 'a@b.com', n: 4111111111111111, keep: 5, list: ['000-11-2222'] };
  const warn = await local().evaluate({ name: 'x', arguments: args });
  assert.equal(warn.action, 'PII_WARNING');
  assert.deepEqual(warn.arguments, args);

  const redacted = await local({ piiAction: 'redact' }).intercept(call(args));
  assert.deepEqual((redacted as any).message.params.arguments, {
    to: '[REDACTED_EMAIL]', n: '[REDACTED_CARD]', keep: 5, list: ['[REDACTED_SSN]'],
  });
  assert.equal((await local({ piiAction: 'block' }).evaluate({ name: 'x', arguments: args })).action, 'PII_BLOCKED');
});

test('redact mode denies PII in keys, which cannot be redacted', async () => {
  const decision = await local({ piiAction: 'redact' }).evaluate({ name: 'x', arguments: { 'a@b.com': 1 } });
  assert.equal(decision.action, 'PII_BLOCKED');
});

test('SSRF: blocks internal targets', () => {
  const targets = [
    'http://127.0.0.1/', 'http://127.1', 'http://2130706433/', 'http://0x7f.1/', 'http://0177.0.0.1/', 'http://%31%32%37.0.0.1/',
    'http://user@10.0.0.1/', 'http://169.254.169.254/latest', 'http://[::1]/', 'http://[::ffff:127.0.0.1]/', 'http://[64:ff9b::a9fe:a9fe]/',
    'http://[2002:7f00:1::]/', 'http://[fd00:ec2::254]/', 'http://[fe80::1%25eth0]/', 'http:169.254.169.254', 'http:\\\\127.0.0.1',
    'http://ok.com\\@127.0.0.1/', 'http://localhost:8080', 'http://LOCALHOST./', 'http://redis:6379', 'http://a.internal', 'http://127.0.0.1.nip.io',
    'file:///etc/passwd', 'gopher://x.com/', 'redis://10.0.0.1:6379', '//127.0.0.1/x', '127.0.0.1:80', '::1', 'localhost',
    'see (http://127.0.0.1)', 'http://127.0.0.1:80.', 'https://ok.com/?u=http://10.0.0.1/', 'https://ok.com/?u=http%3A%2F%2F10.0.0.1',
    'curl 169.254.169.254/latest', 'http://169.254.\n169.254/', '_http://127.0.0.1', 'http://a)b@127.0.0.1/', 'http://\uff11\uff12\uff17.0.0.1/',
  ];
  for (const target of targets) assert.notEqual(scanSsrf(target).length, 0, target);
});

test('SSRF: permits public targets and ordinary text', () => {
  const values = [
    'https://example.com/a?b=c', 'http://8.8.8.8/', 'http://172.32.0.1/', 'http://[2606:4700::1111]/', '8.8.8.8', 'release 10.0.0.1 is out',
    'note: http is a protocol', 'my profile:/x', 'localhosted', 'https://localhost.example.com', '[docs](https://example.com/a).', '100% done',
    '12345', '// comment', 'https:\\/\\/example.com\\/path',
  ];
  for (const value of values) assert.deepEqual(scanSsrf(value), [], value);
});

test('SSRF: honors allowHosts and the off switch', async () => {
  const args = { url: 'http://redis:6379' };
  assert.equal((await local().evaluate({ name: 'x', arguments: args })).action, 'SSRF_BLOCKED');
  assert.equal((await local({ ssrf: { allowHosts: ['redis'] } }).evaluate({ name: 'x', arguments: args })).allowed, true);
  assert.equal((await local({ ssrf: false }).evaluate({ name: 'x', arguments: args })).allowed, true);
});

test('gate: posts to /v1/evaluate and uses its verdict', async () => {
  let seen: any;
  const guard = withGate((body, url) => {
    seen = { body, url };
    return Response.json(gateBody({ allowed: false, action: 'BLOCKED', reason: 'no', blockedContent: { prompt: ['Rule'], response: [] } }));
  });
  const decision = await guard.evaluate({ name: 'mail', arguments: { service: 's3', to: 'a@b.com' } });
  assert.equal(seen.url, 'http://gate:3100/v1/evaluate');
  assert.equal(seen.body.model, 'gpt-4o');
  assert.equal(seen.body.prompt, 'mail\nservice\ns3\nto\na@b.com');
  assert.equal(seen.body.response, 'mail\ns3\n[REDACTED_EMAIL]');
  assert.deepEqual([decision.allowed, decision.source, decision.violations], [false, 'gate', ['Rule']]);
});

test('gate: redacts structured arguments when the gate requires it', async () => {
  const guard = withGate(() => Response.json(gateBody({ action: 'PII_REDACTED', piiFindings: { prompt: [{ type: 'Email', count: 1 }], response: [] } })));
  assert.deepEqual((await guard.evaluate({ name: 'x', arguments: { to: 'a@b.com' } })).arguments, { to: '[REDACTED_EMAIL]' });
});

test('gate: local denials skip the network, and local redaction happens first', async () => {
  let calls = 0;
  let prompt = '';
  const guard = withGate((body) => { calls++; prompt = body.prompt; return Response.json(gateBody()); }, { piiAction: 'redact' });
  assert.equal((await guard.evaluate({ name: 'x', arguments: { u: 'http://10.0.0.1' } })).action, 'SSRF_BLOCKED');
  assert.equal(calls, 0);
  const decision = await guard.evaluate({ name: 'x', arguments: { to: 'a@b.com' } });
  assert.equal(decision.action, 'PII_REDACTED');
  assert.ok(!prompt.includes('a@b.com'));
});

test('gate: fails closed', async () => {
  const failures: Array<() => Response> = [
    () => { throw new Error('ECONNREFUSED'); },
    () => new Response('x', { status: 500 }),
    () => new Response('not json'),
    () => Response.json({ allowed: true }),
    () => Response.json(gateBody({ action: 'BLOCKED' })),
    () => Response.json(gateBody({ action: 'NEW_ACTION' })),
  ];
  for (const failure of failures) {
    const decision = await withGate(failure).evaluate({ name: 'x' });
    assert.deepEqual([decision.allowed, decision.action], [false, 'GUARD_ERROR']);
  }
});

test('fails closed on input that cannot be evaluated', async () => {
  const cyclic: Record<string, unknown> = {};
  cyclic.self = cyclic;
  let deep: unknown = 'x';
  for (let i = 0; i < 100_000; i++) deep = [deep];
  for (const args of [cyclic, { deep }]) {
    assert.equal((await new McpGuard().evaluate({ name: 'x', arguments: args })).action, 'GUARD_ERROR');
  }
});

test('configuration errors throw at construction', () => {
  assert.throws(() => local({ blockedPatterns: [{ pattern: '(' }] }), /Invalid blocked pattern/);
  assert.throws(() => local({ piiAction: 'mask' as any }), /Invalid piiAction/);
  assert.throws(() => new McpGuard({ gate: { url: 'http://gate' } }), /requires "model"/);
});

test('global-flag patterns are not stateful across calls', async () => {
  const guard = new McpGuard();
  for (let i = 0; i < 3; i++) assert.equal((await guard.evaluate({ name: 'x', arguments: { q: 'DROP TABLE a' } })).allowed, false);
});

test('wrapHandler only reaches the handler for allowed calls', async () => {
  const seen: unknown[] = [];
  const handle = new McpGuard().wrapHandler((message) => { seen.push(message); return 'ok'; });
  assert.equal(await handle(call({ q: 'hi' })), 'ok');
  assert.equal((await handle(call({ q: 'DROP TABLE a' })) as any).error.code, -32050);
  assert.equal(seen.length, 1);
});
