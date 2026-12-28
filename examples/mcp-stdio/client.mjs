// MCP client demo: starts server.mjs behind guard-proxy.mjs and makes safe and unsafe tool calls.

import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { fileURLToPath } from 'node:url';
import { report } from '../shared/report.mjs';
import { lines } from './lines.mjs';

const path = (name) => fileURLToPath(new URL(name, import.meta.url));
const proxy = spawn(process.execPath, [path('guard-proxy.mjs'), process.execPath, path('server.mjs')], {
  stdio: ['pipe', 'pipe', process.argv.includes('--smoke') ? 'ignore' : 'inherit'],
});
const replies = lines(proxy.stdout);
const timer = setTimeout(() => proxy.kill(), 15_000);

let nextId = 0;
const write = (message) => proxy.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', ...message })}\n`);
async function request(method, params = {}) {
  const id = ++nextId;
  write({ id, method, params });
  const { value, done } = await replies.next();
  if (done) throw new Error('The proxy exited before replying');
  const reply = JSON.parse(value);
  if (reply.id !== id) throw new Error(`Expected reply ${id}, got ${reply.id}`);
  return reply;
}
/** Calls a tool and returns its text, or the policy action that denied it. */
async function call(name, args) {
  const { result, error } = await request('tools/call', { name, arguments: args });
  return error ? { denied: error.data?.action ?? error.message } : { text: result.content[0].text };
}

const results = [];
const check = (scenario, actual, expected) => results.push({ scenario, actual, expected });

const { result: session } = await request('initialize', {
  protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'example-client', version: '1.0.0' },
});
write({ method: 'notifications/initialized' });
check('connects through the guard', session.serverInfo.name, 'example-server');

check('allows a safe query', await call('run_query', { sql: 'SELECT count(*) FROM orders' }),
  { text: '3 rows for: SELECT count(*) FROM orders' });
check('blocks destructive SQL', await call('run_query', { sql: 'SELECT 1; DROP TABLE orders' }), { denied: 'BLOCKED' });
check('blocks a request to an internal host', await call('fetch_url', { url: 'http://localhost:9000/admin' }),
  { denied: 'SSRF_BLOCKED' });
check('redacts PII before it reaches the server', await call('send_note', { text: 'Reply to jane.doe@example.com' }),
  { text: 'Sent: Reply to [REDACTED_EMAIL]' });
check('denied calls never reach the server', (await request('example/executed')).result.executed,
  ['run_query', 'send_note']);

proxy.stdin.end();
const [code] = await once(proxy, 'close');
clearTimeout(timer);
check('shuts down cleanly', code, 0);
report('mcp-stdio', 'offline', results);
