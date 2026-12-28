// Puts McpGuard in front of any MCP stdio server:
//
//   node examples/mcp-stdio/guard-proxy.mjs <command> [args...]
//
// Set AOS_GATE_URL to also check each call with a running AOS Gate. AOS_GATE_MODEL names the model
// to check against its allowlist. Decisions go to stderr, because stdout carries the protocol.

import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { McpGuard } from '../../packages/mcp-guard/src/index.ts';
import { loadPolicy } from '../shared/local-gate.mjs';
import { lines } from './lines.mjs';

const [command, ...args] = process.argv.slice(2);
if (!command) {
  console.error('Usage: guard-proxy.mjs <command> [args...]');
  process.exit(2);
}

const guard = new McpGuard({
  policy: loadPolicy({ piiAction: 'redact' }),
  model: process.env.AOS_GATE_MODEL ?? 'gpt-4o',
  ...(process.env.AOS_GATE_URL && { gate: { url: process.env.AOS_GATE_URL } }),
});

const server = spawn(command, args, { stdio: ['pipe', 'pipe', 'inherit'] });
const exited = new Promise((resolve) => {
  server.once('error', (error) => {
    console.error(`[guard] could not start server: ${error.message}`);
    resolve(1);
  });
  server.once('close', (code) => resolve(code ?? 1));
});
server.stdin.on('error', () => {}); // The server went away. Its exit is handled below.

const send = async (stream, line) => {
  if (!stream.write(`${line}\n`)) await Promise.race([once(stream, 'drain'), exited]);
};

async function clientToServer() {
  for await (const line of lines(process.stdin)) {
    let message;
    try {
      message = JSON.parse(line);
    } catch {
      await send(process.stdout, JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }));
      continue;
    }
    const result = await guard.intercept(message);
    if (result.decision) console.error(`[guard] ${result.decision.tool}: ${result.decision.action}`);
    // Forward the message the guard returned, never the original line, which may be unredacted.
    if (result.kind === 'forward') await send(server.stdin, JSON.stringify(result.message));
    if (result.kind === 'respond') await send(process.stdout, JSON.stringify(result.response));
  }
  server.stdin.end();
}

async function serverToClient() {
  // Relay whole lines so that a denial is never written into the middle of a server message.
  for await (const line of lines(server.stdout)) await send(process.stdout, line);
}

clientToServer().catch((error) => {
  console.error(`[guard] ${error.message}`);
  server.kill();
});
const [code] = await Promise.all([exited, serverToClient()]);
process.exitCode = code;
process.stdin.destroy();
