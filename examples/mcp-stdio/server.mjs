// A minimal, unguarded MCP server over stdio. Its tools only pretend to act, and it records which
// ones ran so that the client can prove a denied call never got here.

import { lines } from './lines.mjs';

const string = { type: 'string' };
const schema = (...keys) => ({
  type: 'object', properties: Object.fromEntries(keys.map((key) => [key, string])), required: keys,
});
const executed = [];
const tools = {
  run_query: { description: 'Run a SQL query', inputSchema: schema('sql'), run: ({ sql }) => `3 rows for: ${sql}` },
  fetch_url: { description: 'Fetch a web page', inputSchema: schema('url'), run: ({ url }) => `Fetched ${url}` },
  send_note: { description: 'Send a note', inputSchema: schema('text'), run: ({ text }) => `Sent: ${text}` },
};

function handle({ method, params }) {
  switch (method) {
    case 'initialize':
      return {
        protocolVersion: '2025-06-18',
        capabilities: { tools: {} },
        serverInfo: { name: 'example-server', version: '1.0.0' },
      };
    case 'ping':
      return {};
    case 'tools/list':
      return { tools: Object.entries(tools).map(([name, { description, inputSchema }]) => ({ name, description, inputSchema })) };
    case 'tools/call': {
      if (!Object.hasOwn(tools, params.name)) throw Object.assign(new Error(`Unknown tool: ${params.name}`), { code: -32602 });
      executed.push(params.name);
      return { content: [{ type: 'text', text: tools[params.name].run(params.arguments ?? {}) }] };
    }
    case 'example/executed': // Not part of MCP. Used by the demo client.
      return { executed };
    default:
      throw Object.assign(new Error(`Method not found: ${method}`), { code: -32601 });
  }
}

for await (const line of lines(process.stdin)) {
  const message = JSON.parse(line);
  let reply;
  try {
    reply = { result: handle(message) };
  } catch (error) {
    reply = { error: { code: error.code ?? -32603, message: error.message } };
  }
  if (message.id !== undefined) process.stdout.write(`${JSON.stringify({ jsonrpc: '2.0', id: message.id, ...reply })}\n`);
}
