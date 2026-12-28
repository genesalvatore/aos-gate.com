// Runs the repository's real gate.js in this process, in front of a scripted model.
// Everything listens on 127.0.0.1 with random ports, so no API key or internet access is needed.

import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');

/** The repository policy, with optional overrides. */
export function loadPolicy(overrides = {}) {
  return { ...JSON.parse(readFileSync(join(ROOT, 'policy.json'), 'utf8')), ...overrides };
}

const listen = (handler) => new Promise((resolve, reject) => {
  const server = createServer(handler);
  server.once('error', reject);
  server.listen(0, '127.0.0.1', () => resolve(server));
});
const urlOf = (server) => `http://127.0.0.1:${server.address().port}`;
const close = (server) => new Promise((resolve) => {
  server.close(resolve);
  server.closeAllConnections();
});

/**
 * Scripted stand-in for an OpenAI-compatible provider. `script` is a list of
 * `[RegExp, { name, args }]`: when the user prompt matches, the model requests that tool.
 * After a tool result it answers with the result text.
 */
function mockModel(script, requests) {
  return async (req, res) => {
    let raw = '';
    for await (const chunk of req.setEncoding('utf8')) raw += chunk;
    const body = JSON.parse(raw);
    requests.push(body);

    const textOf = ({ content }) => (typeof content === 'string' ? content : JSON.stringify(content));
    const last = body.messages.at(-1);
    const call = last.role === 'tool' ? undefined : script.find(([pattern]) => pattern.test(textOf(last)))?.[1];
    const message = call
      ? {
          role: 'assistant',
          content: null,
          tool_calls: [{
            id: `call_${requests.length}`,
            type: 'function',
            function: { name: call.name, arguments: JSON.stringify(call.args) },
          }],
        }
      : { role: 'assistant', content: last.role === 'tool' ? `Tool said: ${textOf(last)}` : 'Hello from the mock model.' };

    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({
      id: `chatcmpl-${requests.length}`,
      object: 'chat.completion',
      created: 0,
      model: body.model,
      choices: [{ index: 0, message, finish_reason: call ? 'tool_calls' : 'stop' }],
      usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 },
    }));
  };
}

/**
 * Starts the gate. gate.js reads its configuration once at import, so call this once per process.
 * `modelRequests` holds every request body that got past the gate.
 */
export async function startLocalGate({ policy = loadPolicy(), script = [] } = {}) {
  const modelRequests = [];
  const upstream = await listen(mockModel(script, modelRequests));
  const workDir = mkdtempSync(join(ROOT, 'examples', '.tmp-'));
  writeFileSync(join(workDir, 'policy.json'), JSON.stringify(policy));

  process.chdir(ROOT); // gate.js reads package.json relative to the working directory.
  process.env.LOG_DIR = join(workDir, 'logs');
  process.env.POLICY_FILE = join(workDir, 'policy.json');
  process.env.OPENAI_API_URL = urlOf(upstream);
  try {
    const { app, verifyChainIntegrity } = await import('../../gate.js');
    const server = await listen(app);
    return {
      url: urlOf(server),
      modelRequests,
      /** Audit entries written so far, oldest first. */
      ledger: () => readdirSync(process.env.LOG_DIR).sort().flatMap((file) =>
        readFileSync(join(process.env.LOG_DIR, file), 'utf8').trim().split('\n').map((line) => JSON.parse(line))),
      verifyLedger: () => verifyChainIntegrity().verified,
      async close() {
        await Promise.all([close(server), close(upstream)]);
        rmSync(workDir, { recursive: true, force: true });
      },
    };
  } catch (error) {
    await close(upstream);
    rmSync(workDir, { recursive: true, force: true });
    throw error;
  }
}
