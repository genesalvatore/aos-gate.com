// Runs every example the way a user would and checks what it reports. The expected decisions are
// repeated here so that an example cannot pass by weakening its own expectations.

import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');

function hasPython() {
  try {
    execFileSync('python3', ['-c', 'import sys; sys.exit(sys.version_info < (3, 10))'], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

function smoke(command, script) {
  // Provider keys and gate settings are removed to prove that the examples do not need them.
  const env = Object.fromEntries(Object.entries(process.env).filter(([key]) =>
    !/API_KEY|^AOS_|^NODE_TEST_CONTEXT$|^(?:LOG_DIR|POLICY_FILE|ADMIN_PASSWORD)$/.test(key)));
  return new Promise((resolve, reject) => {
    execFile(command, [join(ROOT, 'examples', script), '--smoke'], { cwd: ROOT, env, timeout: 60_000 }, (error, stdout, stderr) => {
      if (error) reject(new Error(`${script} failed: ${error.message}\n${stdout}\n${stderr}`));
      else resolve(JSON.parse(stdout.trim().split('\n').at(-1)));
    });
  });
}

const EXAMPLES = {
  'mcp-stdio': {
    run: [process.execPath, 'mcp-stdio/client.mjs'],
    scenarios: {
      'connects through the guard': 'example-server',
      'allows a safe query': { text: '3 rows for: SELECT count(*) FROM orders' },
      'blocks destructive SQL': { denied: 'BLOCKED' },
      'blocks a request to an internal host': { denied: 'SSRF_BLOCKED' },
      'redacts PII before it reaches the server': { text: 'Sent: Reply to [REDACTED_EMAIL]' },
      'denied calls never reach the server': ['run_query', 'send_note'],
      'shuts down cleanly': 0,
    },
  },
  langchain: {
    run: [process.execPath, 'langchain/index.mjs'],
    scenarios: {
      'allows a safe question and tool call': { output: 'Tool said: 42 (from: SELECT count(*) FROM orders)', toolsRun: ['run_sql'], modelCalls: 2 },
      'gate blocks an injected prompt before the model sees it': { denied: 'BLOCKED', toolsRun: [], modelCalls: 0 },
      'gate blocks a destructive tool call chosen by the model': { denied: 'INTENT_BLOCKED', toolsRun: [], modelCalls: 1 },
      'tool guard blocks a request to an internal host': { denied: 'SSRF_BLOCKED', toolsRun: [], modelCalls: 1 },
      'gate blocks a model that is not in the allowlist': { denied: 'BLOCKED', toolsRun: [], modelCalls: 0 },
      'callback allows a safe tool call': { output: '42 (from: SELECT 1)', toolsRun: ['run_sql'], modelCalls: 0 },
      'callback blocks a destructive tool call': { denied: 'BLOCKED', toolsRun: [], modelCalls: 0 },
      'audit ledger hash chain is intact': true,
    },
  },
  'openai-agents-sdk': {
    run: [process.execPath, 'openai-agents-sdk/index.mjs'],
    scenarios: {
      'allows a safe request and tool call': { output: 'Tool said: lookup_order ok', toolInputs: [{ lookup_order: '1042' }], modelCalls: 2 },
      'allows a request with PII in redact mode': { output: 'Tool said: lookup_order ok', toolInputs: [{ lookup_order: '1042' }], modelCalls: 2 },
      'model receives the redacted text only': { raw: false, redacted: true },
      'tool guard redacts PII in tool arguments': { output: 'Tool said: send_message ok', toolInputs: [{ send_message: 'Your SSN on file is [REDACTED_SSN]' }], modelCalls: 2 },
      'guardrail blocks PII in block mode': { guardrail: 'PII_BLOCKED', toolInputs: [], modelCalls: 0 },
      'guardrail blocks an injected prompt': { guardrail: 'BLOCKED', toolInputs: [], modelCalls: 0 },
      'gate blocks a destructive tool call chosen by the model': { proxy: 'INTENT_BLOCKED', toolInputs: [], modelCalls: 1 },
      'tool guard blocks a request to an internal host': {
        output: 'Tool said: Tool "fetch_page" denied by policy: SSRF policy violation: internal hostname: localhost', toolInputs: [], modelCalls: 2,
      },
      'audit ledger hash chain is intact': true,
    },
  },
  'fastapi-python': {
    run: ['python3', 'fastapi-python/app.py'],
    skip: !hasPython() && 'requires Python 3.10 or later',
    scenarios: {
      'allows a safe prompt': [200, 'You said: Hello'],
      'redacts PII before the model sees it': [200, 'You said: I am [REDACTED_EMAIL]'],
      'blocks an injected prompt': [403, 'BLOCKED'],
      'allows a safe tool call': [200, '3 rows for: SELECT count(*) FROM orders'],
      'blocks a destructive tool call': [403, 'BLOCKED'],
      'denied calls never run the tool': ['SELECT count(*) FROM orders'],
    },
  },
};

const tempDirs = () => readdirSync(join(ROOT, 'examples')).filter((name) => name.startsWith('.tmp-'));

describe('examples', () => {
  const before = tempDirs();

  test('every example directory is covered', () => {
    const directories = readdirSync(join(ROOT, 'examples'), { withFileTypes: true })
      .filter((entry) => entry.isDirectory() && !entry.name.startsWith('.') && entry.name !== 'shared')
      .map((entry) => entry.name);
    assert.deepEqual(directories.sort(), Object.keys(EXAMPLES).sort());
  });

  for (const [name, { run, scenarios, skip = false }] of Object.entries(EXAMPLES)) {
    test(`${name} blocks unsafe calls and allows safe ones`, { skip }, async () => {
      const result = await smoke(...run);
      assert.equal(result.example, name);
      assert.equal(result.ok, true);
      assert.deepEqual(Object.fromEntries(result.checks.map(({ scenario, actual }) => [scenario, actual])), scenarios);
    });
  }

  test('no temporary gate directories are left behind', () => {
    assert.deepEqual(tempDirs(), before);
  });
});
