import assert from 'node:assert/strict';
import { test } from 'node:test';
import { scanText } from '../.github/scripts/check-hygiene.mjs';

// Violations are assembled at run time so that this file passes the check itself.
const planted = [
  ['en or em dash', `a ${String.fromCharCode(0x2013)} b`],
  ['en or em dash', `a ${String.fromCharCode(0x2014)} b`],
  ['AWS access key', `AKIA${'A'.repeat(16)}`],
  ['sk- style API key', `sk-${'proj-'}${'a'.repeat(24)}`],
  ['Stripe key', `sk_${'live_'}${'a'.repeat(24)}`],
  ['GitHub token', `ghp_${'a'.repeat(36)}`],
  ['npm token', `npm_${'a'.repeat(36)}`],
  ['Google API key', `AIza${'a'.repeat(35)}`],
  ['Slack token', `xoxb-${'1'.repeat(12)}`],
  ['JSON Web Token', `eyJ${'a'.repeat(12)}.eyJ${'b'.repeat(12)}.c`],
  ['private key', `-----BEGIN ${'PRIVATE KEY'}-----`],
  ['credentials in URL', `https://user:${'hunter2'}@example.com`],
  ['hardcoded credential', `api_key = "${'z'.repeat(16)}"`],
  ['private network address', ['10', '1', '2', '3'].join('.')],
  ['private network address', ['192', '168', '0', '1'].join('.')],
];
for (const [rule, text] of planted) {
  test(`hygiene: detects ${rule} (${text.length} characters)`, () => {
    assert.deepEqual(scanText(`clean\n${text}`), [{ line: 2, rule }]);
  });
}

test('hygiene: accepts ordinary text', () => {
  const text = "a-b\nhttp://127.0.0.1:3100\napiKey: 'offline'\ntoken: ${{ secrets.EXAMPLE }}\nversion 1.10.2.3";
  assert.deepEqual(scanText(text), []);
});
