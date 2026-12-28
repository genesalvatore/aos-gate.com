import { isDeepStrictEqual } from 'node:util';

/**
 * Prints the outcome of each scenario and sets a failing exit code on any mismatch.
 * With `--smoke`, the last line of stdout is one JSON object that tests can parse.
 */
export function report(example, runtime, results) {
  const checks = results.map((result) => ({ ...result, ok: isDeepStrictEqual(result.actual, result.expected) }));
  const ok = checks.length > 0 && checks.every((check) => check.ok);
  if (!ok) process.exitCode = 1;

  if (process.argv.includes('--smoke')) {
    console.log(JSON.stringify({ example, runtime, ok, checks }));
    return;
  }
  console.log(`\n${example} (${runtime})`);
  for (const { ok: passed, scenario, actual, expected } of checks) {
    console.log(`${passed ? 'ok  ' : 'FAIL'} ${scenario}\n       ${JSON.stringify(actual)}`);
    if (!passed) console.log(`       expected ${JSON.stringify(expected)}`);
  }
}
