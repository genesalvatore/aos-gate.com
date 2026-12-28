// Fails when a file in a checked directory contains an en or em dash, something that looks like a
// secret, or a private network address. Matched secrets are never printed.
//
//   node .github/scripts/check-hygiene.mjs [path...]    defaults to examples .github tests

import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const RULES = [
  ['en or em dash', /[\u2013\u2014]/],
  ['AWS access key', /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/],
  ['sk- style API key', /\bsk-[A-Za-z0-9_-]{20,}/],
  ['Stripe key', /\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}/],
  ['GitHub token', /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})/],
  ['npm token', /\bnpm_[A-Za-z0-9]{30,}/],
  ['Google API key', /\bAIza[0-9A-Za-z_-]{35}/],
  ['Slack token', /\bxox[abeoprs]-[A-Za-z0-9-]{10,}/],
  ['JSON Web Token', /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\./],
  ['private key', /-----BEGIN [A-Z ]*PRIVATE KEY-----/],
  ['credentials in URL', /\b[a-z][a-z0-9+.-]*:\/\/[^\s\/:@"'`]+:[^\s\/@"'`$]+@/i],
  ['hardcoded credential', /(?:api[_-]?key|secret|passw(?:or)?d|token)["']?\s*[:=]\s*["'][^"'\s$]{12,}["']/i],
  ['private network address',
    /(?<![\d.])(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01])|169\.254)\.\d{1,3}\.\d{1,3}(?![\d.])/],
];

/** Returns `[{ line, rule }]` for every violation in `text`. */
export function scanText(text) {
  return text.split('\n').flatMap((content, index) =>
    RULES.filter(([, pattern]) => pattern.test(content)).map(([rule]) => ({ line: index + 1, rule })));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const paths = process.argv.length > 2 ? process.argv.slice(2) : ['examples', '.github', 'tests'];
  let failed = false;
  let count = 0;
  for (const path of paths) {
    // Tracked files plus new ones that are not ignored, so it also works before a commit.
    const files = execFileSync('git', ['ls-files', '-z', '--cached', '--others', '--exclude-standard', '--', path], { encoding: 'utf8' })
      .split('\0').filter((file) => file && existsSync(file));
    if (files.length === 0) {
      console.error(`${path}: no files found`);
      failed = true;
    }
    count += files.length;
    for (const file of files) {
      for (const { line, rule } of [...scanText(file).map((hit) => ({ ...hit, line: 'name' })), ...scanText(readFileSync(file, 'utf8'))]) {
        console.error(`${file}:${line}: ${rule}`);
        failed = true;
      }
    }
  }
  if (failed) process.exitCode = 1;
  else console.log(`Hygiene check passed: ${count} files in ${paths.join(', ')}`);
}
