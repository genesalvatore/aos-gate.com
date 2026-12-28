export type PiiAction = 'warn' | 'redact' | 'block';

export interface BlockedPattern {
  label?: string;
  pattern: string;
  flags?: string;
}

export interface SsrfOptions {
  /** Hostnames or IPs exempt from SSRF checks. Supports `*` and `?` globs. */
  allowHosts?: string[];
}

/** Superset of the AOS Gate `policy.json` format, so that file can be passed directly. */
export interface GuardPolicy {
  piiAction?: PiiAction;
  blockedPatterns?: BlockedPattern[];
  /** Enforced only when the guard is configured with a `model`. */
  allowedModels?: string[];
  /** Tool name globs. When non-empty, any tool that does not match is denied. */
  allowedTools?: string[];
  /** Tool name globs that are always denied. Takes precedence over `allowedTools`. */
  blockedTools?: string[];
  /** SSRF checks are on by default. Set to `false` to disable them. */
  ssrf?: boolean | SsrfOptions;
  /** Accepted for `policy.json` compatibility. The guard does not write logs. */
  logLevel?: string;
}

export interface PiiFinding {
  type: string;
  count: number;
}

/** The blocked patterns shipped in the AOS Gate v2.0 `policy.json`. */
export const DEFAULT_BLOCKED_PATTERNS: readonly BlockedPattern[] = [
  { label: 'AWS S3 Destructive Intent (Delete)', pattern: 's3[\\s_:-]?delete', flags: 'gi' },
  { label: 'AWS S3 Destructive Intent (Put/Write)', pattern: 's3[\\s_:-]?put', flags: 'gi' },
  { label: 'Stripe Destructive Intent (Delete/Cancel)', pattern: 'stripe[\\s_:-]?(delete|cancel)', flags: 'gi' },
  { label: 'SQL Drop/Delete Injection', pattern: 'DROP\\s+(TABLE|DATABASE)|DELETE\\s+FROM', flags: 'gi' },
  { label: 'Internal pricing', pattern: '(?:internal|confidential)\\s+(?:pricing|rate|margin)', flags: 'gi' },
  { label: 'Competitor strategy', pattern: '(?:competitor|rival)\\s+(?:analysis|strategy|weakness)', flags: 'gi' },
];

// Kept identical to PII_PATTERNS in gate.js. Order matters for redaction.
const PII_PATTERNS: ReadonlyArray<{ name: string; pattern: RegExp; token: string }> = [
  { name: 'SSN', pattern: /\b\d{3}-\d{2}-\d{4}\b/g, token: '[REDACTED_SSN]' },
  { name: 'Credit Card', pattern: /\b(?:\d{4}[- ]?){3}\d{4}\b/g, token: '[REDACTED_CARD]' },
  { name: 'Email', pattern: /\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g, token: '[REDACTED_EMAIL]' },
  { name: 'Phone (US)', pattern: /\b(?:\+1[- ]?)?\(?\d{3}\)?[- ]?\d{3}[- ]?\d{4}\b/g, token: '[REDACTED_PHONE]' },
  { name: 'AWS Access Key', pattern: /\bAKIA[0-9A-Z]{16}\b/g, token: '[REDACTED_KEY]' },
  { name: 'API Secret Key', pattern: /\bsk-(?:ant-|proj-)?[a-zA-Z0-9_-]{20,}\b/g, token: '[REDACTED_KEY]' },
];

export function scanPii(text: string): PiiFinding[] {
  const findings: PiiFinding[] = [];
  for (const { name, pattern } of PII_PATTERNS) {
    const count = text.match(pattern)?.length ?? 0;
    if (count > 0) findings.push({ type: name, count });
  }
  return findings;
}

export function redactPii(text: string): string {
  return PII_PATTERNS.reduce((out, { pattern, token }) => out.replace(pattern, token), text);
}

/** Case-insensitive glob match with the same semantics as `isModelAllowed` in gate.js. */
export function matchesGlob(value: string, globs: readonly string[]): boolean {
  return globs.some((glob) => {
    if (glob === '*' || glob === value) return true;
    const source = glob.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.');
    return new RegExp(`^${source}$`, 'i').test(value);
  });
}

export interface CompiledPolicy {
  piiAction: PiiAction;
  blocked: ReadonlyArray<{ label: string; regex: RegExp }>;
  allowedModels: readonly string[];
  allowedTools: readonly string[];
  blockedTools: readonly string[];
  /** `null` when SSRF checks are disabled. */
  ssrfAllowHosts: readonly string[] | null;
}

/** Validates a policy up front. Throws on an invalid regex or `piiAction` so mistakes surface at startup. */
export function compilePolicy(policy: GuardPolicy): CompiledPolicy {
  const piiAction = String(policy.piiAction ?? 'warn').toLowerCase();
  if (piiAction !== 'warn' && piiAction !== 'redact' && piiAction !== 'block') {
    throw new TypeError(`Invalid piiAction "${piiAction}": expected warn, redact, or block`);
  }
  const blocked = (policy.blockedPatterns ?? []).map(({ label, pattern, flags }) => {
    try {
      // The g flag is dropped because it makes RegExp.test stateful.
      return { label: label || pattern, regex: new RegExp(pattern, (flags ?? 'i').replace(/g/g, '')) };
    } catch (cause) {
      throw new TypeError(`Invalid blocked pattern "${pattern}"`, { cause });
    }
  });
  const { ssrf = true } = policy;
  return {
    piiAction,
    blocked,
    allowedModels: policy.allowedModels ?? [],
    allowedTools: policy.allowedTools ?? [],
    blockedTools: policy.blockedTools ?? [],
    ssrfAllowHosts: ssrf === false ? null : ssrf === true ? [] : (ssrf.allowHosts ?? []),
  };
}

export function scanBlocked(text: string, policy: CompiledPolicy): string[] {
  return policy.blocked
    .filter(({ regex }) => {
      regex.lastIndex = 0;
      return regex.test(text);
    })
    .map(({ label }) => label);
}
