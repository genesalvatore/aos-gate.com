import { BlockList, isIP } from 'node:net';
import { matchesGlob } from './policy.ts';

const PRIVATE_V4 = new BlockList();
for (const [net, prefix] of [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10], // Carrier NAT, includes Alibaba metadata 100.100.100.200
  ['127.0.0.0', 8],
  ['168.63.129.16', 32], // Azure wire server
  ['169.254.0.0', 16], // Link-local, includes AWS, GCP, and Azure metadata
  ['172.16.0.0', 12],
  ['192.0.0.0', 24], // Includes Oracle Cloud metadata 192.0.0.192
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4],
] as const) {
  PRIVATE_V4.addSubnet(net, prefix, 'ipv4');
}

const INTERNAL_SUFFIXES = ['localhost', 'local', 'internal', 'intranet', 'lan', 'corp', 'home.arpa', 'svc'];
// Public wildcard DNS services whose names resolve to loopback or to an IP embedded in the name.
const REBINDING_SUFFIXES = ['nip.io', 'sslip.io', 'xip.io', 'localtest.me', 'lvh.me'];

const BLOCKED_SCHEME =
  /(?:^|[^a-z0-9])(file:[\\/]|(?:gopher|dict|ldaps?|tftp|sftp|smb|netdoc|php|phar|expect):\/\/)/i;
const URL_START = /(?:(?:https?|wss?|ftp):([\\/]*)|[a-z][a-z0-9+.-]{0,30}:([\\/]{2,}))(?=[^\s"'<>`])/gi;
const EMBEDDED_METADATA = /(?<![\d.])169\.254\.\d{1,3}\.\d{1,3}(?!\d)|metadata\.google\.internal|fd00:ec2::254/gi;

/** Expands a valid IPv6 literal that has no dotted-quad tail into eight 16-bit groups. */
function ipv6Groups(address: string): number[] {
  const [head = '', tail] = address.split('::');
  const parse = (part: string) => (part ? part.split(':').map((g) => Number.parseInt(g, 16)) : []);
  const left = parse(head);
  if (tail === undefined) return left;
  const right = parse(tail);
  return [...left, ...new Array<number>(8 - left.length - right.length).fill(0), ...right];
}

function isPrivateV6(address: string): boolean {
  const g = ipv6Groups(address);
  const at = (i: number) => g[i] ?? 0;
  const embeddedV4 = (i: number) =>
    PRIVATE_V4.check([at(i) >> 8, at(i) & 255, at(i + 1) >> 8, at(i + 1) & 255].join('.'), 'ipv4');

  const first = at(0);
  if ((first & 0xfe00) === 0xfc00) return true; // Unique local, includes AWS fd00:ec2::254
  if ((first & 0xff80) === 0xfe80) return true; // Link-local and site-local
  if ((first & 0xff00) === 0xff00) return true; // Multicast
  if (first === 0x2001 && at(1) === 0) return true; // Teredo
  if (first === 0x2002) return embeddedV4(1); // 6to4
  if (first === 0x64 && at(1) === 0xff9b) return at(2) !== 0 || embeddedV4(6); // NAT64
  // Unspecified, loopback, IPv4-compatible, IPv4-mapped, and IPv4-translated
  if (g.slice(0, 4).every((x) => x === 0)) return embeddedV4(6);
  return false;
}

/** Returns why a canonical URL hostname is internal, or `null` when it looks public. */
function internalHostReason(hostname: string, rejectSingleLabel: boolean): string | null {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  const version = isIP(host);
  if (version === 4) return PRIVATE_V4.check(host, 'ipv4') ? 'private or reserved IP address' : null;
  if (version === 6) return isPrivateV6(host) ? 'private or reserved IP address' : null;
  const under = (suffix: string) => host === suffix || host.endsWith(`.${suffix}`);
  if (INTERNAL_SUFFIXES.some(under)) return 'internal hostname';
  if (REBINDING_SUFFIXES.some(under)) return 'DNS rebinding hostname';
  if (rejectSingleLabel && host && !host.includes('.')) return 'single-label internal hostname';
  return null;
}

/** Canonicalizes an authority with the WHATWG parser, which decodes octal, hex, and integer IPv4 forms. */
function parseHost(authority: string): string | null {
  try {
    return new URL(`http://${authority.replace(/%(?:25)?[\w.-]+\]/, ']')}`).hostname;
  } catch {
    return null;
  }
}

/** Decoded and whitespace-stripped forms of a string that a URL parser might see. */
function urlViews(value: string): Set<string> {
  const views = new Set([value]);
  let decoded = value;
  for (let i = 0; i < 2 && decoded.includes('%'); i++) {
    try {
      decoded = decodeURIComponent(decoded);
    } catch {
      break;
    }
    views.add(decoded);
  }
  for (const view of [...views]) views.add(view.replace(/[\t\r\n]/g, ''));
  return views;
}

/**
 * Finds references to internal network targets in a string. Purely syntactic: it performs no DNS
 * lookups, so a public hostname that resolves to a private address is not detected.
 */
export function scanSsrf(value: string, allowHosts: readonly string[] = []): string[] {
  const findings = new Set<string>();

  const checkAuthority = (authority: string, rejectSingleLabel: boolean): boolean => {
    // Prose and markdown can leave trailing punctuation attached, so also try trimmed forms.
    const variants = new Set([
      authority,
      authority.split(/[),;|}]/)[0] ?? '',
      authority.replace(/[^\w\]]+$/, ''),
    ]);
    let parsed = false;
    for (const variant of variants) {
      const host = variant ? parseHost(variant) : null;
      if (!host) continue;
      parsed = true;
      if (matchesGlob(host.replace(/^\[|\]$/g, ''), allowHosts)) continue;
      const reason = internalHostReason(host, rejectSingleLabel);
      if (reason) findings.add(`${reason}: ${host}`);
    }
    return parsed;
  };

  for (const view of urlViews(value)) {
    const scheme = BLOCKED_SCHEME.exec(view);
    if (scheme) findings.add(`blocked URL scheme: ${(scheme[1] ?? '').split(':')[0]?.toLowerCase()}`);

    // The regex consumes only the scheme, so URLs nested in query strings are found too.
    for (const match of view.matchAll(URL_START)) {
      const start = match.index + match[0].length;
      const slashes = match[1] ?? match[2] ?? '';
      const rest = /^[^\s"'<>`/?#]*/.exec(view.slice(start, start + 2048))?.[0] ?? '';
      if (!rest) continue;
      if (rest.includes('\\') && view.slice(start, start + 2048).includes('@')) {
        // URL parsers disagree on which host this names.
        findings.add('ambiguous URL authority');
        continue;
      }
      const authority = rest.split('\\')[0] ?? '';
      const parsed = checkAuthority(authority, slashes.length > 0);
      if (!parsed && match.index === 0 && !/\s/.test(view.trim())) findings.add('unparseable URL');
    }

    for (const [host] of view.matchAll(EMBEDDED_METADATA)) {
      if (!matchesGlob(host, allowHosts)) findings.add(`cloud metadata endpoint: ${host.toLowerCase()}`);
    }

    // A whole string that is a bare or protocol-relative host.
    const trimmed = view.trim();
    const relative = /^[\\/]{2,}/.test(trimmed);
    const bare = trimmed.replace(/^[\\/]{2,}/, '').split(/[\\/?#]/)[0] ?? '';
    if (isIP(bare) === 6) checkAuthority(`[${bare}]`, false);
    else if (relative || /^(?:\d{1,3}(?:\.\d{1,3}){3}|\[[\da-f:.]+\]|(?:[\w-]+\.)*localhost\.?)(?::\d+)?$/i.test(bare)) {
      checkAuthority(bare, false);
    }
  }
  return [...findings];
}
