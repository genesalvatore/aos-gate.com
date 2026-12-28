import { createHash, createPublicKey, KeyObject, sign, verify, type JsonWebKey } from 'node:crypto';

export const RECEIPT_TYPE = 'aos-gate.decision-receipt';
export const RECEIPT_VERSION = 1;

/** Decision fields, named as in the `/v1/evaluate` response so a gate response can be used directly. */
export interface ReceiptPayload {
  allowed: boolean;
  action: string;
  reason: string;
  model: string;
  /** ISO 8601 UTC timestamp, for example `2026-01-31T12:00:00.000Z`. */
  timestamp: string;
  /** Lowercase hex SHA-256. */
  previousHash: string;
  /** Lowercase hex SHA-256 of `previousHash:timestamp:action:model:reason`. */
  chainHash: string;
  /** Optional lowercase hex SHA-256 that binds the receipt to a request. See `hashRequest`. */
  requestHash?: string;
  /** Additional JSON fields are allowed and are covered by the signature. */
  [key: string]: unknown;
}

export interface UnsignedReceipt {
  type: typeof RECEIPT_TYPE;
  version: typeof RECEIPT_VERSION;
  alg: 'Ed25519';
  keyId?: string;
  payload: ReceiptPayload;
}

export interface DecisionReceipt extends UnsignedReceipt {
  /** Base64url signature over the canonical JSON of every other receipt field. */
  signature: string;
}

/** A KeyObject, PEM string, JWK object or JSON string, 32 raw bytes, or those bytes as hex, base64, or base64url. */
export type PublicKeyInput = KeyObject | string | Uint8Array | JsonWebKey;

export interface VerifyReceiptOptions {
  publicKey: PublicKeyInput;
  /** Reject receipts that do not carry this key ID. */
  expectedKeyId?: string;
  /** Reject receipts for any other request. */
  expectedRequestHash?: string;
  /** Reject receipts older than this. */
  maxAgeMs?: number;
  /** Tolerance for timestamps in the future, applied only with `maxAgeMs`. Defaults to 60 seconds. */
  clockSkewMs?: number;
  now?: Date;
}

export type ReceiptErrorCode =
  | 'MALFORMED_RECEIPT'
  | 'SIGNATURE_INVALID'
  | 'CHAIN_HASH_MISMATCH'
  | 'KEY_ID_MISMATCH'
  | 'REQUEST_HASH_MISMATCH'
  | 'EXPIRED'
  | 'NOT_YET_VALID';

export type VerifyReceiptResult =
  | { valid: true; receipt: DecisionReceipt }
  | { valid: false; code: ReceiptErrorCode; message: string };

/** Serializes a JSON value deterministically per RFC 8785 (JSON Canonicalization Scheme). */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value === 'boolean') return String(value);
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new TypeError('Cannot canonicalize a non-finite number');
    return JSON.stringify(value);
  }
  if (typeof value === 'string') {
    if (!value.isWellFormed()) throw new TypeError('Cannot canonicalize a string with lone surrogates');
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (typeof value === 'object') {
    const proto: unknown = Object.getPrototypeOf(value);
    if (proto === Object.prototype || proto === null) {
      const entries = Object.entries(value).filter(([, v]) => v !== undefined);
      // Default sort compares UTF-16 code units, as RFC 8785 requires.
      const keys = entries.map(([k]) => k).sort();
      const map = new Map<string, unknown>(entries);
      return `{${keys.map((k) => `${canonicalJson(k)}:${canonicalJson(map.get(k))}`).join(',')}}`;
    }
  }
  throw new TypeError(`Cannot canonicalize a value of type ${typeof value}`);
}

/** Lowercase hex SHA-256 of the canonical JSON of a request. */
export function hashRequest(request: unknown): string {
  return createHash('sha256').update(canonicalJson(request)).digest('hex');
}

/** Computes the AOS Gate ledger hash for a decision. */
export function computeChainHash(
  p: Pick<ReceiptPayload, 'previousHash' | 'timestamp' | 'action' | 'model' | 'reason'>,
): string {
  return createHash('sha256')
    .update(`${p.previousHash}:${p.timestamp}:${p.action}:${p.model}:${p.reason}`)
    .digest('hex');
}

function rawKey(bytes: Uint8Array): KeyObject {
  if (bytes.length !== 32) throw new TypeError(`Ed25519 public key must be 32 bytes, got ${bytes.length}`);
  const x = Buffer.from(bytes).toString('base64url');
  return createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x }, format: 'jwk' });
}

/** Parses an Ed25519 public key. Throws a TypeError for other key types and for private keys. */
export function parsePublicKey(input: PublicKeyInput): KeyObject {
  let key: KeyObject;
  if (input instanceof KeyObject) {
    key = input;
  } else if (input instanceof Uint8Array) {
    key = rawKey(input);
  } else if (typeof input === 'string') {
    const text = input.trim();
    if (text.startsWith('{')) return parsePublicKey(JSON.parse(text) as JsonWebKey);
    if (text.startsWith('-----BEGIN')) {
      if (text.includes('PRIVATE KEY')) throw new TypeError('Expected a public key, got a private key');
      key = createPublicKey(text);
    } else if (/^[0-9a-f]{64}$/i.test(text)) {
      key = rawKey(Buffer.from(text, 'hex'));
    } else if (/^[A-Za-z0-9+/_-]{43}=?$/.test(text)) {
      key = rawKey(Buffer.from(text, 'base64'));
    } else {
      throw new TypeError('Unrecognized public key format: expected PEM, JWK, or 32 bytes as hex or base64');
    }
  } else {
    if (typeof input !== 'object' || input === null) throw new TypeError('Unrecognized public key format');
    if (input.d !== undefined) throw new TypeError('Expected a public key, got a private key');
    key = createPublicKey({ key: input, format: 'jwk' });
  }
  if (key.type !== 'public') throw new TypeError(`Expected a public key, got a ${key.type} key`);
  if (key.asymmetricKeyType !== 'ed25519') {
    throw new TypeError(`Expected an Ed25519 key, got ${key.asymmetricKeyType}`);
  }
  return key;
}

const HEX_SHA256 = /^[0-9a-f]{64}$/;
const ISO_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/;
const ALLOWED_ACTIONS = ['PASSED', 'PII_REDACTED', 'PII_WARNING'];
const DENIED_ACTIONS = ['BLOCKED', 'INTENT_BLOCKED', 'PII_BLOCKED', 'TOOL_BLOCKED', 'SSRF_BLOCKED', 'GUARD_ERROR'];

function schemaError(receipt: Record<string, unknown>): string | null {
  if (receipt.type !== RECEIPT_TYPE) return `type must be "${RECEIPT_TYPE}"`;
  if (receipt.version !== RECEIPT_VERSION) return `version must be ${RECEIPT_VERSION}`;
  if (receipt.alg !== 'Ed25519') return 'alg must be "Ed25519"';
  if (receipt.keyId !== undefined && typeof receipt.keyId !== 'string') return 'keyId must be a string';
  const p = receipt.payload;
  if (typeof p !== 'object' || p === null || Array.isArray(p)) return 'payload must be an object';
  const payload = p as Record<string, unknown>;
  for (const field of ['action', 'reason', 'model', 'timestamp', 'previousHash', 'chainHash']) {
    if (typeof payload[field] !== 'string') return `payload.${field} must be a string`;
  }
  const { action, allowed, timestamp } = payload as ReceiptPayload;
  if (!ALLOWED_ACTIONS.includes(action) && !DENIED_ACTIONS.includes(action)) return 'payload.action is unknown';
  if (allowed !== ALLOWED_ACTIONS.includes(action)) return 'payload.allowed contradicts payload.action';
  if (!ISO_UTC.test(timestamp) || Number.isNaN(Date.parse(timestamp))) {
    return 'payload.timestamp must be an ISO 8601 UTC timestamp';
  }
  for (const field of ['previousHash', 'chainHash', 'requestHash']) {
    const value = payload[field];
    if (value === undefined && field === 'requestHash') continue;
    if (typeof value !== 'string' || !HEX_SHA256.test(value)) return `payload.${field} must be a hex SHA-256 digest`;
  }
  return null;
}

function signedBytes(receipt: Record<string, unknown>): Buffer {
  const { signature: _signature, ...unsigned } = receipt;
  return Buffer.from(canonicalJson(unsigned), 'utf8');
}

/** Creates a receipt. Intended for services that issue receipts and for tests. */
export function signReceipt(payload: ReceiptPayload, privateKey: KeyObject, keyId?: string): DecisionReceipt {
  if (privateKey.asymmetricKeyType !== 'ed25519') throw new TypeError('Expected an Ed25519 private key');
  const unsigned: UnsignedReceipt = {
    type: RECEIPT_TYPE,
    version: RECEIPT_VERSION,
    alg: 'Ed25519',
    ...(keyId === undefined ? {} : { keyId }),
    payload,
  };
  const problem = schemaError({ ...unsigned });
  if (problem) throw new TypeError(`Invalid receipt: ${problem}`);
  if (computeChainHash(payload) !== payload.chainHash) {
    throw new TypeError('Invalid receipt: payload.chainHash does not match the decision fields');
  }
  return { ...unsigned, signature: sign(null, signedBytes({ ...unsigned }), privateKey).toString('base64url') };
}

/**
 * Verifies a receipt offline. Receipt problems are returned as `{ valid: false }`.
 * An unusable `publicKey` is a configuration error and throws a TypeError.
 */
export function verifyReceipt(receipt: unknown, options: VerifyReceiptOptions): VerifyReceiptResult {
  const key = parsePublicKey(options.publicKey);
  const fail = (code: ReceiptErrorCode, message: string): VerifyReceiptResult => ({ valid: false, code, message });

  let parsed: Record<string, unknown>;
  let bytes: Buffer;
  try {
    const value: unknown = typeof receipt === 'string' ? JSON.parse(receipt) : receipt;
    if (typeof value !== 'object' || value === null || Array.isArray(value)) {
      return fail('MALFORMED_RECEIPT', 'Receipt must be a JSON object');
    }
    parsed = value as Record<string, unknown>;
    const problem = schemaError(parsed);
    if (problem) return fail('MALFORMED_RECEIPT', problem);
    bytes = signedBytes(parsed);
  } catch (error) {
    return fail('MALFORMED_RECEIPT', error instanceof Error ? error.message : String(error));
  }
  if (typeof parsed.signature !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(parsed.signature)) {
    return fail('MALFORMED_RECEIPT', 'signature must be 64 bytes as unpadded base64url');
  }
  if (!verify(null, bytes, key, Buffer.from(parsed.signature, 'base64url'))) {
    return fail('SIGNATURE_INVALID', 'Signature does not match the receipt and public key');
  }

  const verified = parsed as unknown as DecisionReceipt;
  const { payload } = verified;
  if (computeChainHash(payload) !== payload.chainHash) {
    return fail('CHAIN_HASH_MISMATCH', 'chainHash does not match the decision fields');
  }
  if (options.expectedKeyId !== undefined && verified.keyId !== options.expectedKeyId) {
    return fail('KEY_ID_MISMATCH', `Expected keyId "${options.expectedKeyId}"`);
  }
  if (options.expectedRequestHash !== undefined && payload.requestHash !== options.expectedRequestHash) {
    return fail('REQUEST_HASH_MISMATCH', 'Receipt was issued for a different request');
  }
  if (options.maxAgeMs !== undefined) {
    const age = (options.now ?? new Date()).getTime() - Date.parse(payload.timestamp);
    if (age > options.maxAgeMs) return fail('EXPIRED', `Receipt is ${age} ms old`);
    if (age < -(options.clockSkewMs ?? 60_000)) return fail('NOT_YET_VALID', 'Receipt timestamp is in the future');
  }
  return { valid: true, receipt: verified };
}
