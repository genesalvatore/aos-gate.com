import assert from 'node:assert/strict';
import { createPublicKey, generateKeyPairSync, KeyObject } from 'node:crypto';
import { test } from 'node:test';
import {
  canonicalJson, computeChainHash, hashRequest, parsePublicKey, signReceipt, verifyReceipt, type ReceiptPayload,
} from '../src/index.ts';

const { publicKey, privateKey } = generateKeyPairSync('ed25519');
const jwk = publicKey.export({ format: 'jwk' });
const raw = Buffer.from(jwk.x!, 'base64url');

function payload(overrides: Partial<ReceiptPayload> = {}): ReceiptPayload {
  const base = {
    allowed: true, action: 'PASSED', reason: '', model: 'gpt-4o', timestamp: '2026-01-31T12:00:00.000Z',
    previousHash: '0'.repeat(64), ...overrides,
  };
  return { ...base, chainHash: computeChainHash(base) };
}
const codeOf = (receipt: unknown, options = {}) => {
  const result = verifyReceipt(receipt, { publicKey, ...options });
  return result.valid ? 'VALID' : result.code;
};

test('accepts every supported public key format', () => {
  const receipt = signReceipt(payload(), privateKey, 'k1');
  const keys = [
    publicKey, publicKey.export({ type: 'spki', format: 'pem' }) as string, jwk, JSON.stringify(jwk), raw, new Uint8Array(raw),
    raw.toString('hex'), raw.toString('hex').toUpperCase(), raw.toString('base64'), raw.toString('base64url'),
  ];
  for (const key of keys) assert.equal(verifyReceipt(receipt, { publicKey: key }).valid, true);
});

test('rejects private keys, other algorithms, and malformed keys', () => {
  const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey;
  const bad: unknown[] = [
    privateKey, privateKey.export({ type: 'pkcs8', format: 'pem' }), privateKey.export({ format: 'jwk' }), rsa,
    rsa.export({ type: 'spki', format: 'pem' }), 'nope', '', raw.subarray(1), null, {},
  ];
  for (const key of bad) assert.throws(() => parsePublicKey(key as any));
});

test('verifies JSON text and is independent of key order', () => {
  const receipt = signReceipt(payload({ extra: { b: 1, a: [true, null] } }), privateKey);
  assert.equal(codeOf(JSON.stringify(receipt)), 'VALID');
  const reordered = Object.fromEntries(Object.entries(receipt).reverse());
  assert.equal(codeOf(reordered), 'VALID');
});

test('verifies the RFC 8032 test key format', () => {
  const key = parsePublicKey('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a');
  assert.ok(key instanceof KeyObject);
  assert.equal(createPublicKey(key.export({ type: 'spki', format: 'pem' })).asymmetricKeyType, 'ed25519');
});

test('any field change invalidates the signature', () => {
  const receipt = signReceipt(payload({ reason: 'a' }), privateKey, 'k1');
  const changes = [
    { ...receipt, keyId: 'k2' },
    { ...receipt, added: 1 },
    { ...receipt, payload: { ...receipt.payload, reason: 'b' } },
    { ...receipt, payload: { ...receipt.payload, model: 'other' } },
    { ...receipt, payload: { ...receipt.payload, allowed: false, action: 'BLOCKED' } },
  ];
  for (const changed of changes) assert.equal(codeOf(changed), 'SIGNATURE_INVALID');
  const other = generateKeyPairSync('ed25519').publicKey;
  assert.equal(codeOf(receipt, { publicKey: other }), 'SIGNATURE_INVALID');
});

test('rejects malformed receipts', () => {
  const good = signReceipt(payload(), privateKey);
  const bad = [
    null, [], '{', { ...good, version: 2 }, { ...good, alg: 'none' }, { ...good, type: 'x' }, { ...good, signature: '' },
    { ...good, signature: `${good.signature}==` }, { ...good, payload: null }, { ...good, payload: { ...good.payload, allowed: false } },
    { ...good, payload: { ...good.payload, timestamp: 'yesterday' } }, { ...good, payload: { ...good.payload, chainHash: 'x' } },
    { ...good, payload: { ...good.payload, action: 'YOLO' } }, { ...good, keyId: 1 },
  ];
  for (const receipt of bad) assert.equal(codeOf(receipt), 'MALFORMED_RECEIPT');
});

test('signReceipt refuses inconsistent decisions', () => {
  assert.throws(() => signReceipt({ ...payload(), chainHash: 'f'.repeat(64) }, privateKey), /chainHash/);
  assert.throws(() => signReceipt(payload({ allowed: false }), privateKey), /contradicts/);
});

test('enforces key ID, request binding, and age', () => {
  const requestHash = hashRequest({ name: 'x', arguments: {} });
  const receipt = signReceipt(payload({ requestHash }), privateKey, 'k1');
  const at = (iso: string) => ({ maxAgeMs: 60_000, now: new Date(iso) });
  assert.equal(codeOf(receipt, { expectedKeyId: 'k1', expectedRequestHash: requestHash }), 'VALID');
  assert.equal(codeOf(receipt, { expectedKeyId: 'k2' }), 'KEY_ID_MISMATCH');
  assert.equal(codeOf(receipt, { expectedRequestHash: 'f'.repeat(64) }), 'REQUEST_HASH_MISMATCH');
  assert.equal(codeOf(receipt, at('2026-01-31T12:01:00.000Z')), 'VALID');
  assert.equal(codeOf(receipt, at('2026-01-31T12:01:00.001Z')), 'EXPIRED');
  assert.equal(codeOf(receipt, at('2026-01-31T11:58:00.000Z')), 'NOT_YET_VALID');
});

test('canonicalJson follows RFC 8785', () => {
  assert.equal(canonicalJson({ b: 1e21, a: [1.0, -0, '\u20ac\n'], '\ufb33': 1, '\ud83d\ude00': 2 }), '{"a":[1,0,"\u20ac\\n"],"b":1e+21,"\ud83d\ude00":2,"\ufb33":1}');
  assert.equal(canonicalJson({ a: undefined }), '{}');
  for (const bad of [NaN, Infinity, '\ud800', undefined, 1n, new Date(), [undefined]]) assert.throws(() => canonicalJson(bad), TypeError);
});
