/**
 * Signed, chained scope receipts: append, chain, hash, sign, verify.
 */

import { createHash, generateKeyPairSync, sign as edSign, verify as edVerify } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { canonicalJson } from '../../src/contract/canonical.js';
import {
  createScopeReceiptLog,
  verifyScopeReceiptLog,
  type ScopeReceipt,
} from '../../src/scope/receipt.js';
import type { ScopeRequest, ScopeVerdict } from '../../src/scope/types.js';

const { publicKey, privateKey } = generateKeyPairSync('ed25519');

const REQUEST: ScopeRequest = {
  method: 'GET',
  host: 'api.example.com',
  path: '/api/users',
  port: 443,
  insecure: false,
};

const ALLOW: ScopeVerdict = { decision: 'allow', mandateDigest: 'sha256:' + 'a'.repeat(64) };
const DENY: ScopeVerdict = {
  decision: 'deny',
  reason: 'suffix-mismatch',
  detail: 'evil.tld is not under any suffix selector',
};

const ZERO_HASH = '0'.repeat(64);

function sha256Hex(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

function rehash(record: ScopeReceipt, overrides: Partial<ScopeReceipt>): ScopeReceipt {
  const changed = { ...record, ...overrides };
  const { hash: _hash, signature: _signature, ...body } = changed;
  return { ...changed, hash: sha256Hex(canonicalJson(body)) };
}

function fixedClock(): () => Date {
  let tick = 0;
  return () => new Date(Date.UTC(2026, 5, 1, 12, 0, tick++));
}

describe('scope receipt log', () => {
  it('chains allow and deny receipts with digests, timestamps and prevHash', () => {
    const log = createScopeReceiptLog({ now: fixedClock() });
    const first = log.append(ALLOW, REQUEST);
    const second = log.append(DENY, { ...REQUEST, host: 'evil.tld' });

    expect(first).toMatchObject({
      index: 0,
      at: '2026-06-01T12:00:00.000Z',
      mandateDigest: ALLOW.mandateDigest,
      decision: 'allow',
      prevHash: ZERO_HASH,
    });
    expect(first.reason).toBeUndefined();
    expect(first.hash).toMatch(/^[0-9a-f]{64}$/);
    expect(first.requestDigest).toBe(sha256Hex(canonicalJson(REQUEST)));
    expect(first.detailDigest).toBe(sha256Hex(''));

    expect(second).toMatchObject({
      index: 1,
      at: '2026-06-01T12:00:01.000Z',
      mandateDigest: '',
      decision: 'deny',
      reason: 'suffix-mismatch',
      prevHash: first.hash,
    });
    expect(second.detailDigest).toBe(sha256Hex(DENY.detail));
    expect(second.hash).not.toBe(first.hash);
    expect(log.records()).toHaveLength(2);
  });

  it('verifies an unsigned chain and recomputes each hash from canonical JSON', () => {
    const log = createScopeReceiptLog({ now: fixedClock() });
    const records = [log.append(ALLOW, REQUEST), log.append(DENY, REQUEST)];
    expect(verifyScopeReceiptLog(records)).toEqual({ ok: true });
  });

  it('hashes independently of object key insertion order', () => {
    const log = createScopeReceiptLog({ now: fixedClock() });
    const first = log.append(ALLOW, REQUEST);
    const second = log.append(ALLOW, {
      insecure: false,
      port: 443,
      path: '/api/users',
      host: 'api.example.com',
      method: 'GET',
    });
    expect(second.requestDigest).toBe(first.requestDigest);
  });

  it('names the first tampered record', () => {
    const log = createScopeReceiptLog({ now: fixedClock() });
    const records = [log.append(ALLOW, REQUEST), log.append(DENY, REQUEST), log.append(ALLOW, REQUEST)];
    const tampered = records.map((record, index) =>
      index === 1 ? ({ ...record, decision: 'allow' as const, mandateDigest: 'forged' } as ScopeReceipt) : record,
    );
    expect(verifyScopeReceiptLog(tampered)).toEqual({ ok: false, index: 1, reason: 'tamper' });
  });

  it('detects a reordered chain as reorder at the first moved record', () => {
    const log = createScopeReceiptLog({ now: fixedClock() });
    const records = [log.append(ALLOW, REQUEST), log.append(DENY, REQUEST), log.append(ALLOW, REQUEST)];
    const swapped = [records[1]!, records[0]!, records[2]!];
    expect(verifyScopeReceiptLog(swapped)).toEqual({ ok: false, index: 0, reason: 'reorder' });
  });

  it('detects a gap when a middle receipt is removed', () => {
    const log = createScopeReceiptLog({ now: fixedClock() });
    const records = [log.append(ALLOW, REQUEST), log.append(DENY, REQUEST), log.append(ALLOW, REQUEST)];
    const gapped = [records[0]!, records[2]!];
    expect(verifyScopeReceiptLog(gapped)).toEqual({ ok: false, index: 1, reason: 'gap' });
  });

  it('detects a broken prevHash link even when the record was rehashed', () => {
    const log = createScopeReceiptLog({ now: fixedClock() });
    const records = [log.append(ALLOW, REQUEST), log.append(DENY, REQUEST)];
    const relinked = [records[0]!, rehash(records[1]!, { prevHash: 'f'.repeat(64) })];
    expect(verifyScopeReceiptLog(relinked)).toEqual({ ok: false, index: 1, reason: 'reorder' });
  });

  it('signs the canonical bytes and verifies them with Ed25519', () => {
    const signedBytes: Uint8Array[] = [];
    const log = createScopeReceiptLog({
      now: fixedClock(),
      sign: (bytes) => {
        signedBytes.push(bytes);
        return edSign(null, bytes, privateKey);
      },
    });
    const record = log.append(ALLOW, REQUEST);
    expect(record.signature).toBeDefined();
    expect(record.signature).toMatch(/^[0-9a-f]{128}$/);

    const { hash: _hash, signature: _sig, ...body } = record;
    expect(Buffer.from(signedBytes[0]!)).toEqual(Buffer.from(canonicalJson(body), 'utf8'));

    const verifier = {
      verify: (bytes: Uint8Array, signature: Uint8Array) =>
        edVerify(null, bytes, publicKey, Buffer.from(signature)),
    };
    expect(verifyScopeReceiptLog([record], verifier)).toEqual({ ok: true });
  });

  it('refuses a bad signature', () => {
    const log = createScopeReceiptLog({
      now: fixedClock(),
      sign: (bytes) => edSign(null, bytes, privateKey),
    });
    const record = log.append(ALLOW, REQUEST);
    const badSig: ScopeReceipt = {
      ...record,
      signature: record.signature!.slice(0, -2) + '00',
    };
    const verifier = {
      verify: (bytes: Uint8Array, signature: Uint8Array) =>
        edVerify(null, bytes, publicKey, Buffer.from(signature)),
    };
    expect(verifyScopeReceiptLog([badSig], verifier)).toEqual({
      ok: false,
      index: 0,
      reason: 'bad-signature',
    });
  });

  it('fails closed on a signed receipt when no verifier is supplied', () => {
    const log = createScopeReceiptLog({
      now: fixedClock(),
      sign: (bytes) => edSign(null, bytes, privateKey),
    });
    const record = log.append(ALLOW, REQUEST);
    expect(verifyScopeReceiptLog([record])).toEqual({
      ok: false,
      index: 0,
      reason: 'bad-signature',
    });
  });
});
