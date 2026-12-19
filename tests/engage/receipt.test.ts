import { describe, expect, it } from 'vitest';
import {
  buildEngagementReceipt,
  redactReceiptForReport,
  verifyEngagementReceipt,
  type EngagementReceiptRecord,
} from '../../src/engage/receipt.js';

const fixedAt = () => new Date('2026-12-19T00:00:00.000Z');

const steps = [
  { stepId: 'step-1', outcome: 'proved', evidenceDigest: 'sha256:aaa' },
  { stepId: 'step-2', outcome: 'inconclusive', reason: 'no signal' },
  { stepId: 'step-3', outcome: 'skipped', reason: 'budget exhausted' },
] as const;

function build(): EngagementReceiptRecord[] {
  return buildEngagementReceipt({ mandateDigest: 'sha256:mandate', steps, at: fixedAt });
}

describe('engagement receipt chain', () => {
  it('builds deterministically: same input twice gives identical hashes', () => {
    const first = build();
    const second = build();
    expect(second).toEqual(first);
    expect(first.map((record) => record.hash)).toEqual(second.map((record) => record.hash));
  });

  it('builds one mandate record followed by one record per step, chained from genesis', () => {
    const records = build();
    expect(records).toHaveLength(1 + steps.length);
    expect(records.map((record) => record.kind)).toEqual(['mandate', 'step', 'step', 'step']);
    expect(records[0]!.prevHash).toBe('0'.repeat(64));
    for (let i = 1; i < records.length; i += 1) {
      expect(records[i]!.prevHash).toBe(records[i - 1]!.hash);
      expect(records[i]!.index).toBe(i);
    }
    expect(records[1]!.stepId).toBe('step-1');
  });

  it('verifies an untampered chain', () => {
    expect(verifyEngagementReceipt(build())).toEqual({ ok: true });
  });

  it('fails verification naming the index when a payload digest is tampered with', () => {
    const records = build();
    records[2] = { ...records[2]!, payloadDigest: 'f'.repeat(64) };
    const result = verifyEngagementReceipt(records);
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.index).toBe(2);
      expect(result.reason).toMatch(/tamper|hash/i);
    }
  });

  it('fails verification when a record body is edited to change an outcome-linked field', () => {
    const records = build();
    records[1] = { ...records[1]!, stepId: 'step-tampered' };
    const result = verifyEngagementReceipt(records);
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.index).toBe(1);
  });

  it('fails verification when two records are reordered', () => {
    const records = build();
    const swapped = [records[0]!, records[2]!, records[1]!, records[3]!];
    const result = verifyEngagementReceipt(swapped);
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.index).toBe(1);
  });

  it('fails verification when a record is removed', () => {
    const records = build();
    const gap = [records[0]!, records[2]!, records[3]!];
    const result = verifyEngagementReceipt(gap);
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.index).toBe(1);
  });

  it('fails verification when prevHash is wrong', () => {
    const records = build();
    records[1] = { ...records[1]!, prevHash: '1'.repeat(64) };
    const result = verifyEngagementReceipt(records);
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.index).toBe(1);
  });

  it('redacts payload details but keeps index, kind, stepId, hash and prevHash', () => {
    const records = build();
    const redacted = redactReceiptForReport(records);
    expect(redacted).toHaveLength(records.length);
    for (const [i, entry] of redacted.entries()) {
      expect(entry).toEqual({
        index: records[i]!.index,
        kind: records[i]!.kind,
        ...(records[i]!.stepId !== undefined ? { stepId: records[i]!.stepId } : {}),
        hash: records[i]!.hash,
        prevHash: records[i]!.prevHash,
      });
      expect(entry).not.toHaveProperty('payloadDigest');
      expect(entry).not.toHaveProperty('mandateDigest');
      expect(entry).not.toHaveProperty('at');
    }
  });
});
