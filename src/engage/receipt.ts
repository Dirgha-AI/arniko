/**
 * Engagement receipt chain: a tamper-evident record of what an engagement did.
 *
 * Each record is chained to the previous one by hash. The hash is taken over
 * the canonical JSON of the record without its own `hash` field, so any edit to
 * a payload digest, step id, timestamp or link breaks verification at that
 * exact index. The payload itself is not stored in the chain; only its digest
 * is, so the chain can be shared as a public summary after redaction.
 */

import { createHash } from 'node:crypto';
import { canonicalJson } from '../contract/canonical.js';

export interface EngagementReceiptRecord {
  index: number;
  at: string;
  kind: 'mandate' | 'step' | 'verdict';
  stepId?: string;
  mandateDigest: string;
  payloadDigest: string;
  prevHash: string;
  hash: string;
}

/** The prevHash of the first record in a chain. */
export const RECEIPT_GENESIS_PREV_HASH = '0'.repeat(64);

function sha256Hex(value: unknown): string {
  return createHash('sha256').update(canonicalJson(value), 'utf8').digest('hex');
}

/** Hash of a record over its canonical JSON without the `hash` field. */
export function receiptRecordHash(record: Omit<EngagementReceiptRecord, 'hash'>): string {
  return sha256Hex(record);
}

export interface ReceiptStepInput {
  stepId: string;
  outcome: string;
  reason?: string;
  evidenceDigest?: string;
}

export interface BuildEngagementReceiptInput {
  mandateDigest: string;
  steps: readonly ReceiptStepInput[];
  at?: () => Date;
}

function stepPayloadDigest(step: ReceiptStepInput): string {
  const payload: Record<string, unknown> = {
    stepId: step.stepId,
    outcome: step.outcome,
  };
  if (step.reason !== undefined) payload.reason = step.reason;
  if (step.evidenceDigest !== undefined) payload.evidenceDigest = step.evidenceDigest;
  return sha256Hex(payload);
}

export function buildEngagementReceipt(input: BuildEngagementReceiptInput): EngagementReceiptRecord[] {
  const clock = input.at ?? (() => new Date());
  const at = clock().toISOString();
  const records: EngagementReceiptRecord[] = [];

  const append = (
    kind: EngagementReceiptRecord['kind'],
    payloadDigest: string,
    stepId?: string,
  ): void => {
    const index = records.length;
    const prevHash = index === 0 ? RECEIPT_GENESIS_PREV_HASH : records[index - 1]!.hash;
    const base: Omit<EngagementReceiptRecord, 'hash'> = {
      index,
      at,
      kind,
      ...(stepId !== undefined ? { stepId } : {}),
      mandateDigest: input.mandateDigest,
      payloadDigest,
      prevHash,
    };
    records.push({ ...base, hash: receiptRecordHash(base) });
  };

  append('mandate', sha256Hex({ mandateDigest: input.mandateDigest }));
  for (const step of input.steps) {
    append('step', stepPayloadDigest(step), step.stepId);
  }
  return records;
}

export type ReceiptVerification =
  | { ok: true }
  | { ok: false; index: number; reason: string };

/**
 * Recompute every hash and link. Names the first record that does not match:
 * a reorder or gap shows up as an index mismatch, a broken link as a prevHash
 * mismatch, and any edit to the record body as a hash mismatch.
 */
export function verifyEngagementReceipt(
  records: readonly EngagementReceiptRecord[],
): ReceiptVerification {
  let previousHash = RECEIPT_GENESIS_PREV_HASH;
  for (let position = 0; position < records.length; position += 1) {
    const record = records[position]!;
    if (record.index !== position) {
      return {
        ok: false,
        index: position,
        reason: `record at position ${position} has index ${record.index}: the chain has a gap or was reordered`,
      };
    }
    if (record.prevHash !== previousHash) {
      return {
        ok: false,
        index: record.index,
        reason: `record ${record.index} has prevHash ${record.prevHash}, expected ${previousHash}: the chain link is broken`,
      };
    }
    const { hash, ...body } = record;
    const recomputed = receiptRecordHash(body);
    if (recomputed !== hash) {
      return {
        ok: false,
        index: record.index,
        reason: `record ${record.index} hash does not match its contents: the record was tampered with`,
      };
    }
    previousHash = hash;
  }
  return { ok: true };
}

export interface RedactedReceiptRecord {
  index: number;
  kind: EngagementReceiptRecord['kind'];
  stepId?: string;
  hash: string;
  prevHash: string;
}

/** A public summary: chain links and hashes only, no payload digests or timestamps. */
export function redactReceiptForReport(
  records: readonly EngagementReceiptRecord[],
): RedactedReceiptRecord[] {
  return records.map((record) => ({
    index: record.index,
    kind: record.kind,
    ...(record.stepId !== undefined ? { stepId: record.stepId } : {}),
    hash: record.hash,
    prevHash: record.prevHash,
  }));
}
