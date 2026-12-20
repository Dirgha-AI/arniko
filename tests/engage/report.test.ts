import { describe, expect, it } from 'vitest';
import type { StepRecord } from '../../src/engage/plan.js';
import {
  buildEngagementReceipt,
  type EngagementReceiptRecord,
} from '../../src/engage/receipt.js';
import {
  assertReportClaimsHaveReceipts,
  renderEngagementReport,
} from '../../src/engage/report.js';

const fixedAt = () => new Date('2026-12-19T00:00:00.000Z');

const records: StepRecord[] = [
  {
    stepId: 'step-1',
    class: 'bola',
    result: {
      outcome: 'inconclusive',
      reason: 'no-discriminating-difference',
      detail: 'candidate matched baseline',
    },
    evidence: null,
  },
  {
    stepId: 'step-2',
    class: 'path-traversal',
    result: {
      outcome: 'inconclusive',
      reason: 'step-timed-out',
      detail: 'probe exceeded timeout',
    },
    evidence: null,
  },
];

function receiptsFor(stepIds: readonly string[]): EngagementReceiptRecord[] {
  return buildEngagementReceipt({
    mandateDigest: 'sha256:mandate',
    steps: stepIds.map((stepId) => ({ stepId, outcome: 'inconclusive' })),
    at: fixedAt,
  });
}

describe('engagement report', () => {
  it('contains each claim receipt hash prefix and links claims to receipts', () => {
    const receipts = receiptsFor(['step-1', 'step-2']);
    const report = renderEngagementReport({
      engagementId: 'eng-1',
      mandateDigest: 'sha256:mandate',
      records,
      receipts,
    });

    expect(report.claims).toHaveLength(2);
    expect(report.unverified).toEqual([]);
    for (const claim of report.claims) {
      const receipt = receipts.find((entry) => entry.kind === 'step' && entry.stepId === claim.stepId);
      expect(receipt).toBeDefined();
      expect(claim.receiptHash).toBe(receipt!.hash);
      expect(report.text).toContain(claim.receiptHash.slice(0, 12));
    }
    expect(report.text).toContain('eng-1');
    expect(report.text).toContain('sha256:mandate');
    expect(assertReportClaimsHaveReceipts(report.claims)).toEqual({ ok: true });
  });

  it('excludes a record with no receipt and lists it in unverified', () => {
    const receipts = receiptsFor(['step-1']);
    const report = renderEngagementReport({
      engagementId: 'eng-1',
      mandateDigest: 'sha256:mandate',
      records,
      receipts,
    });

    expect(report.claims.map((claim) => claim.stepId)).toEqual(['step-1']);
    expect(report.unverified).toEqual(['step-2']);
    expect(report.text).not.toContain('| step-2 |');
    expect(report.text).toMatch(/Unverified steps \(no receipt, omitted from claims\): step-2/);
  });

  it('omits the unverified line when every record has a receipt', () => {
    const receipts = receiptsFor(['step-1', 'step-2']);
    const report = renderEngagementReport({
      engagementId: 'eng-1',
      mandateDigest: 'sha256:mandate',
      records,
      receipts,
    });
    expect(report.text).not.toMatch(/Unverified steps/);
  });

  it('fails assertReportClaimsHaveReceipts when a hash is missing', () => {
    const receipts = receiptsFor(['step-1', 'step-2']);
    const report = renderEngagementReport({
      engagementId: 'eng-1',
      mandateDigest: 'sha256:mandate',
      records,
      receipts,
    });
    const tampered = report.claims.map((claim, index) =>
      index === 1 ? { ...claim, receiptHash: '' } : claim,
    );
    expect(assertReportClaimsHaveReceipts(tampered)).toEqual({
      ok: false,
      missing: ['step-2'],
    });
  });

  it('is deterministic for the same input', () => {
    const receipts = receiptsFor(['step-1', 'step-2']);
    const input = {
      engagementId: 'eng-1',
      mandateDigest: 'sha256:mandate',
      records,
      receipts,
    };
    const first = renderEngagementReport(input);
    const second = renderEngagementReport(input);
    expect(second).toEqual(first);
    expect(second.text).toBe(first.text);
  });
});
