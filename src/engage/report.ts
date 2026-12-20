/**
 * Engagement report: every claim in the rendered report links to a receipt.
 *
 * A step record with no matching step receipt is never printed as a finding.
 * It is omitted from the claims table and named in `unverified`, so the reader
 * can see what was left out and why.
 */

import type { StepRecord } from './plan.js';
import type { EngagementReceiptRecord } from './receipt.js';

export interface ReportClaim {
  stepId: string;
  outcome: string;
  summary: string;
  receiptHash: string;
}

export interface RenderEngagementReportInput {
  engagementId: string;
  mandateDigest: string;
  records: readonly StepRecord[];
  receipts: readonly EngagementReceiptRecord[];
  /** Reserved for callers that render a fixed snapshot; output is always deterministic. */
  fixed?: boolean;
}

export interface RenderedEngagementReport {
  text: string;
  claims: ReportClaim[];
  unverified: string[];
}

const RECEIPT_HASH_PREFIX_LENGTH = 12;

function summarize(record: StepRecord): string {
  const result = record.result;
  if (result.outcome === 'inconclusive') {
    return `${result.reason}: ${result.detail}`;
  }
  return `${result.evidence.oracle} ${result.evidence.transcriptDigest}`;
}

function escapeCell(value: string): string {
  return value.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

export function renderEngagementReport(input: RenderEngagementReportInput): RenderedEngagementReport {
  const receiptByStepId = new Map<string, EngagementReceiptRecord>();
  for (const receipt of input.receipts) {
    if (receipt.kind !== 'step' || receipt.stepId === undefined) continue;
    if (!receiptByStepId.has(receipt.stepId)) receiptByStepId.set(receipt.stepId, receipt);
  }

  const claims: ReportClaim[] = [];
  const unverified: string[] = [];

  for (const record of input.records) {
    const receipt = receiptByStepId.get(record.stepId);
    if (receipt === undefined || receipt.hash.trim().length === 0) {
      unverified.push(record.stepId);
      continue;
    }
    claims.push({
      stepId: record.stepId,
      outcome: record.result.outcome,
      summary: summarize(record),
      receiptHash: receipt.hash,
    });
  }

  const lines: string[] = [];
  lines.push('# Engagement Report');
  lines.push('');
  lines.push(`- Engagement: \`${input.engagementId}\``);
  lines.push(`- Mandate digest: \`${input.mandateDigest}\``);
  lines.push('');
  lines.push('## Claims');
  lines.push('');
  if (claims.length === 0) {
    lines.push('No receipted claims.');
  } else {
    lines.push('| Step | Outcome | Summary | Receipt |');
    lines.push('|---|---|---|---|');
    for (const claim of claims) {
      lines.push(
        `| ${escapeCell(claim.stepId)} | ${escapeCell(claim.outcome)} | ${escapeCell(claim.summary)} | \`${claim.receiptHash.slice(0, RECEIPT_HASH_PREFIX_LENGTH)}\` |`,
      );
    }
  }
  if (unverified.length > 0) {
    lines.push('');
    lines.push(`Unverified steps (no receipt, omitted from claims): ${unverified.join(', ')}`);
  }
  lines.push('');

  return { text: lines.join('\n'), claims, unverified };
}

export function assertReportClaimsHaveReceipts(
  claims: readonly ReportClaim[],
): { ok: true } | { ok: false; missing: string[] } {
  const missing = claims
    .filter((claim) => typeof claim.receiptHash !== 'string' || claim.receiptHash.trim().length === 0)
    .map((claim) => claim.stepId);
  if (missing.length > 0) return { ok: false, missing };
  return { ok: true };
}
