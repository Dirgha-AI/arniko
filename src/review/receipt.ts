/**
 * The receipt: the artifact a person keeps and a second person can check.
 *
 * It binds the change, the scan document's digest, the graph build, the brief the
 * reviewer saw, every finding the verifier accepted, every candidate it refuted,
 * and the run's verdict into one small document. `sealReceipt` hashes the
 * document and records the receipt it follows, so a sequence of receipts is a
 * chain; `verifyReceipt` re-parses and re-hashes it with no network, no model and
 * no account.
 *
 * The SARIF projection comes from `src/exporters`, and the JSON from the
 * contract's canonical serialiser, so a receipt is not a third format with its
 * own rules. Nothing in this file decides whether a finding is real: it records
 * what the deterministic layer already decided.
 */

import { canonicalJsonPretty, digest } from '../contract/canonical.js';
import { SarifExporter } from '../exporters/sarif.js';
import type { ContractDocument, Severity } from '../contract/types.js';import {
  REVIEW_EXIT,
  REVIEW_RECEIPT_VERSION,
  ReceiptSchema,
  type Receipt,
  type ReviewVerdict,
  type ReviewedFinding,
} from './types.js';

export { REVIEW_RECEIPT_VERSION };

/** A finding that blocks: a proven route, or a confirmed one at high or above. */
function blocks(finding: ReviewedFinding): boolean {
  if (finding.state === 'exploitable' || finding.state === 'reachable') return true;
  if (finding.state !== 'present') return false;
  return finding.severity === 'critical' || finding.severity === 'high';
}

/** A model's `present` at high is a candidate, not a verdict; only a reachable claim blocks from a model. */
export function decidesVerdict(finding: ReviewedFinding): boolean {
  return finding.producer === 'model' && finding.state === 'present' ? false : blocks(finding);
}

export interface VerdictInput {
  available: boolean;
  units: number;
  unitsUnreviewed: number;
  /** True when the OSV pass could not answer for a package it was asked about. */
  dependenciesIncomplete?: boolean;
  findings: readonly ReviewedFinding[];
}

/**
 * The run's verdict.
 *
 * No reviewer, no verdict: `advisory_unavailable` is the only honest answer when
 * nobody reviewed the change, whatever the scanners found. A run that could not
 * read every unit is `incomplete`, not `pass`, because the units it never opened
 * are exactly where the defect would be. A dependency pass that could not reach
 * OSV is `incomplete` for the same reason: an unanswered package is not clean.
 */
export function decideVerdict(input: VerdictInput): ReviewVerdict {
  if (!input.available) return 'advisory_unavailable';
  if (input.unitsUnreviewed > 0) return 'incomplete';
  if (input.findings.some(decidesVerdict)) return 'blocked';
  // An unsettled candidate is not a pass. The receipt names it as `unknown`, and
  // the run says it could not finish rather than reading a silence as agreement.
  if (input.findings.some((finding) => finding.state === 'unknown')) return 'incomplete';
  if (input.dependenciesIncomplete === true) return 'incomplete';
  if (input.units === 0) return 'pass';
  return 'pass';
}

export function exitCodeFor(verdict: ReviewVerdict): number {
  switch (verdict) {
    case 'pass':
      return REVIEW_EXIT.pass;
    case 'blocked':
      return REVIEW_EXIT.blocked;
    case 'incomplete':
      return REVIEW_EXIT.incomplete;
    case 'advisory_unavailable':
      return REVIEW_EXIT.unavailable;
  }
}

export type UnsealedReceipt = Omit<Receipt, 'chain'>;

/**
 * Hash the receipt and link it to the one before.
 *
 * The digest covers the canonical form without `chain`, so re-sealing the same
 * document twice gives the same digest and an edited field changes it.
 */
export function sealReceipt(unsealed: UnsealedReceipt, previous: string | null = null): Receipt {
  const body: UnsealedReceipt = { ...unsealed, version: REVIEW_RECEIPT_VERSION };
  return {
    ...body,
    chain: { previous, digest: digest(body) },
  };
}

export type VerifyReceiptResult =
  | { ok: true; receipt: Receipt }
  | { ok: false; reason: string };

/**
 * Check a receipt offline: parse the shape, then re-hash the body.
 *
 * Parsing first matters. A digest over a document whose `verdict` is a string
 * this build does not define proves the bytes were not edited and nothing about
 * the review; the schema is what makes the words mean something.
 */
export function verifyReceipt(document: unknown): VerifyReceiptResult {
  const parsed = ReceiptSchema.safeParse(document);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    return {
      ok: false,
      reason: `the receipt does not have the ${REVIEW_RECEIPT_VERSION} shape: ${
        issue?.path.join('.') ?? '(root)'
      } ${issue?.message ?? 'does not validate'}`,
    };
  }
  const { chain, ...body } = parsed.data;
  const expected = digest(body);
  if (expected !== chain.digest) {
    return {
      ok: false,
      reason: `the receipt body hashes to ${expected}, not the recorded ${chain.digest}; the document was edited`,
    };
  }
  return {
    ok: true,
    receipt: { ...parsed.data, dependencies: parsed.data.dependencies ?? null },
  };
}

/** The receipt as the canonical JSON this repository writes everywhere else. */
export function receiptJson(receipt: Receipt): string {
  return `${canonicalJsonPretty(receipt)}\n`;
}

function severityLabel(severity: Severity): string {
  return severity.toUpperCase();
}

export function renderReceiptMarkdown(receipt: Receipt): string {
  const lines: string[] = [];
  lines.push(`# Arniko review receipt`);
  lines.push('');
  lines.push(`Verdict: **${receipt.verdict}**`);
  lines.push(
    `Change: ${receipt.change.base ?? '(no base)'}..${receipt.change.head} · ${receipt.change.files} file(s) · +${receipt.change.added} -${receipt.change.removed}`,
  );
  if (receipt.scan) {
    lines.push(`Scan: ${receipt.scan.document} · ${receipt.scan.sha256} · coverage ${receipt.scan.coverageComplete ? 'complete' : 'incomplete'}`);
  } else {
    lines.push('Scan: none ran.');
  }
  if (receipt.graph) {
    lines.push(`Graph: ${receipt.graph.provider} ${receipt.graph.version} · ${receipt.graph.status} · ${receipt.graph.files} file(s)`);
  } else {
    lines.push('Graph: not asked.');
  }
  if (receipt.dependencies) {
    const dependencies = receipt.dependencies;
    lines.push(
      `Dependencies: ${dependencies.source} · ${dependencies.status} · ${dependencies.queried} queried, ${dependencies.answered} answered, ${dependencies.failed} failed` +
        `${dependencies.cache.offline ? ' · offline/cache only' : ''}`,
    );
    if (dependencies.reason) lines.push(`  ${dependencies.reason}`);
    for (const finding of dependencies.findings) {
      lines.push(
        `  - [${severityLabel(finding.severity)}] ${finding.package.name}@${finding.package.version} — ${finding.id}` +
          `${finding.fixedIn.length > 0 ? ` · fixed in ${finding.fixedIn.join(', ')}` : ' · no fixed version recorded'}` +
          `${finding.origin ? ` · ${finding.origin.file}:${finding.origin.locator}` : ''}` +
          `${finding.sourceUrl ? ` · ${finding.sourceUrl}` : ''}`,
      );
    }
    for (const unknown of dependencies.unknown) {
      lines.push(`  - [unknown] ${unknown.package.name} — ${unknown.reason}`);
    }
  } else {
    lines.push('Dependencies: not run.');
  }
  lines.push(
    `Review: ${receipt.review.engine} · ${receipt.review.available ? 'available' : 'unavailable'} · ${receipt.review.units} unit(s), ${receipt.review.unitsUnreviewed} unreviewed · brief ${receipt.review.brief}`,
  );
  lines.push('');

  if (receipt.findings.length === 0) {
    lines.push('Findings: none in the units this review read.');
  } else {
    lines.push(`Findings (${receipt.findings.length})`);
    for (const finding of receipt.findings) {
      lines.push('');
      lines.push(
        `- [${finding.state}] ${severityLabel(finding.severity)} — ${finding.title} (${finding.file}:${finding.line})`,
      );
      lines.push(`  ${finding.reason}`);
      lines.push(`  quote ${finding.evidence.quote.status} at ${finding.file}:${finding.evidence.quote.locatedAt ?? finding.line}`);
      if (finding.evidence.proof) lines.push(`  ${finding.evidence.proof}`);
    }
  }

  if (receipt.refuted.length > 0) {
    lines.push('');
    lines.push(`Refuted candidates (${receipt.refuted.length})`);
    for (const refuted of receipt.refuted) lines.push(`- ${refuted.candidateId}: ${refuted.reason}`);
  }

  if (receipt.incomplete.length > 0) {
    lines.push('');
    lines.push('Incomplete');
    for (const item of receipt.incomplete) lines.push(`- ${item}`);
  }

  lines.push('');
  lines.push(`Receipt digest: ${receipt.chain.digest}`);
  if (receipt.chain.previous) lines.push(`Previous receipt: ${receipt.chain.previous}`);
  return `${lines.join('\n')}\n`;
}

/**
 * The head document as SARIF, through the one exporter that owns the projection.
 * The receipt names the same digest, so the two files cannot describe different
 * scans.
 */
export function receiptSarif(document: ContractDocument): string {
  return `${JSON.stringify(SarifExporter.exportContract(document), null, 2)}\n`;
}
