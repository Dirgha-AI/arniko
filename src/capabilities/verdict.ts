/**
 * The one sentence a scan is allowed to say: findings, clean, or inconclusive.
 *
 * Clean requires positive evidence: every in-scope capability ran and either
 * produced findings or completed cleanly with no findings. A document without
 * a capability block (written before the block existed) is inconclusive, never
 * clean — the same rule that made a missing scanner binary non-clean.
 */

import type { Coverage } from '../contract/types.js';

export type ScanVerdict = 'findings' | 'clean' | 'inconclusive';

export interface VerdictInput {
  summary: { total: number };
  coverage: Coverage;
}

export function scanVerdict(document: VerdictInput): ScanVerdict {
  if (document.summary.total > 0) return 'findings';
  const coverage = document.coverage;
  const capabilities = coverage.capabilities;
  if (
    coverage.complete !== true ||
    !Array.isArray(capabilities) ||
    capabilities.length === 0 ||
    !Array.isArray(coverage.unverified) ||
    coverage.unverified.length > 0
  ) {
    return 'inconclusive';
  }
  // Defence in depth: even if a tampered document claims complete, every row
  // must itself be a verified outcome before the word "clean" is earned.
  const allVerified = capabilities.every(
    (capability) => capability.status === 'ran_clean' || capability.status === 'findings',
  );
  return allVerified ? 'clean' : 'inconclusive';
}
