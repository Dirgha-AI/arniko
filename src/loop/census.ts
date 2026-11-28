/**
 * What one scan document looked at, counted so two documents can be compared.
 *
 * Every loop KPI is a ratio, and a ratio improves when its denominator shrinks.
 * A scanner that stops running, a language the graph cannot parse, and a target
 * that lost a directory all shrink the denominator without fixing anything. The
 * census is the record of what was looked at, so the report can say whether a
 * number moved or the measurement did.
 *
 * Nothing here is inferred. A count comes from a field the contract already
 * carries: `scanners` for what ran, `coverage` for the denominators the document
 * declares, `findings` for states, `engine.judges` for the analysis that was
 * registered, and `stateSupport.ref` for the rules that excluded something.
 */

import { digest } from '../contract/canonical.js';
import type { ContractDocument, FindingState, ScannerEntry } from '../contract/types.js';
import { DETERMINATION, isAnalysed } from './states.js';

export interface ScannerCensus {
  requested: number;
  completed: number;
  skipped: number;
  failed: number;
  /** Ids that reported `completed`, sorted. */
  completedIds: string[];
  /** Every scanner that did not complete, with its own reason. */
  notCompleted: Array<{ id: string; status: 'skipped' | 'failed'; reason: string | null }>;
}

export interface DocumentCensus {
  /** `sha256:` over the canonical form of the whole document. */
  digest: string;
  scanId: string;
  completedAt: string | null;
  target: string | null;
  findings: number;
  /** Findings carrying a file and line, which are the ones the graph can be asked about. */
  located: number;
  determination: number;
  analysed: number;
  unknown: number;
  states: Record<FindingState, number>;
  scanners: ScannerCensus;
  /** Ids from `engine.judges`. Losing one is a loss of analysis, not of findings. */
  judges: string[];
  /** Distinct exclusion rules behind every `not_applicable` finding, sorted. */
  exclusionRules: string[];
}

export function censusOf(document: ContractDocument): DocumentCensus {
  const completed = document.scanners.filter((scanner) => scanner.status === 'completed');
  const notCompleted: ScannerCensus['notCompleted'] = [];
  for (const scanner of document.scanners) {
    if (scanner.status === 'completed') continue;
    notCompleted.push({ id: scanner.id, status: scanner.status, reason: scanner.reason });
  }

  const exclusionRules = new Set<string>();
  let located = 0;
  let determination = 0;
  let analysed = 0;
  for (const finding of document.findings) {
    if (finding.location) located += 1;
    determination += DETERMINATION[finding.state];
    if (isAnalysed(finding.state)) analysed += 1;
    if (finding.state === 'not_applicable') exclusionRules.add(finding.stateSupport.ref);
  }

  return {
    digest: documentDigest(document),
    scanId: document.scan.id,
    completedAt: document.scan.completedAt,
    target: document.scan.target.value,
    findings: document.findings.length,
    located,
    determination,
    analysed,
    unknown: document.states.unknown,
    states: { ...document.states },
    scanners: {
      requested: document.coverage.requested,
      completed: completed.length,
      skipped: document.coverage.skipped,
      failed: document.coverage.failed,
      completedIds: completed.map((scanner) => scanner.id).sort(),
      notCompleted: notCompleted.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)),
    },
    judges: document.engine.judges.map((judge) => judge.id).sort(),
    exclusionRules: [...exclusionRules].sort(),
  };
}

/** `sha256:` over the canonical document, so a stored digest identifies these exact bytes' meaning. */
export function documentDigest(document: ContractDocument): string {
  return digest(document);
}

export function scannerById(document: ContractDocument): Map<string, ScannerEntry> {
  return new Map(document.scanners.map((scanner) => [scanner.id, scanner]));
}

/** Scanners completed in `base` and not in `head`. Losing one narrows what the second scan could see. */
export function scannersLost(base: DocumentCensus, head: DocumentCensus): string[] {
  const kept = new Set(head.scanners.completedIds);
  return base.scanners.completedIds.filter((id) => !kept.has(id));
}

/** Judges registered in `base` and not in `head`. */
export function judgesLost(base: DocumentCensus, head: DocumentCensus): string[] {
  const kept = new Set(head.judges);
  return base.judges.filter((id) => !kept.has(id));
}
