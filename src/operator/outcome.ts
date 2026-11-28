/**
 * The one place a scan attempt becomes a verdict on a custom resource.
 *
 * The defect this file exists for: a scan that could not run reporting as a scan
 * that ran and found nothing. Three inputs reach `deriveOutcome` — the run's
 * terminal status, its per-scanner reports, and its findings — and no
 * combination of them produces `Succeeded` with a zero that a reader can mistake
 * for a clean target.
 *
 * `checkedNothing` is the rule, imported rather than restated. A second
 * definition of "this run examined nothing" would drift from the first, and the
 * drift would be invisible until a customer trusted the wrong one.
 */

import { checkedNothing } from '../cliOutcome.js';
import type { ScannerReport } from '../types/index.js';
import type { LastRun, Condition } from './crd.js';

export interface ScanAttempt {
  scanId: string | null;
  /** The run's own terminal status, before any interpretation. */
  status: 'completed' | 'failed';
  error?: string | null;
  scanners: ScannerReport[];
  findings: Array<{ severity: string }>;
  startedAt: Date;
  completedAt: Date;
  durationMs: number;
}

export type OutcomeReason = 'ScanCompleted' | 'ScanFailed' | 'NothingAnalysed';

export interface Outcome {
  phase: 'Succeeded' | 'Failed';
  reason: OutcomeReason;
  message: string;
  lastRun: LastRun;
}

function countScanners(reports: ScannerReport[]): LastRun['scanners'] {
  const counts = { completed: 0, skipped: 0, failed: 0 };
  for (const report of reports) counts[report.status] += 1;
  return counts;
}

/**
 * What one attempt amounts to.
 *
 * Order matters. A failed run in which no scanner completed is reported as
 * `NothingAnalysed`, because that is the more specific fact: the failure is the
 * reason there is no result, and saying only "failed" would leave the reader
 * guessing whether the target was examined.
 */
export function deriveOutcome(attempt: ScanAttempt): Outcome {
  const scanners = countScanners(attempt.scanners);
  // `checkedNothing` reads the scanner reports. A finding that exists proves a
  // scanner looked, whatever its report says, so both have to agree before a run
  // is called one that examined nothing. Without the second half, a run whose
  // reports were lost would have its findings discarded as "not analysed".
  const nothingAnalysed =
    checkedNothing({ status: attempt.status, findings: attempt.findings, scanners: attempt.scanners }) &&
    attempt.findings.length === 0;
  const analysed = !nothingAnalysed;

  const findings = analysed
    ? {
        total: attempt.findings.length,
        bySeverity: attempt.findings.reduce<Record<string, number>>((counts, finding) => {
          counts[finding.severity] = (counts[finding.severity] ?? 0) + 1;
          return counts;
        }, {}),
      }
    : null;

  const lastRun: LastRun = {
    scanId: attempt.scanId,
    startedAt: attempt.startedAt.toISOString(),
    completedAt: attempt.completedAt.toISOString(),
    durationMs: attempt.durationMs,
    findings,
    analysed,
    scanners,
  };

  if (nothingAnalysed) {
    lastRun.error = attempt.error ?? 'no scanner completed and none reported a finding';
    return {
      phase: 'Failed',
      reason: 'NothingAnalysed',
      message: `no scanner examined the target: ${scanners.completed} completed, ${scanners.skipped} skipped, ${scanners.failed} failed`,
      lastRun,
    };
  }

  if (attempt.status === 'failed') {
    // Some scanners did run and their findings are the record of what they saw.
    // The run still failed, and the resource says both.
    lastRun.partial = true;
    if (attempt.error) lastRun.error = attempt.error;
    return {
      phase: 'Failed',
      reason: 'ScanFailed',
      message: attempt.error ?? 'the scan failed after some scanners reported',
      lastRun,
    };
  }

  return {
    phase: 'Succeeded',
    reason: 'ScanCompleted',
    message: `the scan completed with ${scanners.completed} of ${attempt.scanners.length} scanners: ${findings!.total} findings`,
    lastRun,
  };
}

/** The `ScanSucceeded` condition for an outcome. `Ready` mirrors it. */
export function conditionsFor(outcome: Outcome, at: Date): Condition[] {
  const stamp = at.toISOString();
  const succeeded = outcome.phase === 'Succeeded';
  const condition: Condition = {
    type: 'ScanSucceeded',
    status: succeeded ? 'True' : 'False',
    reason: outcome.reason,
    message: outcome.message,
    lastTransitionTime: stamp,
  };
  return [condition, { ...condition, type: 'Ready' }];
}

/** A condition for a resource the operator refuses to scan, with the reason why. */
export function refusalConditions(reason: string, message: string, at: Date): Condition[] {
  const condition: Condition = {
    type: 'ScanSucceeded',
    status: 'False',
    reason,
    message,
    lastTransitionTime: at.toISOString(),
  };
  return [condition, { ...condition, type: 'Ready' }];
}
