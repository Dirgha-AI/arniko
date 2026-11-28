/**
 * What the CLI says about a run, and the one rule that decides whether it may
 * say anything about findings at all.
 *
 * Kept out of `cli.ts` so the rule can be tested without spawning the binary. It
 * is the line between an honest report and the false-clean output this path was
 * rewritten to remove.
 */

export interface RunReport {
  status: 'idle' | 'running' | 'completed' | 'failed';
  findings?: unknown[];
  error?: string;
  scanners?: Array<{ status: 'completed' | 'skipped' | 'failed'; findings: number }>;
}

/**
 * Whether the run checked anything at all.
 *
 * A report is `failed` for two different reasons: the scanner could not run, or
 * it ran and its findings could not be written. `src/orchestrator.ts` marks the
 * report failed on a persistence error and keeps the findings, so a failed
 * report that carries findings still examined the target and still counts.
 * Only a run where no scanner completed and no scanner found anything has
 * nothing to say about findings — and that is the one that must not pretend to
 * have found none.
 */
export function checkedNothing(report: RunReport): boolean {
  const scanners = report.scanners ?? [];
  return scanners.every((scanner) => scanner.status !== 'completed' && scanner.findings === 0);
}
