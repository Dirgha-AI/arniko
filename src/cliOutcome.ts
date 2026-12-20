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

// ─── Exit codes ─────────────────────────────────────────────────────────────
//
// The contract `arniko scan`, `arniko ci` and `arniko verify` share (the same
// numbering the suite's other tools use):
//
//   0  pass: the run completed and nothing crossed its gate
//   1  findings: the gate tripped on a finding at/above its threshold
//   2  inconclusive: the run cannot support a pass or a finding verdict
//   3  usage/infra: the command could not run as asked (bad flags, an
//      unreadable baseline/VEX/policy file named by the caller)
//
// `evaluateScanGate` (`src/gates.ts`) still owns only the 0/1 gate decision;
// this module owns the final code, which also reads coverage, finding states
// and the proof layer. Keeping the gate pure preserves its thresholds exactly.

export const SCAN_EXIT = {
  pass: 0,
  findings: 1,
  inconclusive: 2,
  usage: 3,
} as const;

export interface ScanExitInput {
  /** The `--fail-on` gate tripped (`evaluateScanGate`). */
  gateTripped: boolean;
  /** The orchestrator marked the scan `failed` (after its scanners ran, or because none completed). */
  failed: boolean;
  /** No scanner completed and none found anything (`checkedNothing`). */
  nothingRan: boolean;
  /** Some requested scanners did not complete (`coverage.completed < coverage.requested`). */
  partialCoverage: boolean;
  /**
   * Every in-scope capability verified (`coverage.complete`). Omitted by
   * legacy callers; `false` forces inconclusive because a scan whose
   * capability coverage is incomplete cannot support a pass.
   */
  capabilitiesComplete?: boolean;
  /** Every live (non-suppressed) finding is `unknown`. See `isAllUnknown`. */
  allUnknown: boolean;
  /** `--prove` was requested and the proof layer was unavailable or inconclusive. */
  proofUnavailable: boolean;
}

/**
 * The final exit code for `arniko scan`. Precedence, deliberately:
 *
 * 1. A tripped gate is `1`, even over partial coverage or all-`unknown`
 *    findings: a finding the caller's own threshold names (including an
 *    explicit `unknown:<severity>` rule) is actionable evidence, and
 *    reclassifying it would invent a new threshold.
 * 2. Nothing ran is `2`, not `1`. The orchestrator already fails such a run
 *    with a named reason ("no scanner completed a scan: …", printed beside
 *    "Scan did not run"), and that reason is preserved verbatim; but absent
 *    evidence is inconclusive, not a finding and not a pass. This is the one
 *    deliberate change from the pre-contract behaviour, where it exited `1`.
 * 3. A scan that failed after its scanners ran (findings still reported,
 *    e.g. a policy file that was not applied) stays `1` when the gate did
 *    not trip: that is a failed run, and the existing named reason says why.
 *    The cause is not distinguished here — the orchestrator does not carry
 *    it structurally — so a missing policy file does not become `3` by
 *    string-matching the error.
 * 4. Otherwise partial coverage, all-`unknown` findings, or an unavailable
 *    proof layer where `--prove` was asked for are `2`: each means the
 *    absence of a tripping finding cannot be read as a clean result.
 */
export function scanExitCode(input: ScanExitInput): number {
  if (input.gateTripped) return SCAN_EXIT.findings;
  if (input.nothingRan) return SCAN_EXIT.inconclusive;
  if (input.failed) return SCAN_EXIT.findings;
  if (
    input.partialCoverage ||
    input.capabilitiesComplete === false ||
    input.allUnknown ||
    input.proofUnavailable
  ) {
    return SCAN_EXIT.inconclusive;
  }
  return SCAN_EXIT.pass;
}

/**
 * Whether every live finding is `unknown`: the analysis could not decide any
 * of them, so an untripped gate says "nothing crossed a threshold" about a
 * run that in fact decided nothing. Suppressed findings do not count — a
 * baseline or VEX exclusion is a decision already taken. An empty set is
 * not all-unknown: a clean completed scan is a pass, not an inconclusive.
 */
export function isAllUnknown(
  findings: ReadonlyArray<{ state: string; suppression?: unknown }>,
): boolean {
  const live = findings.filter((finding) => finding.suppression === null || finding.suppression === undefined);
  return live.length > 0 && live.every((finding) => finding.state === 'unknown');
}
