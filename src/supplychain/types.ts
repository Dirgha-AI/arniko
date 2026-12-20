/**
 * Shared shapes for the self supply-chain checks.
 *
 * Every check answers with findings instead of throwing on the first problem,
 * so one run reports the whole state of the tree. A finding is an error when it
 * must stop a release, a warning when a person should look, and info when the
 * check only records what it saw.
 */

export type FindingSeverity = 'error' | 'warning' | 'info';

export interface CheckFinding {
  /** Stable id, `area/rule`, so a test and a CI log name the same thing. */
  rule: string;
  severity: FindingSeverity;
  message: string;
  file?: string;
  line?: number;
}

export interface CheckReport {
  /** True when no finding is an error. Warnings and info do not fail a check. */
  ok: boolean;
  findings: CheckFinding[];
}

export function makeReport(findings: CheckFinding[]): CheckReport {
  return { ok: !findings.some((finding) => finding.severity === 'error'), findings };
}
