/**
 * SLA classes.
 *
 * A class is not a priority word: it is the answer to "how soon does someone
 * have to look at this", derived from the factors that were scored. Triage is a
 * commitment Arniko can keep, because triage is under its control; the
 * remediation window is advisory, because the fix happens in the customer's code
 * and promising it would be a liability no scanner can engineer away.
 *
 * Both the class and the severity are reported, because they answer different
 * questions: severity says how bad the weakness is, the class says how soon it
 * needs attention given where the code sits.
 */

import { FACTOR_FLOOR, HIGH_BASE, INFORMATIONAL_BASE, MEDIUM_BASE, type RiskState } from './factors.js';

export type SlaClass = 'P0' | 'P1' | 'P2' | 'P3' | 'P4' | 'excluded';

export interface SlaTerms {
  /** Hours Arniko commits to triage the finding. `null`: no commitment. */
  triageHours: number | null;
  /** Advisory remediation window in hours. `null`: tracked, no deadline. */
  fixHours: number | null;
  /** What puts a finding in this class, in one line. */
  condition: string;
}

/** Worst first. The index orders classes; it is not a score. */
export const SLA_ORDER: SlaClass[] = ['P0', 'P1', 'P2', 'P3', 'P4', 'excluded'];

export const SLA_POLICY: Record<SlaClass, SlaTerms> = {
  P0: {
    triageHours: 4,
    fixHours: 7 * 24,
    condition: 'exploitable, internet-facing and in production',
  },
  P1: {
    triageHours: 24,
    fixHours: 30 * 24,
    condition: 'reachable and internet-facing',
  },
  P2: {
    triageHours: 5 * 24,
    fixHours: 90 * 24,
    condition: 'reachable, or present with a high base score',
  },
  P3: {
    triageHours: 30 * 24,
    fixHours: 180 * 24,
    condition: 'present with an unknown path, or a medium base score',
  },
  P4: {
    triageHours: null,
    fixHours: null,
    condition: 'unreachable, no deployment found, or informational',
  },
  excluded: {
    triageHours: null,
    fixHours: null,
    condition: 'not applicable to the stack; the excluding rule is cited',
  },
};

/**
 * The class a finding falls into, from the factors it was scored with.
 *
 * Checked most-dangerous first, except for the two conditions that are
 * measurements of absence: an unreachable finding and one with no deployment
 * found are tracked without a deadline whatever their base score says.
 */
export function classify(
  base: number,
  reachability: number,
  exposure: number,
  assetValue: number,
  state: RiskState
): SlaClass {
  if (state === 'not_applicable') return 'excluded';
  if (base < INFORMATIONAL_BASE) return 'P4';
  if (reachability <= FACTOR_FLOOR || exposure <= FACTOR_FLOOR) return 'P4';
  if (reachability >= 1 && exposure >= 1 && assetValue >= 1) return 'P0';
  if (reachability >= 0.8 && exposure >= 1) return 'P1';
  if (reachability >= 0.8 || (reachability >= 0.4 && base >= HIGH_BASE)) return 'P2';
  if (reachability >= 0.4 || base >= MEDIUM_BASE) return 'P3';
  return 'P4';
}

/** Deadline for a class's triage or remediation window, or `null` for none. */
export function slaDeadline(
  sla: SlaClass,
  from: Date,
  kind: 'triage' | 'fix' = 'triage'
): Date | null {
  const hours = kind === 'triage' ? SLA_POLICY[sla].triageHours : SLA_POLICY[sla].fixHours;
  if (hours === null) return null;
  return new Date(from.getTime() + hours * 60 * 60 * 1000);
}

/** The worse of two classes, for a scan-level summary. */
export function worstSla(a: SlaClass | 'none', b: SlaClass): SlaClass | 'none' {
  if (a === 'none') return b === 'excluded' ? a : b;
  if (b === 'excluded') return a;
  return SLA_ORDER.indexOf(b) < SLA_ORDER.indexOf(a) ? b : a;
}
