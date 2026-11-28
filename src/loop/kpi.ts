/**
 * The KPI arithmetic, computed only from what the two documents contain.
 *
 * A security KPI is easy to game and most are: "findings closed" rewards not
 * looking, "risk score down" rewards relabelling, "mean time to remediate"
 * rewards reporting only the easy ones. Three rules keep these honest.
 *
 * 1. **Every value is a fraction with its numerator and denominator printed.**
 *    A reader recomputes it. A bare number is not produced anywhere.
 * 2. **The denominator never shrinks with the finding count.** The movement
 *    denominator counts appearances and retirements, so emitting less does not
 *    lower it; the analysis denominator is the whole finding set, not the
 *    analysed subset.
 * 3. **A value is only comparable when the census held.** If the head document
 *    completed fewer scanners or registered fewer judges than the base, the
 *    number is still computed and marked not comparable, with the scanner or the
 *    judge named. A loop that reports a smaller number because it stopped
 *    looking is worse than no loop.
 *
 * The headline is `narrowingRate`: of everything that moved, how much moved from
 * a claimed route to a proven absence, with an analysis behind the claim.
 */

import type { FindingState } from '../contract/types.js';
import { scannersLost, type DocumentCensus } from './census.js';
import type { LoopTransition } from './transitions.js';

export interface Kpi {
  id: string;
  label: string;
  /** `ratio` is 0..1, `days` is a duration, `count` is an absolute number. */
  unit: 'ratio' | 'days' | 'count';
  value: number | null;
  /** The same measure on the base document, when it makes sense there. */
  previous: number | null;
  delta: number | null;
  numerator: number;
  denominator: number;
  /** False when the census moved; the value is printed and cannot be called progress. */
  comparable: boolean;
  /** What makes it not comparable, or what would move it without improving anything. */
  note: string;
}

/** Movements that count in the denominator: everything except a state that held. */
const MOVEMENT_KINDS = new Set([
  'narrowed_proven',
  'narrowed_excluded',
  'evidence_strengthened',
  'evidence_regressed',
  'escalated',
  'widened_new',
  'retired_observed',
  'retired_deleted_file',
  'retired_unverified',
  'retired_unobserved',
]);

function ratio(numerator: number, denominator: number): number | null {
  return denominator === 0 ? null : numerator / denominator;
}

function delta(value: number | null, previous: number | null): number | null {
  if (value === null || previous === null) return null;
  return value - previous;
}

/**
 * Why the numbers in this pair may not be compared, in one line. `null` when they may.
 *
 * The gate is the scanner census and nothing else. A lost analysis is not part of
 * it: an analysis that did not run turns a `reachable` into a `present`, which the
 * table already records as `evidence_regressed` and the analysis rate already
 * shows falling. Losing a scanner is different — the findings it would have made
 * do not exist in either column, so no rate in this file can see them go.
 */
export function comparability(base: DocumentCensus, head: DocumentCensus): string | null {
  const lostScanners = scannersLost(base, head);
  if (lostScanners.length === 0) return null;
  return `not comparable: ${lostScanners.join(', ')} completed on the base document and not on the head one`;
}

/** Median of a sorted-or-not list; `null` for an empty list. */
export function median(values: number[]): number | null {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const middle = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 1) return sorted[middle] ?? null;
  const low = sorted[middle - 1] ?? 0;
  const high = sorted[middle] ?? 0;
  return (low + high) / 2;
}

/**
 * Days between the two scans for every finding that became unreachable or was
 * excluded, plus the count of findings still claimed which do not have a value
 * yet. Those are reported as censored rather than dropped: a median over the
 * findings that happened to close first is a median over the easy ones.
 */
export function timeToNarrow(
  transitions: LoopTransition[],
  base: DocumentCensus,
  head: DocumentCensus,
): { days: number[]; median: number | null; censored: number } {
  const start = base.completedAt ? Date.parse(base.completedAt) : Number.NaN;
  const end = head.completedAt ? Date.parse(head.completedAt) : Number.NaN;
  const window = Number.isFinite(start) && Number.isFinite(end) ? (end - start) / 86_400_000 : null;

  const days: number[] = [];
  if (window !== null) {
    for (const transition of transitions) {
      if (!transition.countsForKpi) continue;
      if (transition.kind === 'narrowed_proven' || transition.kind === 'narrowed_excluded') {
        days.push(Math.max(0, window));
      }
    }
  }
  const censored = transitions.filter(
    (transition) =>
      transition.countsForKpi &&
      transition.state.head !== null &&
      (transition.state.head === 'reachable' || transition.state.head === 'exploitable'),
  ).length;
  return { days, median: median(days), censored };
}

export function loopKpis(transitions: LoopTransition[], base: DocumentCensus, head: DocumentCensus): Kpi[] {
  const gate = comparability(base, head);
  const comparable = gate === null;
  // A heuristic pairing is a fact about the documents (a finding left, another
  // arrived) but not a claim about what happened to one weakness, so it stays in
  // the denominator and out of the numerator. The denominator is every movement,
  // paired or not, strong or weak: it is what stops a loop from improving by
  // reporting less.
  const narrowedProven = transitions.filter(
    (transition) => transition.countsForKpi && transition.kind === 'narrowed_proven',
  ).length;
  const movements = transitions.filter((transition) => MOVEMENT_KINDS.has(transition.kind)).length;

  const determined = (census: DocumentCensus) => (census.findings === 0 ? null : census.determination / (census.findings * 3));
  const analysedRate = (census: DocumentCensus) => ratio(census.analysed, census.findings);
  const proof = (census: DocumentCensus) => ratio(census.states.exploitable, census.states.exploitable + census.states.reachable);
  const excluded = (census: DocumentCensus) => ratio(census.states.not_applicable, census.findings);
  const coverageKept = base.scanners.completedIds.filter((id) => head.scanners.completedIds.includes(id)).length;
  const retention = ratio(coverageKept, base.scanners.completedIds.length);
  const timing = timeToNarrow(transitions, base, head);

  const kpis: Kpi[] = [
    {
      id: 'narrowing_rate',
      label: 'Narrowing rate',
      unit: 'ratio',
      value: ratio(narrowedProven, movements),
      previous: null,
      delta: null,
      numerator: narrowedProven,
      denominator: movements,
      comparable,
      note: gate ?? 'narrowed by analysis over every movement, so reporting fewer findings cannot raise it',
    },
    {
      id: 'analysis_rate',
      label: 'Analysis rate',
      unit: 'ratio',
      value: analysedRate(head),
      previous: analysedRate(base),
      delta: delta(analysedRate(head), analysedRate(base)),
      numerator: head.analysed,
      denominator: head.findings,
      comparable,
      note: gate ?? 'findings the code graph settled over all findings, counting the ones it could not settle',
    },
    {
      id: 'proof_rate',
      label: 'Proof rate',
      unit: 'ratio',
      value: proof(head),
      previous: proof(base),
      delta: delta(proof(head), proof(base)),
      numerator: head.states.exploitable,
      denominator: head.states.exploitable + head.states.reachable,
      comparable,
      note: gate ?? 'demonstrated routes over routes claimed or demonstrated; dropping a claimed route lowers it with nothing proven',
    },
    {
      id: 'coverage_retention',
      label: 'Coverage retention',
      unit: 'ratio',
      value: retention,
      previous: null,
      delta: null,
      numerator: coverageKept,
      denominator: base.scanners.completedIds.length,
      comparable,
      note: gate ?? 'scanners completed on both documents over scanners completed on the base one',
    },
    {
      id: 'exclusion_share',
      label: 'Exclusion share',
      unit: 'ratio',
      value: excluded(head),
      previous: excluded(base),
      delta: delta(excluded(head), excluded(base)),
      numerator: head.states.not_applicable,
      denominator: head.findings,
      comparable,
      note: gate ?? `findings excluded by a named rule over all findings; ${head.exclusionRules.length} rule(s) carry the exclusions`,
    },
    {
      id: 'time_to_narrow',
      label: 'Time to narrowing',
      unit: 'days',
      value: timing.median,
      previous: null,
      delta: null,
      numerator: timing.days.length,
      denominator: timing.days.length + timing.censored,
      comparable,
      note:
        gate ??
        `days from the base scan to a proven narrowing, over the ${timing.days.length} that narrowed and the ${timing.censored} still claimed`,
    },
  ];

  // The determined share is reported separately from the analysis rate: a rule
  // can settle a finding without analysis, and the two must not be added up.
  const determinedHead = determined(head);
  const determinedBase = determined(base);
  kpis.push({
    id: 'determination_rate',
    label: 'Determination rate',
    unit: 'ratio',
    value: determinedHead,
    previous: determinedBase,
    delta: delta(determinedHead, determinedBase),
    numerator: head.determination,
    denominator: head.findings * 3,
    comparable,
    note: gate ?? 'settled weight over three per finding: scanner seen, analysis settled, or proof demonstrated',
  });

  return kpis;
}

export interface ClassRow {
  /** The primary key the finding carries: `cwe`, then `category`, then the scanner and rule. */
  key: string;
  findings: number;
  analysed: number;
  claimed: number;
  narrowed: number;
  appeared: number;
  retired: number;
}

/**
 * Findings by class, with the movement inside each class.
 *
 * Absolute counts, never shares alone: a class that shrinks because the scanner
 * stopped reporting it must not read as a class that got safer, and the one
 * comparison that matters is between the classes in the same pair.
 */
export function classCensus(transitions: LoopTransition[]): ClassRow[] {
  const rows = new Map<string, ClassRow>();
  const rowFor = (transition: LoopTransition): ClassRow => {
    const key =
      transition.finding.cwe ??
      (transition.finding.rule ? `${transition.finding.scanner}: ${transition.finding.rule}` : `${transition.finding.scanner}, no rule`);
    const existing = rows.get(key);
    if (existing) return existing;
    const created: ClassRow = { key, findings: 0, analysed: 0, claimed: 0, narrowed: 0, appeared: 0, retired: 0 };
    rows.set(key, created);
    return created;
  };

  for (const transition of transitions) {
    const row = rowFor(transition);
    if (transition.state.head) row.findings += 1;
    const head: FindingState | null = transition.state.head;
    if (head === 'reachable' || head === 'unreachable' || head === 'exploitable') row.analysed += 1;
    if (head === 'reachable' || head === 'exploitable') row.claimed += 1;
    if (transition.kind === 'narrowed_proven' || transition.kind === 'narrowed_excluded') row.narrowed += 1;
    if (transition.kind === 'widened_new') row.appeared += 1;
    if (transition.kind.startsWith('retired_')) row.retired += 1;
  }

  return [...rows.values()].sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
}
