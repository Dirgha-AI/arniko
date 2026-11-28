/**
 * Scoring a run: labels in, numbers out.
 *
 * The rules are stated once here so the report cannot drift from them:
 *
 * - **Recall** counts the cases a scanner was labelled responsible for. A
 *   scanner's denominator is the set of scorable cases where it appears in
 *   `expect`, so a case another tool owns never dilutes it.
 * - **Precision** counts every finding the scanner produced on every scorable
 *   tree it was given, matched against the label that tree carries. A finding on
 *   a safe twin is a false positive by construction: the fix is in the file.
 * - **A false negative is a case-level miss, and it is published.** The list of
 *   expected detections that did not happen is a first-class output, not a
 *   residual in a table.
 * - **A tree that checked nothing is excluded, not scored.** When every scanner
 *   a target needed failed or was skipped, the target is reported as excluded
 *   with the reason, so a missing database cannot read as perfect precision.
 */

import type { CorpusCase, Detection, FalseNegative, ScannerScore, ScoredFinding, StateAccuracy, TargetKind, TargetRun } from './types.js';
import { LINE_WINDOW } from './types.js';

/** How strong a claim a state is, for "what did the product say about this case". */
const STATE_RANK: Record<string, number> = {
  exploitable: 5,
  reachable: 4,
  present: 3,
  unreachable: 2,
  not_applicable: 1,
  unknown: 0,
};

interface Tally {
  expected: number;
  caught: number;
  truePositives: number;
  falsePositives: number;
  findings: number;
  unknown: number;
}

function emptyTally(): Tally {
  return { expected: 0, caught: 0, truePositives: 0, falsePositives: 0, findings: 0, unknown: 0 };
}

function ratio(numerator: number, denominator: number): number | null {
  return denominator === 0 ? null : numerator / denominator;
}

function detection(tally: Tally): Detection {
  const missed = tally.expected - tally.caught;
  const positive = tally.truePositives + tally.falsePositives;
  return {
    expected: tally.expected,
    caught: tally.caught,
    missed,
    recall: ratio(tally.caught, tally.expected),
    true_positives: tally.truePositives,
    false_positives: tally.falsePositives,
    precision: ratio(tally.truePositives, positive),
    findings: tally.findings,
    unknown: tally.unknown,
    unknown_rate: ratio(tally.unknown, tally.findings),
  };
}

/** Whether a finding lands on the vulnerability the label describes. */
export function matchesLabel(
  entry: CorpusCase,
  finding: { file: string | null; line: number | null; rule?: string | null },
): boolean {
  const spec = entry.label.vulnerable;
  if (!spec || finding.file === null) return false;
  if (!spec.files.includes(finding.file)) return false;
  // A label that names the rules the vulnerability is known by requires one of
  // them: being in the right file is not the same as detecting the bug.
  const rules = entry.label.rules;
  if (rules && rules.length > 0) {
    const reported = (finding.rule ?? '').toLowerCase();
    if (!rules.some((rule) => reported.includes(rule.toLowerCase()))) return false;
  }
  const lines = spec.lines?.[finding.file];
  if (!lines || lines.length === 0) return true;
  if (finding.line === null) return false;
  return lines.some((line) => Math.abs(line - finding.line!) <= LINE_WINDOW);
}

export interface ScoringInput {
  cases: CorpusCase[];
  runs: TargetRun[];
}

export interface Scoring {
  scanners: ScannerScore[];
  overall: Detection;
  /** The same cases, scored as "did Arniko catch this at all". */
  product: Detection;
  states: StateAccuracy;
  falseNegatives: FalseNegative[];
  exclusions: { case: string; target: TargetKind; reason: string }[];
  findings: ScoredFinding[];
}

export function scoreRun({ cases, runs }: ScoringInput): Scoring {
  const byId = new Map(cases.map((entry) => [entry.label.id, entry]));
  const perScanner = new Map<string, Tally>();
  const exclusions: { case: string; target: TargetKind; reason: string }[] = [];
  const excludedKeys = new Set<string>();
  const falseNegatives: FalseNegative[] = [];
  const productTally = emptyTally();
  const states: StateAccuracy = { judged: 0, exploitable: 0, reachable: 0, present: 0, unknown: 0, other: 0 };
  const findings: ScoredFinding[] = [];

  for (const run of runs) {
    const entry = byId.get(run.case);
    if (!entry) continue;
    const needed = run.kind === 'vulnerable' ? entry.label.expect : entry.label.scanners;
    const completed = run.scanners.filter((scanner) => scanner.status === 'completed').map((scanner) => scanner.id);
    const usable = needed.length > 0 ? needed.some((scanner) => completed.includes(scanner)) : completed.length > 0;
    if (!usable) {
      const stopped = run.scanners.filter((scanner) => needed.includes(scanner.id) || needed.length === 0);
      const reason = stopped.length > 0
        ? stopped.map((scanner) => `${scanner.id} ${scanner.status}${scanner.reason ? ` (${scanner.reason})` : ''}`).join('; ')
        : `no scanner ran (needed ${needed.join(', ') || 'any scanner'})`;
      exclusions.push({ case: run.case, target: run.kind, reason });
      excludedKeys.add(`${run.case}:${run.kind}`);
    }

    // A tree that is still usable can have lost one of its scanners: the other
    // completes, the run continues, and without this the failed scanner's
    // expectation would leave the denominator without a miss or an exclusion.
    if (usable) {
      for (const scanner of needed) {
        if (completed.includes(scanner)) continue;
        const stopped = run.scanners.find((candidate) => candidate.id === scanner);
        exclusions.push({
          case: run.case,
          target: run.kind,
          reason: stopped
            ? `${scanner} ${stopped.status}${stopped.reason ? ` (${stopped.reason})` : ''}`
            : `${scanner} was requested and did not report a status`,
        });
      }
    }

    for (const finding of run.findings) {
      const matched = run.kind === 'vulnerable' && matchesLabel(entry, finding);
      findings.push({ ...finding, matched });
      const tally = perScanner.get(finding.scanner) ?? emptyTally();
      tally.findings += 1;
      if (finding.state === 'unknown') tally.unknown += 1;
      if (matched) tally.truePositives += 1;
      else tally.falsePositives += 1;
      perScanner.set(finding.scanner, tally);
      productTally.findings += 1;
      if (finding.state === 'unknown') productTally.unknown += 1;
      if (matched) productTally.truePositives += 1;
      else productTally.falsePositives += 1;
    }
  }

  // Recall, and the misses that feed the published list. A case is scorable when
  // its vulnerable tree ran at least one of the scanners it expected.
  for (const entry of cases) {
    const run = runs.find((candidate) => candidate.case === entry.label.id && candidate.kind === 'vulnerable');
    if (!run || excludedKeys.has(`${entry.label.id}:vulnerable`)) continue;
    const matched = findings.filter((finding) => finding.case === entry.label.id && finding.matched);
    const completed = run.scanners.filter((scanner) => scanner.status === 'completed').map((scanner) => scanner.id);

    productTally.expected += 1;
    const caughtByAny = entry.label.expect.some((scanner) => matched.some((finding) => finding.scanner === scanner));
    if (caughtByAny) productTally.caught += 1;

    for (const scanner of entry.label.expect) {
      const tally = perScanner.get(scanner) ?? emptyTally();
      perScanner.set(scanner, tally);
      if (!completed.includes(scanner)) continue;
      tally.expected += 1;
      const hits = matched.filter((finding) => finding.scanner === scanner);
      if (hits.length > 0) {
        tally.caught += 1;
        continue;
      }
      const elsewhere = run.findings.filter((finding) => finding.scanner === scanner);
      falseNegatives.push({
        case: entry.label.id,
        category: entry.label.category,
        scanner,
        detail: elsewhere.length === 0
          ? `${scanner} completed and reported nothing in the tree`
          : `${scanner} reported ${elsewhere.length} finding(s) elsewhere: ${elsewhere
              .map((finding) => `${finding.file ?? '?'}:${finding.line ?? '?'} ${finding.state}`)
              .join(', ')}`,
      });
    }

    if (entry.label.reachable && caughtByAny) {
      const expectedHits = matched.filter((finding) => entry.label.expect.includes(finding.scanner));
      const best = (expectedHits.length > 0 ? expectedHits : matched).reduce((winner, finding) =>
        (STATE_RANK[finding.state] ?? 0) > (STATE_RANK[winner.state] ?? 0) ? finding : winner,
      );
      states.judged += 1;
      if (best.state === 'exploitable' || best.state === 'reachable' || best.state === 'present' || best.state === 'unknown') {
        states[best.state] += 1;
      } else {
        states.other += 1;
      }
    }
  }

  const scanners: ScannerScore[] = [...perScanner.keys()].sort().map((scanner) => {
    const tally = perScanner.get(scanner) ?? emptyTally();
    return {
      scanner,
      ...detection(tally),
      excluded: exclusions.filter((exclusion) => exclusion.target === 'vulnerable' && byId.get(exclusion.case)?.label.expect.includes(scanner)).length,
    };
  });

  const pooled = emptyTally();
  for (const tally of perScanner.values()) {
    pooled.expected += tally.expected;
    pooled.caught += tally.caught;
    pooled.truePositives += tally.truePositives;
    pooled.falsePositives += tally.falsePositives;
    pooled.findings += tally.findings;
    pooled.unknown += tally.unknown;
  }

  falseNegatives.sort((a, b) => a.case.localeCompare(b.case) || a.scanner.localeCompare(b.scanner));
  return {
    scanners,
    overall: detection(pooled),
    product: detection(productTally),
    states,
    falseNegatives,
    exclusions,
    findings: findings.sort(
      (a, b) =>
        a.case.localeCompare(b.case) ||
        a.target.localeCompare(b.target) ||
        a.scanner.localeCompare(b.scanner) ||
        (a.file ?? '').localeCompare(b.file ?? '') ||
        (a.line ?? 0) - (b.line ?? 0),
    ),
  };
}
