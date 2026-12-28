#!/usr/bin/env node
/**
 * Join the baseline and final arniko-secrets findings on the 101-repository
 * fleet corpus, per finding id.
 *
 *   node --import tsx scripts/secrets-fleet101-join.ts \
 *     --out benchmark/secrets-fleet101/join.json
 *
 *   node --import tsx scripts/secrets-fleet101-join.ts --check
 *
 * The baseline is the SANC-374 rerun detection labels joined to the SANC-361
 * verified true-positive list and the SANC-374 rerun model labels; the final is
 * the SANC-407 branch scan at the same pinned commits. A baseline finding is
 * `preserved_exact_line` when the final scan reports the same repository, path,
 * line and rule, `suppressed` or `no_match` when it does not (named in
 * `outcomes.json`), and `not_applicable_test_path` when the baseline itself
 * excluded it as a test path. A final finding with no baseline match is `new`.
 * No secret value is read or written.
 */

import { readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO = fileURLToPath(new URL('..', import.meta.url));
const FLEET101 = join(REPO, 'benchmark', 'secrets-fleet101');

export interface BaselineRow {
  finding_id: string;
  repo_id: string;
  full_name: string;
  commit: string;
  rule: string;
  path: string;
  line: number;
  state: string | null;
  det_label: string;
  det_reason: string | null;
  det_confidence: string | null;
  det_rule: string | null;
  baseline_label: 'not_applicable' | 'false_positive' | 'true_positive' | 'new';
  baseline_source: string;
  model_label: string | null;
  model_confidence: string | null;
  model_reason: string | null;
}

export interface FinalRow {
  repo_id: string;
  full_name: string;
  commit: string;
  rule: string;
  state: string;
  path: string;
  line: number;
  exclusion: string | null;
}

export interface OutcomeRow {
  finding_id: string;
  status: 'suppressed' | 'no_match';
  suppression: string | null;
  explanation: string;
}

export interface JoinBaselineRow {
  finding_id: string;
  repo_id: string;
  full_name: string;
  rule: string;
  path: string;
  line: number;
  baseline_label: BaselineRow['baseline_label'];
  baseline_source: string;
  model_label: string | null;
  status: 'not_applicable_test_path' | 'preserved_exact_line' | 'suppressed' | 'no_match';
  final_rule: string | null;
  final_line: number | null;
  final_state: string | null;
  final_exclusion: string | null;
  suppression: string | null;
  explanation: string;
}

export interface JoinFinalRow {
  repo_id: string;
  full_name: string;
  rule: string;
  path: string;
  line: number;
  state: string;
  exclusion: string | null;
  baseline_finding_id: string | null;
  status: 'preserved' | 'new';
}

export interface JoinSummary {
  baseline_total: number;
  baseline_not_applicable: number;
  baseline_judged: number;
  baseline_labels: { true_positive: number; false_positive: number; new: number };
  final_total: number;
  preserved_exact: number;
  baseline_true_positive_preserved: number;
  baseline_true_positive_not_reported: number;
  baseline_false_positive: number;
  baseline_new: number;
  final_new: number;
  final_preserved: number;
}

export interface Join {
  schema: string;
  summary: JoinSummary;
  baseline: JoinBaselineRow[];
  final: JoinFinalRow[];
}

export function findingKey(row: { repo_id: string; path: string; line: number; rule: string }): string {
  return `${row.repo_id}\u0000${row.path}\u0000${row.line}\u0000${row.rule}`;
}

export function joinFleet(baseline: BaselineRow[], final: FinalRow[], outcomes: OutcomeRow[]): Join {
  const outcomeById = new Map(outcomes.map((row) => [row.finding_id, row]));
  const baselineIds = new Set<string>();
  for (const row of baseline) {
    if (baselineIds.has(row.finding_id)) throw new Error(`duplicate baseline finding ${row.finding_id}`);
    baselineIds.add(row.finding_id);
  }

  // A final location can hold more than one finding (two values on one line),
  // so matching is by multiplicity: each final row consumes at most one judged
  // baseline row at the same repository, path, line and rule.
  const judgedByKey = new Map<string, BaselineRow[]>();
  for (const row of baseline) {
    if (row.baseline_label === 'not_applicable') continue;
    const key = findingKey(row);
    const queue = judgedByKey.get(key) ?? [];
    queue.push(row);
    judgedByKey.set(key, queue);
  }
  const preservedBy = new Map<string, FinalRow>();
  const finalRows: JoinFinalRow[] = final.map((row) => {
    const queue = judgedByKey.get(findingKey(row));
    const hit = queue?.shift();
    if (hit !== undefined) preservedBy.set(hit.finding_id, row);
    return {
      repo_id: row.repo_id,
      full_name: row.full_name,
      rule: row.rule,
      path: row.path,
      line: row.line,
      state: row.state,
      exclusion: row.exclusion,
      baseline_finding_id: hit?.finding_id ?? null,
      status: hit !== undefined ? ('preserved' as const) : ('new' as const),
    };
  });

  const baselineRows: JoinBaselineRow[] = baseline.map((row) => {
    const base = {
      finding_id: row.finding_id,
      repo_id: row.repo_id,
      full_name: row.full_name,
      rule: row.rule,
      path: row.path,
      line: row.line,
      baseline_label: row.baseline_label,
      baseline_source: row.baseline_source,
      model_label: row.model_label,
    };
    if (row.baseline_label === 'not_applicable') {
      return {
        ...base,
        status: 'not_applicable_test_path' as const,
        final_rule: null,
        final_line: null,
        final_state: null,
        final_exclusion: null,
        suppression: null,
        explanation: 'Test-path exclusion: not_applicable in the baseline and not reported in the final scan.',
      };
    }
    const hit = preservedBy.get(row.finding_id);
    if (hit !== undefined) {
      return {
        ...base,
        status: 'preserved_exact_line' as const,
        final_rule: hit.rule,
        final_line: hit.line,
        final_state: hit.state,
        final_exclusion: hit.exclusion,
        suppression: null,
        explanation: 'Reported at the same repository, path, line and rule in the final scan.',
      };
    }
    const outcome = outcomeById.get(row.finding_id);
    if (outcome === undefined) throw new Error(`no outcome recorded for baseline finding ${row.finding_id}`);
    return {
      ...base,
      status: outcome.status,
      final_rule: null,
      final_line: null,
      final_state: null,
      final_exclusion: null,
      suppression: outcome.suppression,
      explanation: outcome.explanation,
    };
  });

  const baselineCount = (predicate: (row: JoinBaselineRow) => boolean): number => baselineRows.filter(predicate).length;
  const baselineLabelCount = (label: BaselineRow['baseline_label']): number =>
    baseline.filter((row) => row.baseline_label === label).length;
  const preserved = baselineCount((row) => row.status === 'preserved_exact_line');
  const finalPreserved = finalRows.filter((row) => row.status === 'preserved').length;
  if (preserved !== finalPreserved) {
    throw new Error(`preserved count disagrees: baseline side ${preserved}, final side ${finalPreserved}`);
  }
  const summary: JoinSummary = {
    baseline_total: baselineRows.length,
    baseline_not_applicable: baselineLabelCount('not_applicable'),
    baseline_judged: baselineRows.length - baselineLabelCount('not_applicable'),
    baseline_labels: {
      true_positive: baselineLabelCount('true_positive'),
      false_positive: baselineLabelCount('false_positive'),
      new: baselineLabelCount('new'),
    },
    final_total: finalRows.length,
    preserved_exact: preserved,
    baseline_true_positive_preserved: baselineCount(
      (row) => row.baseline_label === 'true_positive' && row.status === 'preserved_exact_line'
    ),
    baseline_true_positive_not_reported: baselineCount(
      (row) => row.baseline_label === 'true_positive' && row.status !== 'preserved_exact_line'
    ),
    baseline_false_positive: baselineLabelCount('false_positive'),
    baseline_new: baselineLabelCount('new'),
    final_new: finalRows.filter((row) => row.status === 'new').length,
    final_preserved: finalPreserved,
  };
  return { schema: 'arniko.secrets-fleet101.join/1', summary, baseline: baselineRows, final: finalRows };
}

/** Recompute the join and compare it with the committed document; empty means a pass. */
export function validateJoin(join: Join, baseline: BaselineRow[], final: FinalRow[], outcomes: OutcomeRow[]): string[] {
  const problems: string[] = [];
  const expected = joinFleet(baseline, final, outcomes);
  if (JSON.stringify(expected) !== JSON.stringify(join)) problems.push('join does not recompute from baseline, final and outcomes');
  const ids = new Set(join.baseline.map((row) => row.finding_id));
  if (ids.size !== join.baseline.length) problems.push('baseline finding ids are not unique');
  if (join.baseline.length !== baseline.length) problems.push('baseline rows do not cover every baseline finding');
  if (join.final.length !== final.length) problems.push('final rows do not cover every final finding');
  for (const row of join.baseline) {
    if (row.status === 'preserved_exact_line' && (row.final_rule === null || row.final_line === null)) {
      problems.push(`${row.finding_id} is preserved but names no final rule or line`);
    }
    if ((row.status === 'suppressed' || row.status === 'no_match') && row.explanation.trim() === '') {
      problems.push(`${row.finding_id} has no explanation`);
    }
    if (row.status === 'suppressed' && row.suppression === null) problems.push(`${row.finding_id} is suppressed but names no suppression`);
    if (row.status === 'no_match' && row.suppression !== null) problems.push(`${row.finding_id} is no_match but names a suppression`);
  }
  for (const row of join.final) {
    if (row.status === 'preserved' && row.baseline_finding_id === null) problems.push(`final ${row.path}:${row.line} is preserved but names no baseline id`);
    if (row.status === 'new' && row.baseline_finding_id !== null) problems.push(`final ${row.path}:${row.line} is new but names a baseline id`);
  }
  return problems;
}

function flagValue(args: string[], name: string): string | null {
  const at = args.indexOf(name);
  return at >= 0 ? (args[at + 1] ?? null) : null;
}

function loadInputs(): { baseline: BaselineRow[]; final: FinalRow[]; outcomes: OutcomeRow[] } {
  const baseline = (JSON.parse(readFileSync(join(FLEET101, 'baseline.json'), 'utf8')) as { rows: BaselineRow[] }).rows;
  const final = (JSON.parse(readFileSync(join(FLEET101, 'final.json'), 'utf8')) as { rows: FinalRow[] }).rows;
  const outcomes = (JSON.parse(readFileSync(join(FLEET101, 'outcomes.json'), 'utf8')) as { rows: OutcomeRow[] }).rows;
  return { baseline, final, outcomes };
}

function main(): void {
  const args = process.argv.slice(2);
  const out = flagValue(args, '--out') ?? join(FLEET101, 'join.json');
  const { baseline, final, outcomes } = loadInputs();
  if (args.includes('--check')) {
    const document = JSON.parse(readFileSync(resolve(REPO, out), 'utf8')) as Join;
    const problems = validateJoin(document, baseline, final, outcomes);
    if (problems.length > 0) {
      for (const problem of problems) console.error(`fleet101: ${problem}`);
      process.exit(1);
    }
    console.log(`fleet101 join ok: ${document.summary.baseline_total} baseline, ${document.summary.final_total} final, ${document.summary.preserved_exact} preserved`);
    return;
  }
  const document = joinFleet(baseline, final, outcomes);
  const problems = validateJoin(document, baseline, final, outcomes);
  if (problems.length > 0) {
    for (const problem of problems) console.error(`fleet101: ${problem}`);
    process.exit(1);
  }
  writeFileSync(resolve(REPO, out), `${JSON.stringify(document, null, 2)}\n`);
  console.log(
    `wrote ${out}: baseline ${document.summary.baseline_total} (${document.summary.baseline_not_applicable} not_applicable, ${document.summary.baseline_judged} judged), final ${document.summary.final_total}, preserved ${document.summary.preserved_exact}, new ${document.summary.final_new}`
  );
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main();
}
