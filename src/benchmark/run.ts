/**
 * One scored run over the corpus.
 *
 * Kept apart from the command so a test can drive it against a tiny corpus with
 * a scanner list that needs no binaries, and so the command has nothing to do
 * but parse arguments and write what this returns.
 */

import { createHash } from 'node:crypto';
import { readFileSync, statSync } from 'node:fs';
import { isAbsolute, relative as pathRelative } from 'node:path';
import { scanners } from '../scanners/index.js';
import { corpusDigest, loadCorpus } from './corpus.js';
import { treeDigest } from './fixtures.js';
import { applyEnvironment, createWorkspace, engineVersion, removeWorkspace, scanTarget } from './scan.js';
import { scoreRun } from './score.js';
import type { BenchmarkResult, CaughtPair, CorpusCase, ScoredFinding, TargetKind, TargetRun } from './types.js';

export interface RunOptions {
  /** Corpus root, absolute. */
  corpus: string;
  /** Opengrep rule pack; null leaves the scanner to its own resolution. */
  rules: string | null;
  graph: 'on' | 'off';
  /** Trees scanned at once. Does not change the numbers, only the wall clock. */
  jobs: number;
  /** Category filter, for iterating on one part of the corpus. */
  only?: string[];
  /** Keep the scratch trees instead of deleting them. */
  keep?: boolean;
  onProgress?: (done: number, total: number, label: string) => void;
}

/** The corpus is unusable; the problems are what the command prints. */
export class CorpusError extends Error {
  readonly problems: string[];
  constructor(problems: string[]) {
    super(`the corpus has ${problems.length} problem${problems.length === 1 ? '' : 's'}`);
    this.name = 'CorpusError';
    this.problems = problems;
  }
}

/** Every tree a case holds, in a stable order. */
function targets(cases: CorpusCase[]): Array<{ entry: CorpusCase; kind: TargetKind; path: string }> {
  const order: TargetKind[] = ['vulnerable', 'safe', 'negative'];
  const out: Array<{ entry: CorpusCase; kind: TargetKind; path: string }> = [];
  for (const entry of cases) {
    for (const kind of order) {
      const path = entry.targets[kind];
      if (path) out.push({ entry, kind, path });
    }
  }
  return out;
}

export async function runBenchmark(options: RunOptions): Promise<BenchmarkResult> {
  const loaded = loadCorpus(options.corpus, Object.keys(scanners));
  if (loaded.problems.length > 0) throw new CorpusError(loaded.problems);

  const only = options.only?.map((category) => category.trim()).filter((category) => category !== '');
  const cases = only && only.length > 0 ? loaded.cases.filter((entry) => only.includes(entry.label.category)) : loaded.cases;
  if (cases.length === 0) throw new CorpusError([`no case matches ${only?.join(', ') ?? 'the corpus'}`]);

  const workspace = createWorkspace();
  const queue = targets(cases);
  const runs: TargetRun[] = [];
  const progress = { done: 0, total: queue.length };
  let cursor = 0;

  // A fixed pool, so `--jobs` cannot change which tree is scanned when, only how
  // many are in flight; the numbers do not depend on the order.
  const worker = async (): Promise<void> => {
    while (cursor < queue.length) {
      const next = queue[cursor++]!;
      const scanned = await scanTarget(
        workspace.target(next.entry.label.id, next.kind, next.path),
        next.entry.label.id,
        next.kind,
        next.entry.label.scanners,
        { rules: options.rules, graph: options.graph },
      );
      runs.push({ case: next.entry.label.id, kind: next.kind, scanners: scanned.scanners, findings: scanned.findings });
      progress.done += 1;
      options.onProgress?.(progress.done, progress.total, `${next.entry.label.id}/${next.kind}`);
    }
  };

  // Applied once for the whole run: the trees are scanned concurrently, and a
  // per-tree restore would hand one target the values another still needs.
  const restore = applyEnvironment({ rules: options.rules, graph: options.graph });
  try {
    await Promise.all(Array.from({ length: Math.max(1, options.jobs) }, () => worker()));
  } finally {
    restore();
    if (!options.keep) removeWorkspace(workspace.root);
  }

  const scoring = scoreRun({ cases, runs });
  const byCategory: Record<string, number> = {};
  for (const entry of cases) byCategory[entry.label.category] = (byCategory[entry.label.category] ?? 0) + 1;

  return {
    schema: 'arniko.benchmark/1',
    engine: { name: 'arniko', version: engineVersion() },
    generated_at: new Date().toISOString(),
    corpus: {
      cases: cases.length,
      vulnerable: cases.filter((entry) => entry.targets.vulnerable).length,
      safe: cases.filter((entry) => entry.targets.safe).length,
      negative: cases.filter((entry) => entry.targets.negative).length,
      by_category: byCategory,
      digest: corpusDigest(cases),
    },
    // The rule pack is half of what a number means, so the run records it the way
    // a suite does: a name a reader can find and a digest of the bytes that ran.
    rules: rulePackRecord(options.rules),
    graph: options.graph,
    scanners: scoring.scanners,
    overall: scoring.overall,
    product: scoring.product,
    states: scoring.states,
    false_negatives: scoring.falseNegatives,
    exclusions: scoring.exclusions,
    findings: scoring.findings as ScoredFinding[],
  };
}

/**
 * Cases that were caught in the baseline and are not caught now.
 *
 * A baseline comparison with no tolerance on purpose: a number that moved down
 * because a scanner regressed is the thing this is for, and a threshold would
 * only hide the first, cheap regression.
 */
export function caughtPairs(result: Pick<BenchmarkResult, 'findings'>): CaughtPair[] {
  const seen = new Set<string>();
  const pairs: CaughtPair[] = [];
  for (const finding of result.findings) {
    if (!finding.matched || finding.target !== 'vulnerable') continue;
    const key = `${finding.case}\u0000${finding.scanner}`;
    if (seen.has(key)) continue;
    seen.add(key);
    pairs.push({ case: finding.case, scanner: finding.scanner });
  }
  return pairs.sort((a, b) => a.case.localeCompare(b.case) || a.scanner.localeCompare(b.scanner));
}

/** The record `--output` writes: the result without the per-finding array. */
export type BenchmarkRecord = Omit<BenchmarkResult, 'findings'> & {
  findingsOmitted: number;
  caught: CaughtPair[];
};

function caughtSet(result: BenchmarkResult | BenchmarkRecord): Set<string> {
  if (Array.isArray((result as BenchmarkResult).findings)) {
    return new Set(caughtPairs(result as BenchmarkResult).map((pair) => `${pair.case}\u0000${pair.scanner}`));
  }
  const caught = (result as BenchmarkRecord).caught;
  if (Array.isArray(caught)) {
    return new Set(caught.map((pair) => `${pair.case}\u0000${pair.scanner}`));
  }
  throw new Error(
    'the baseline has neither findings nor caught pairs; regenerate it with `arniko benchmark --output` from this version',
  );
}

export function lostDetections(
  baseline: BenchmarkResult | BenchmarkRecord,
  current: BenchmarkResult,
): Array<{ case: string; scanner: string }> {
  const before = caughtSet(baseline);
  const now = caughtSet(current);
  const lost: Array<{ case: string; scanner: string }> = [];
  for (const key of before) {
    if (now.has(key)) continue;
    const [name, scanner] = key.split('\u0000');
    lost.push({ case: name ?? '', scanner: scanner ?? '' });
  }
  return lost.sort((a, b) => a.case.localeCompare(b.case) || a.scanner.localeCompare(b.scanner));
}

/**
 * The rule pack as the result records it.
 *
 * A null pack means the scanner resolved its own sources, which the corpus run
 * can only name rather than digest: the run did not choose those bytes.
 */
function rulePackRecord(rules: string | null): { source: string; digest: string } {
  if (rules === null) return { source: 'scanner-default', digest: 'unpinned:scanner-default' };
  const inside = pathRelative(process.cwd(), rules);
  const source = inside.startsWith('..') || isAbsolute(inside) ? `path:${rules}` : `path:${inside}`;
  const digest = statSync(rules).isDirectory()
    ? treeDigest(rules)
    : `sha256:${createHash('sha256').update(readFileSync(rules)).digest('hex')}`;
  return { source, digest };
}
