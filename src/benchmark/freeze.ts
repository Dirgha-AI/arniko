/**
 * A frozen benchmark result: one run, its provenance and a static board.
 *
 * A measurement is only useful if a reader can tell whether it is the same
 * measurement as the one beside it. This module turns the corpus run into a
 * document that names the five things `docs/benchmarks.md` requires — corpus,
 * rule configuration, command, date and engine version — and refuses to call two
 * runs comparable when any of them moved.
 *
 * It reuses `loadCorpus`, `corpusDigest`, `treeDigest`, `runBenchmark` and the
 * scorer's own per-finding output. It adds no scoring rule of its own: every
 * aggregate here is a number the existing benchmark produced, restated in a
 * shape a board can render.
 */

import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, isAbsolute, relative, resolve, sep } from 'node:path';
import { canonicalJsonPretty, digest } from '../contract/canonical.js';
import { estimateCost, type CostRange } from '../cost/estimate.js';
import { scanners as registry } from '../scanners/index.js';
import { corpusDigest, loadCorpus } from './corpus.js';
import { treeDigest } from './fixtures.js';
import { CorpusError, runBenchmark } from './run.js';
import { engineVersion } from './scan.js';
import type {
  BenchmarkResult,
  CorpusCase,
  Detection,
  Exclusion,
  FalseNegative,
  ScannerScore,
  ScoredFinding,
  StateAccuracy,
} from './types.js';
import { readGitState, type GitState } from '../version/git.js';

/** The freeze document's own version. A reader keys on this string. */
export const FREEZE_SCHEMA = 'arniko.benchmark.freeze/1';

/** The facts two runs must share before their numbers may be compared. */
export interface FreezeFingerprint {
  schema: string;
  /** sha256 over the labels. */
  corpus: string;
  /** sha256 over the corpus trees as they were on disk. */
  content: string;
  command: string;
  engine: string;
}

export interface FreezeComparability {
  /** True or false only when a baseline was supplied; null means no claim was made. */
  comparable: boolean | null;
  /** The baseline document's path, as the caller named it. */
  baseline: string | null;
  baselineKey: string | null;
  key: string;
  /** One sentence per fact that differs, in the order a reader should fix them. */
  differences: string[];
}

export type FreezeCaseOutcome = 'caught' | 'missed' | 'excluded' | 'clean' | 'false_positive';

/** One corpus case, as the run scored it. */
export interface FreezeCaseResult {
  id: string;
  category: string;
  cwe: string | null;
  reachable: boolean;
  targets: string[];
  expected: string[];
  caughtBy: string[];
  missed: string[];
  misses: Array<{ scanner: string; detail: string }>;
  findings: number;
  unknown: number;
  falsePositives: number;
  excluded: string[];
  states: Record<string, number>;
  outcome: FreezeCaseOutcome;
}

export interface FreezeAggregates {
  cases: number;
  vulnerable: number;
  safe: number;
  negative: number;
  expected: number;
  caught: number;
  recall: number | null;
  precision: number | null;
  falsePositives: number;
  falseNegatives: number;
  unknownFindings: number;
  unknownRate: number | null;
  excluded: number;
  /** False when anything was excluded, because a partial run is not a score. */
  complete: boolean;
  byOutcome: Record<FreezeCaseOutcome, number>;
  states: StateAccuracy;
  scanners: ScannerScore[];
  overall: Detection;
  product: Detection;
}

/** A scanner that did not complete, with the cases it left unscored. */
export interface FreezeSkip {
  scanner: string;
  status: 'completed' | 'skipped' | 'failed' | 'unknown';
  reason: string | null;
  cases: string[];
}

/** A finding the pipeline could not analyse. */
export interface FreezeUnknown {
  case: string;
  target: string;
  scanner: string;
  rule: string | null;
  file: string | null;
  line: number | null;
}

/**
 * What one review costs, from the planner's own rates.
 *
 * One benchmark case is one review here. The figures are a range because
 * `src/cost/estimate.ts` says so; they are not timings from the machine that ran
 * this freeze. A reader who needs the real number times the run.
 */
export interface FreezeCostPerReview {
  status: 'estimated' | 'unknown';
  unit: 'usd_per_review';
  definition: string;
  reviews: number;
  measuredFiles: number;
  cpuSecondsPerReview: CostRange | null;
  modelTokensPerReview: CostRange | null;
  usdPerReview: CostRange | null;
  totalCpuSeconds: CostRange | null;
  totalModelTokens: CostRange | null;
  tokenPricePerMillion: number | null;
  assumptions: string[];
  reason: string | null;
}

export interface FreezeDocument {
  schema: typeof FREEZE_SCHEMA;
  generatedAt: string;
  command: string;
  engine: { name: 'arniko'; version: string };
  git: GitState;
  corpus: {
    root: string;
    digest: string;
    contentDigest: string;
    cases: number;
    vulnerable: number;
    safe: number;
    negative: number;
    byCategory: Record<string, number>;
  };
  configuration: {
    rules: BenchmarkResult['rules'];
    graph: 'on' | 'off';
    jobs: number | null;
    only: string[] | null;
    scanners: string[];
  };
  fingerprint: FreezeFingerprint;
  comparability: FreezeComparability;
  cases: FreezeCaseResult[];
  aggregates: FreezeAggregates;
  skips: FreezeSkip[];
  unknowns: FreezeUnknown[];
  falseNegatives: FalseNegative[];
  exclusions: Exclusion[];
  costPerReview: FreezeCostPerReview;
  /** sha256 of this document without this field, so an edit is visible. */
  digest: string;
}

export interface BuildFreezeInput {
  cases: CorpusCase[];
  result: BenchmarkResult;
  /** The corpus root on disk, used for the content digest and the cost estimate. */
  corpusRoot: string;
  /** What the document calls the corpus. Defaults to a path relative to cwd. */
  corpusDisplay?: string;
  command: string;
  generatedAt: string;
  engineVersion?: string;
  git: GitState;
  baseline?: FreezeDocument | null;
  baselinePath?: string | null;
  jobs?: number;
  only?: string[] | null;
  tokenPricePerMillion?: number | null;
  /** A content digest already computed by the caller, mostly for a test. */
  contentDigest?: string;
}

/** A path as the document writes it: relative and slash-separated where it can be. */
export function displayPath(path: string, from: string = process.cwd()): string {
  const rel = relative(from, path);
  return (rel.startsWith('..') || isAbsolute(rel) ? path : rel).split(sep).join('/');
}

function fingerprintOf(document: Pick<FreezeDocument, 'schema' | 'corpus' | 'command' | 'engine'>): FreezeFingerprint {
  return {
    schema: document.schema,
    corpus: document.corpus.digest,
    content: document.corpus.contentDigest,
    command: document.command,
    engine: document.engine.version,
  };
}

function fingerprintKey(fingerprint: FreezeFingerprint): string {
  return digest(fingerprint);
}

function compareAgainstBaseline(
  baseline: FreezeDocument,
  candidate: FreezeFingerprint,
  candidateExclusions: number,
): FreezeComparability {
  if (!baseline.corpus || !baseline.engine || typeof baseline.command !== 'string') {
    return {
      comparable: false,
      baseline: null,
      baselineKey: null,
      key: fingerprintKey(candidate),
      differences: ['the baseline does not carry a corpus, command and engine version, so it is not a freeze document'],
    };
  }
  const previous = baseline.fingerprint ?? fingerprintOf(baseline);
  const differences: string[] = [];
  const baselineExclusions = Array.isArray(baseline.exclusions) ? baseline.exclusions.length : 0;

  if (baseline.schema !== FREEZE_SCHEMA) {
    differences.push(`the baseline uses ${baseline.schema}, not ${FREEZE_SCHEMA}`);
  }
  if (previous.corpus !== candidate.corpus) {
    differences.push(`the corpus labels differ: ${previous.corpus} against ${candidate.corpus}`);
  }
  if (previous.content !== candidate.content) {
    differences.push(`the corpus content differs: ${previous.content} against ${candidate.content}`);
  }
  if (previous.command !== candidate.command) {
    differences.push(`the command differs: "${previous.command}" against "${candidate.command}"`);
  }
  if (previous.engine !== candidate.engine) {
    differences.push(`the engine version differs: ${previous.engine} against ${candidate.engine}`);
  }
  if (baselineExclusions > 0) {
    differences.push(`the baseline excluded ${baselineExclusions} case(s), so it is not a complete score`);
  }
  if (candidateExclusions > 0) {
    differences.push(`this run excluded ${candidateExclusions} case(s), so it is not a complete score`);
  }

  return {
    comparable: differences.length === 0,
    baseline: null,
    baselineKey: fingerprintKey(previous),
    key: fingerprintKey(candidate),
    differences,
  };
}

/**
 * Whether two frozen runs may be put in one table.
 *
 * A single difference is enough to refuse: a corpus hash that moved means the
 * labels changed, a command that moved means a different measurement ran, and an
 * engine version that moved means a different build produced the findings.
 */
export function compareFreezes(baseline: FreezeDocument, candidate: FreezeDocument): FreezeComparability {
  const excluded = Array.isArray(candidate.exclusions) ? candidate.exclusions.length : 0;
  return compareAgainstBaseline(baseline, candidate.fingerprint ?? fingerprintOf(candidate), excluded);
}

function round(value: number, places: number): number {
  const factor = 10 ** places;
  return Math.round(value * factor) / factor;
}

function costPerReview(
  cases: CorpusCase[],
  tokenPricePerMillion: number | null,
): FreezeCostPerReview {
  let cpu: CostRange = { low: 0, high: 0 };
  let tokens: CostRange = { low: 0, high: 0 };
  let measuredFiles = 0;
  const assumptions = new Set<string>();

  for (const entry of [...cases].sort((a, b) => a.label.id.localeCompare(b.label.id))) {
    const target = entry.targets.vulnerable ?? entry.targets.negative ?? entry.targets.safe ?? entry.directory;
    const preview = estimateCost({ target, tools: entry.label.scanners });
    measuredFiles += preview.files;
    cpu = { low: cpu.low + preview.cpuSeconds.low, high: cpu.high + preview.cpuSeconds.high };
    tokens = { low: tokens.low + preview.modelTokens.low, high: tokens.high + preview.modelTokens.high };
    for (const assumption of preview.assumptions) assumptions.add(assumption);
  }

  assumptions.add('one benchmark case is one review; the per-review figure is the sum over the cases divided by the number of cases');
  assumptions.add('these are the planner\'s ranges from `arniko cost`, not timings measured by this run');

  const reviews = cases.length;
  if (reviews === 0 || measuredFiles === 0) {
    return {
      status: 'unknown',
      unit: 'usd_per_review',
      definition: 'one benchmark case is one review',
      reviews,
      measuredFiles,
      cpuSecondsPerReview: null,
      modelTokensPerReview: null,
      usdPerReview: null,
      totalCpuSeconds: null,
      totalModelTokens: null,
      tokenPricePerMillion,
      assumptions: [...assumptions].sort(),
      reason:
        reviews === 0
          ? 'the run scored no cases'
          : 'no file under any case could be measured, so a zero would be a figure with nothing behind it',
    };
  }

  const usd =
    tokenPricePerMillion === null
      ? null
      : {
          low: round((tokens.low / 1_000_000) * tokenPricePerMillion / reviews, 6),
          high: round((tokens.high / 1_000_000) * tokenPricePerMillion / reviews, 6),
        };

  return {
    status: 'estimated',
    unit: 'usd_per_review',
    definition: 'one benchmark case is one review',
    reviews,
    measuredFiles,
    cpuSecondsPerReview: { low: round(cpu.low / reviews, 1), high: round(cpu.high / reviews, 1) },
    modelTokensPerReview: { low: Math.round(tokens.low / reviews), high: Math.round(tokens.high / reviews) },
    usdPerReview: usd,
    totalCpuSeconds: { low: round(cpu.low, 1), high: round(cpu.high, 1) },
    totalModelTokens: { low: tokens.low, high: tokens.high },
    tokenPricePerMillion,
    assumptions: [...assumptions].sort(),
    reason: tokenPricePerMillion === null ? 'no token price was supplied, so model spend is not converted to money' : null,
  };
}

function parseSkipReason(reason: string): { scanner: string; status: FreezeSkip['status']; detail: string | null } {
  const match = /^(\S+) (completed|skipped|failed)(?: \((.*)\))?$/.exec(reason);
  if (!match) return { scanner: '(none)', status: 'unknown', detail: reason };
  return {
    scanner: match[1] ?? '(none)',
    status: (match[2] as FreezeSkip['status']) ?? 'unknown',
    detail: match[3] ?? null,
  };
}

function skipsFrom(exclusions: Exclusion[]): FreezeSkip[] {
  const grouped = new Map<string, FreezeSkip>();
  for (const exclusion of exclusions) {
    const parsed = parseSkipReason(exclusion.reason);
    const key = `${parsed.scanner}\u0000${parsed.status}\u0000${parsed.detail ?? ''}`;
    const entry = grouped.get(key) ?? {
      scanner: parsed.scanner,
      status: parsed.status,
      reason: parsed.detail,
      cases: [],
    };
    entry.cases.push(`${exclusion.case}:${exclusion.target}`);
    grouped.set(key, entry);
  }
  return [...grouped.values()]
    .map((entry) => ({ ...entry, cases: [...new Set(entry.cases)].sort() }))
    .sort(
      (a, b) =>
        a.scanner.localeCompare(b.scanner) ||
        a.status.localeCompare(b.status) ||
        (a.reason ?? '').localeCompare(b.reason ?? ''),
    );
}

function perCaseResults(cases: CorpusCase[], result: BenchmarkResult): FreezeCaseResult[] {
  const findings = new Map<string, ScoredFinding[]>();
  for (const finding of result.findings) {
    const list = findings.get(finding.case) ?? [];
    list.push(finding);
    findings.set(finding.case, list);
  }
  const exclusions = new Map<string, Exclusion[]>();
  for (const exclusion of result.exclusions) {
    const list = exclusions.get(exclusion.case) ?? [];
    list.push(exclusion);
    exclusions.set(exclusion.case, list);
  }

  return [...cases]
    .sort((a, b) => a.label.id.localeCompare(b.label.id))
    .map((entry) => {
      const id = entry.label.id;
      const caseFindings = findings.get(id) ?? [];
      const expected = [...entry.label.expect].sort();
      const caughtBy = [
        ...new Set(
          caseFindings
            .filter((finding) => finding.matched && finding.target === 'vulnerable' && expected.includes(finding.scanner))
            .map((finding) => finding.scanner),
        ),
      ].sort();
      const missed = expected.filter((scanner) => !caughtBy.includes(scanner));
      const misses = result.false_negatives
        .filter((miss) => miss.case === id)
        .map((miss) => ({ scanner: miss.scanner, detail: miss.detail }))
        .sort((a, b) => a.scanner.localeCompare(b.scanner));
      const caseExclusions = exclusions.get(id) ?? [];
      const excluded = [...new Set(caseExclusions.map((exclusion) => exclusion.reason))].sort();
      const vulnerableExcluded = caseExclusions.some((exclusion) => exclusion.target === 'vulnerable');
      const states: Record<string, number> = {};
      for (const finding of caseFindings) states[finding.state] = (states[finding.state] ?? 0) + 1;

      let outcome: FreezeCaseOutcome;
      if (expected.length > 0) {
        outcome = caughtBy.length > 0 ? 'caught' : vulnerableExcluded ? 'excluded' : 'missed';
      } else if (caseFindings.some((finding) => finding.target === 'negative')) {
        outcome = 'false_positive';
      } else if (caseExclusions.some((exclusion) => exclusion.target === 'negative')) {
        outcome = 'excluded';
      } else {
        outcome = 'clean';
      }

      return {
        id,
        category: entry.label.category,
        cwe: entry.label.cwe,
        reachable: entry.label.reachable,
        targets: (Object.keys(entry.targets) as Array<keyof typeof entry.targets>).sort(),
        expected,
        caughtBy,
        missed,
        misses,
        findings: caseFindings.length,
        unknown: caseFindings.filter((finding) => finding.state === 'unknown').length,
        falsePositives: caseFindings.filter((finding) => !finding.matched).length,
        excluded,
        states,
        outcome,
      };
    });
}

function aggregatesOf(
  cases: CorpusCase[],
  result: BenchmarkResult,
  perCase: FreezeCaseResult[],
): FreezeAggregates {
  const byOutcome: Record<FreezeCaseOutcome, number> = {
    caught: 0,
    missed: 0,
    excluded: 0,
    clean: 0,
    false_positive: 0,
  };
  for (const entry of perCase) byOutcome[entry.outcome] += 1;

  return {
    cases: cases.length,
    vulnerable: cases.filter((entry) => entry.targets.vulnerable).length,
    safe: cases.filter((entry) => entry.targets.safe).length,
    negative: cases.filter((entry) => entry.targets.negative).length,
    expected: result.product.expected,
    caught: result.product.caught,
    recall: result.product.recall,
    precision: result.product.precision,
    falsePositives: result.product.false_positives,
    falseNegatives: result.false_negatives.length,
    unknownFindings: result.product.unknown,
    unknownRate: result.product.unknown_rate,
    excluded: result.exclusions.length,
    complete: result.exclusions.length === 0,
    byOutcome,
    states: result.states,
    scanners: result.scanners,
    overall: result.overall,
    product: result.product,
  };
}

/**
 * Build the frozen document from a completed run.
 *
 * Pure with respect to the run: it takes the result, the labels and the
 * provenance the caller read, and performs no scan. The only timestamp is the
 * one supplied, so two calls with the same inputs serialise byte-for-byte.
 */
export function buildFreeze(input: BuildFreezeInput): FreezeDocument {
  const cases = [...input.cases].sort((a, b) => a.label.id.localeCompare(b.label.id));
  const corpusLabelDigest = corpusDigest(cases);
  const contentDigest = input.contentDigest ?? treeDigest(input.corpusRoot);
  const version = input.engineVersion ?? engineVersion();
  const fingerprint: FreezeFingerprint = {
    schema: FREEZE_SCHEMA,
    corpus: corpusLabelDigest,
    content: contentDigest,
    command: input.command,
    engine: version,
  };

  const perCase = perCaseResults(cases, input.result);
  const aggregates = aggregatesOf(cases, input.result, perCase);
  const exclusions = [...input.result.exclusions].sort(
    (a, b) => a.case.localeCompare(b.case) || a.target.localeCompare(b.target) || a.reason.localeCompare(b.reason),
  );
  const unknowns: FreezeUnknown[] = input.result.findings
    .filter((finding) => finding.state === 'unknown')
    .map((finding) => ({
      case: finding.case,
      target: finding.target,
      scanner: finding.scanner,
      rule: finding.rule,
      file: finding.file,
      line: finding.line,
    }))
    .sort(
      (a, b) =>
        a.case.localeCompare(b.case) ||
        a.target.localeCompare(b.target) ||
        a.scanner.localeCompare(b.scanner) ||
        (a.file ?? '').localeCompare(b.file ?? '') ||
        (a.line ?? 0) - (b.line ?? 0),
    );

  const byCategory: Record<string, number> = {};
  for (const entry of cases) byCategory[entry.label.category] = (byCategory[entry.label.category] ?? 0) + 1;

  let comparability: FreezeComparability = {
    comparable: null,
    baseline: null,
    baselineKey: null,
    key: fingerprintKey(fingerprint),
    differences: [],
  };
  if (input.baseline) {
    const compared = compareAgainstBaseline(input.baseline, fingerprint, exclusions.length);
    comparability = { ...compared, baseline: input.baselinePath ?? null };
  }

  const body: Omit<FreezeDocument, 'digest'> = {
    schema: FREEZE_SCHEMA,
    generatedAt: input.generatedAt,
    command: input.command,
    engine: { name: 'arniko', version },
    git: input.git,
    corpus: {
      root: input.corpusDisplay ?? displayPath(input.corpusRoot),
      digest: corpusLabelDigest,
      contentDigest,
      cases: cases.length,
      vulnerable: aggregates.vulnerable,
      safe: aggregates.safe,
      negative: aggregates.negative,
      byCategory,
    },
    configuration: {
      rules: input.result.rules,
      graph: input.result.graph,
      jobs: input.jobs ?? null,
      only: input.only ?? null,
      scanners: input.result.scanners.map((scanner) => scanner.scanner),
    },
    fingerprint,
    comparability,
    cases: perCase,
    aggregates,
    skips: skipsFrom(exclusions),
    unknowns,
    falseNegatives: [...input.result.false_negatives].sort(
      (a, b) => a.case.localeCompare(b.case) || a.scanner.localeCompare(b.scanner),
    ),
    exclusions,
    costPerReview: costPerReview(cases, input.tokenPricePerMillion ?? null),
  };

  return { ...body, digest: digest(body) };
}

export interface RunFreezeOptions {
  corpus: string;
  rules: string | null;
  graph: 'on' | 'off';
  jobs: number;
  only?: string[];
  keep?: boolean;
  command: string;
  generatedAt?: string;
  gitRoot?: string;
  baseline?: FreezeDocument | null;
  baselinePath?: string | null;
  tokenPricePerMillion?: number | null;
  onProgress?: (done: number, total: number, label: string) => void;
}

/**
 * Run the corpus and freeze the result.
 *
 * A missing or invalid corpus is a `CorpusError`, not an empty document: a freeze
 * of nothing would be a published board with no measurement behind it.
 */
export async function runFreeze(options: RunFreezeOptions): Promise<FreezeDocument> {
  const corpusRoot = resolve(options.corpus);
  const loaded = loadCorpus(corpusRoot, Object.keys(registry));
  if (loaded.problems.length > 0) throw new CorpusError(loaded.problems);

  const only = options.only?.map((category) => category.trim()).filter((category) => category !== '');
  const cases =
    only && only.length > 0 ? loaded.cases.filter((entry) => only.includes(entry.label.category)) : loaded.cases;
  if (cases.length === 0) throw new CorpusError([`no case matches ${only?.join(', ') ?? 'the corpus'}`]);

  const result = await runBenchmark({
    corpus: corpusRoot,
    rules: options.rules,
    graph: options.graph,
    jobs: options.jobs,
    ...(only && only.length > 0 ? { only } : {}),
    ...(options.keep ? { keep: true } : {}),
    ...(options.onProgress ? { onProgress: options.onProgress } : {}),
  });

  return buildFreeze({
    cases,
    result,
    corpusRoot,
    corpusDisplay: displayPath(corpusRoot),
    command: options.command,
    generatedAt: options.generatedAt ?? new Date().toISOString(),
    git: readGitState(options.gitRoot ?? process.cwd()),
    baseline: options.baseline ?? null,
    baselinePath: options.baselinePath ?? null,
    jobs: options.jobs,
    only: only && only.length > 0 ? only : null,
    tokenPricePerMillion: options.tokenPricePerMillion ?? null,
  });
}

/** The JSON that is written, newline-terminated and canonically ordered. */
export function renderFreezeJson(document: FreezeDocument): string {
  return `${canonicalJsonPretty(document)}\n`;
}

function percent(value: number | null): string {
  return value === null ? '—' : `${(value * 100).toFixed(1)}%`;
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function count(byState: Record<string, number>): string {
  return Object.keys(byState)
    .sort()
    .map((state) => `${state} ${byState[state]}`)
    .join(', ');
}

/**
 * The board: one static HTML file, no script and no external asset.
 *
 * It is generated from the JSON beside it, so a number on the page is the
 * document's number. The comparability banner is printed before any table,
 * because a reader who skips it will read two rows as one measurement.
 */
export function renderFreezeBoard(document: FreezeDocument): string {
  const comparison =
    document.comparability.comparable === null
      ? '<p class="note">No baseline was supplied, so this board makes no comparability claim.</p>'
      : document.comparability.comparable
        ? `<p class="ok">Comparable to the baseline: corpus, command and engine version all agree.</p>`
        : `<div class="bad"><strong>Not comparable to the baseline.</strong><ul>${document.comparability.differences
            .map((difference) => `<li>${escapeHtml(difference)}</li>`)
            .join('')}</ul></div>`;

  const cost = document.costPerReview;
  const costLine =
    cost.status === 'unknown'
      ? `unknown — ${escapeHtml(cost.reason ?? 'no reason recorded')}`
      : `${escapeHtml(String(cost.cpuSecondsPerReview?.low ?? 0))}–${escapeHtml(
          String(cost.cpuSecondsPerReview?.high ?? 0),
        )} CPU s, ` +
        `${escapeHtml(String(cost.modelTokensPerReview?.low ?? 0))}–${escapeHtml(
          String(cost.modelTokensPerReview?.high ?? 0),
        )} model tokens` +
        (cost.usdPerReview === null
          ? ' (USD not priced)'
          : `, $${escapeHtml(String(cost.usdPerReview.low))}–$${escapeHtml(String(cost.usdPerReview.high))}`);

  const rows = document.cases
    .map(
      (entry) => `<tr>
        <td><code>${escapeHtml(entry.id)}</code></td>
        <td>${escapeHtml(entry.category)}</td>
        <td>${escapeHtml(entry.outcome)}</td>
        <td>${escapeHtml(entry.caughtBy.join(', ') || '—')}</td>
        <td>${escapeHtml(entry.missed.join(', ') || '—')}</td>
        <td>${entry.findings}</td>
        <td>${entry.unknown}</td>
        <td>${entry.falsePositives}</td>
        <td>${escapeHtml(count(entry.states) || '—')}</td>
      </tr>`,
    )
    .join('');

  const skips =
    document.skips.length === 0
      ? '<p class="note">None: every scanner a case needed completed.</p>'
      : `<table><thead><tr><th>Scanner</th><th>Status</th><th>Reason</th><th>Cases</th></tr></thead><tbody>${document.skips
          .map(
            (skip) =>
              `<tr><td>${escapeHtml(skip.scanner)}</td><td>${escapeHtml(skip.status)}</td><td>${escapeHtml(
                skip.reason ?? '—',
              )}</td><td>${escapeHtml(skip.cases.join(', '))}</td></tr>`,
          )
          .join('')}</tbody></table>`;

  const unknowns =
    document.unknowns.length === 0
      ? '<p class="note">None: every finding was analysed.</p>'
      : `<table><thead><tr><th>Case</th><th>Tree</th><th>Scanner</th><th>File</th><th>Line</th></tr></thead><tbody>${document.unknowns
          .map(
            (unknown) =>
              `<tr><td><code>${escapeHtml(unknown.case)}</code></td><td>${escapeHtml(unknown.target)}</td><td>${escapeHtml(
                unknown.scanner,
              )}</td><td>${escapeHtml(unknown.file ?? '—')}</td><td>${unknown.line ?? '—'}</td></tr>`,
          )
          .join('')}</tbody></table>`;

  const misses =
    document.falseNegatives.length === 0
      ? '<p class="note">None: every case a scanner was responsible for was detected.</p>'
      : `<table><thead><tr><th>Case</th><th>Category</th><th>Expected from</th><th>What ran instead</th></tr></thead><tbody>${document.falseNegatives
          .map(
            (miss) =>
              `<tr><td><code>${escapeHtml(miss.case)}</code></td><td>${escapeHtml(miss.category)}</td><td>${escapeHtml(
                miss.scanner,
              )}</td><td>${escapeHtml(miss.detail)}</td></tr>`,
          )
          .join('')}</tbody></table>`;

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="arniko-freeze-schema" content="${escapeHtml(document.schema)}">
<title>Arniko benchmark freeze — ${escapeHtml(document.engine.version)}</title>
<style>
:root { color-scheme: light dark; }
body { font: 14px/1.45 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; margin: 2rem; max-width: 1200px; }
h1, h2 { font-family: ui-sans-serif, system-ui, sans-serif; }
table { border-collapse: collapse; margin: 0.75rem 0 1.5rem; width: 100%; }
th, td { border: 1px solid #8886; padding: 0.3rem 0.45rem; text-align: left; vertical-align: top; }
th { background: #8882; }
code { font-size: 0.95em; }
.ok, .note, .bad { padding: 0.6rem 0.8rem; border-radius: 4px; }
.ok { background: #2a7a2a22; border: 1px solid #2a7a2a66; }
.note { background: #8881; border: 1px solid #8886; }
.bad { background: #aa222222; border: 1px solid #aa222266; }
dt { font-weight: 700; float: left; clear: left; width: 12rem; }
dd { margin-left: 12.5rem; }
</style>
</head>
<body>
<h1>Arniko benchmark freeze</h1>
<p>One frozen run, its provenance, and every case it scored. Generated from the JSON document beside this page.</p>
${comparison}

<h2>Provenance</h2>
<dl>
<dt>Schema</dt><dd><code>${escapeHtml(document.schema)}</code></dd>
<dt>Package version</dt><dd><code>${escapeHtml(document.engine.version)}</code></dd>
<dt>Git commit</dt><dd><code>${escapeHtml(document.git.commit ?? 'unknown')}</code>${
    document.git.nearestTag ? ` (nearest tag ${escapeHtml(document.git.nearestTag)})` : ''
  }</dd>
<dt>Working tree</dt><dd>${document.git.dirty === null ? 'unknown' : document.git.dirty ? 'dirty' : 'clean'}</dd>
<dt>Command</dt><dd><code>${escapeHtml(document.command)}</code></dd>
<dt>Timestamp</dt><dd><code>${escapeHtml(document.generatedAt)}</code></dd>
<dt>Corpus</dt><dd><code>${escapeHtml(document.corpus.root)}</code> · labels <code>${escapeHtml(
    document.corpus.digest,
  )}</code> · content <code>${escapeHtml(document.corpus.contentDigest)}</code></dd>
<dt>Rules</dt><dd><code>${escapeHtml(document.configuration.rules.source)}</code> · <code>${escapeHtml(
    document.configuration.rules.digest,
  )}</code></dd>
<dt>Graph</dt><dd>${escapeHtml(document.configuration.graph)}</dd>
<dt>Cases</dt><dd>${document.corpus.cases} (${document.corpus.vulnerable} vulnerable, ${document.corpus.safe} safe, ${document.corpus.negative} negative)</dd>
<dt>Document digest</dt><dd><code>${escapeHtml(document.digest)}</code></dd>
</dl>

<h2>Aggregates</h2>
<table>
<thead><tr><th>Metric</th><th>Value</th></tr></thead>
<tbody>
<tr><td>Product recall</td><td>${percent(document.aggregates.recall)} (${document.aggregates.caught}/${document.aggregates.expected})</td></tr>
<tr><td>Product precision</td><td>${percent(document.aggregates.precision)}</td></tr>
<tr><td>False positives</td><td>${document.aggregates.falsePositives}</td></tr>
<tr><td>False negatives</td><td>${document.aggregates.falseNegatives}</td></tr>
<tr><td>Unknown findings</td><td>${document.aggregates.unknownFindings} (${percent(document.aggregates.unknownRate)})</td></tr>
<tr><td>Excluded</td><td>${document.aggregates.excluded}</td></tr>
<tr><td>Complete run</td><td>${document.aggregates.complete ? 'yes' : 'no — a partial run is not a score'}</td></tr>
<tr><td>Outcomes</td><td>${Object.keys(document.aggregates.byOutcome)
    .sort()
    .map((outcome) => `${escapeHtml(outcome)} ${document.aggregates.byOutcome[outcome as FreezeCaseOutcome]}`)
    .join(' · ')}</td></tr>
<tr><td>States</td><td>exploitable ${document.aggregates.states.exploitable} · reachable ${document.aggregates.states.reachable} · present ${document.aggregates.states.present} · unknown ${document.aggregates.states.unknown} · other ${document.aggregates.states.other}</td></tr>
<tr><td>Cost per review</td><td>${costLine}</td></tr>
</tbody>
</table>

<h2>Per case</h2>
<table>
<thead><tr><th>Case</th><th>Category</th><th>Outcome</th><th>Caught by</th><th>Missed</th><th>Findings</th><th>Unknown</th><th>False positives</th><th>States</th></tr></thead>
<tbody>${rows}</tbody>
</table>

<h2>Skips and exclusions</h2>
${skips}

<h2>Unknowns</h2>
${unknowns}

<h2>False negatives</h2>
${misses}
</body>
</html>
`;
}

/** Write the JSON alone, creating its directory. */
export function writeFreezeJson(document: FreezeDocument, path: string): string {
  const jsonPath = resolve(path);
  mkdirSync(dirname(jsonPath), { recursive: true });
  writeFileSync(jsonPath, renderFreezeJson(document), 'utf8');
  return jsonPath;
}

/** Write the static board alone, creating its directory. */
export function writeFreezeBoard(document: FreezeDocument, path: string): string {
  const htmlPath = resolve(path);
  mkdirSync(dirname(htmlPath), { recursive: true });
  writeFileSync(htmlPath, renderFreezeBoard(document), 'utf8');
  return htmlPath;
}

/** Write the JSON and HTML beside each other. The caller names both paths. */
export function writeFreeze(
  document: FreezeDocument,
  paths: { json: string; html: string },
): { json: string; html: string } {
  return {
    json: writeFreezeJson(document, paths.json),
    html: writeFreezeBoard(document, paths.html),
  };
}
