/**
 * One scored run over an external suite.
 *
 * The whole design turns on one decision: a suite is **one programme**, so it
 * costs **one scan**. OWASP Benchmark is a single webapp and a case is a file
 * inside it; scanning 1,230 times would cost 1,230 times as much and answer the
 * same question. So this module materialises the tree once, scans it once
 * through the same pipeline `arniko scan` runs, and then matches many labels
 * against that one finding set.
 *
 * What that trade costs is stated in the result rather than hidden: a tool that
 * reports nothing pays nothing, which is why the denominators in `suiteScore.ts`
 * are per case and the over-claim column is per finding.
 */

import { createHash } from 'node:crypto';
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ruleFiles } from '../scanners/ruleSources.js';
import { scanners as registry } from '../scanners/index.js';
import { materialise, materialiseRules, readPackHeader, treeDigest, FixtureError, type ExtraPackRecord } from './fixtures.js';
import { loadCweTags, tagsFor } from './cweTags.js';
import { labelPathFor, loadOwaspExpectedResults } from './labels.js';
import { attemptProofs, type ProofCandidate, type ProofOutcome } from './proof.js';
import { applyEnvironment, createWorkspace, engineVersion, removeWorkspace, scanTarget } from './scan.js';
import type { CweTagMode, RuleConfiguration, SuiteCase, SuiteDescriptor } from './suite.js';
import {
  scoreSuite,
  type AmbiguousStates,
  type CategoryScore,
  type ClaimStats,
  type EvidenceStats,
  type StandardMetrics,
  type SuiteCaseResult,
} from './suiteScore.js';
import type { ScoredFinding } from './types.js';

/** Everything two runs must agree on for their numbers to be comparable. */
export interface SuiteConfiguration {
  /** The descriptor configuration this result belongs to. */
  id: string;
  /** What ran, in the words the report prints beside the row. */
  label: string;
  /** True for the configuration a default install runs: the headline row. */
  shipped: boolean;
  /** Why a reader does or does not get this one, when the descriptor says. */
  note?: string;
  /** Variables the run needed, so the printed command is the one that works. */
  env?: Record<string, string>;
  /**
   * Which of those were actually set when the scanner ran. A configuration
   * measured without the licence acceptance would otherwise carry the command
   * that sets it and no sign that it was absent.
   */
  envSet?: string[];
  scanners: string[];
  graph: 'on' | 'off';
  /**
   * Settings that changed the answer without changing the pack.
   *
   * Absent means the defaults, which is what the descriptor's shipped row runs:
   * written only when a row differs from them, so a reader can tell a row that
   * priced a toggle from one that did not.
   */
  options?: { interprocedural?: boolean; cweTagMode?: CweTagMode };
  rules: {
    source: string;
    digest: string;
    paths: string[];
    /** Packs committed here, cited so the file backing a version can be found. */
    packs?: Array<{ id: string; version: string; path: string; digest: string }>;
  };
}

export interface SuiteResult {
  schema: 'arniko.benchmark.suite/1';
  suite: {
    id: string;
    title: string;
    version: string;
    licence: string;
    /** sha256 over the materialised tree: the thing that was actually scanned. */
    digest: string;
    source: string;
    /** Languages present that this run could not analyse. */
    unsupported: string[];
  };
  engine: { name: 'arniko'; version: string; graph: 'on' | 'off' };
  /** When the run happened. The only field two runs of one digest may differ in. */
  generatedAt: string;
  configuration: SuiteConfiguration;
  matching: { rule: string; cweTagMode: string };
  completeness: { labelled: number; scored: number; caught: number; missed: number; excluded: number; unscored: number };
  /** False when anything was excluded, because a partial run is not a score. */
  comparable: boolean;
  standard: StandardMetrics;
  standardByFile: StandardMetrics;
  evidence: EvidenceStats;
  /** The second axis: of the claims a label can check, how many were right. */
  claims: ClaimStats;
  /** Proof attempts over the reachable findings, with the cap stated. */
  proof: ProofOutcome | null;
  /** Findings a reviewer cannot tell apart: one state word, two truths. */
  ambiguous: AmbiguousStates;
  perCategory: CategoryScore[];
  sample: { n: number; seed: number; frame: string; categories: number } | null;
  falseNegatives: Array<{ case: string; category: string; why: string }>;
  exclusions: Array<{ case: string; reason: string; detail: string }>;
  unlabelled: Array<{ file: string; line: number | null; rule: string | null; cwe: string | null; state: string }>;
  findings: ScoredFinding[];
  outcomes: SuiteCaseResult[];
  /** Why the run could not be scored at all, when it could not. */
  failure: string | null;
}

export class SuiteError extends Error {
  readonly problems: string[];
  constructor(problems: string[]) {
    super(`the suite cannot be scored: ${problems[0] ?? 'unknown problem'}`);
    this.name = 'SuiteError';
    this.problems = problems;
  }
}

/** Extensions each scanner reads, for the coverage note and the sample frame. */
const SCANNER_EXTENSIONS: Record<string, string[]> = {
  opengrep: ['.py', '.java', '.js', '.jsx', '.ts', '.tsx', '.go', '.rb', '.php', '.c', '.cpp', '.cs', '.kt', '.scala'],
  bearer: ['.py', '.java', '.js', '.jsx', '.ts', '.tsx', '.rb', '.php'],
  bandit: ['.py'],
  semgrep: ['.py', '.java', '.js', '.jsx', '.ts', '.tsx', '.go', '.rb', '.php', '.c', '.cpp'],
  codeql: ['.py', '.java', '.js', '.ts'],
};

/**
 * A rule id a reader can recognise.
 *
 * opengrep derives a rule's id from the path it was configured with, so the same
 * rule is `home.user...rules.python.lang.security.foo` on one machine and
 * `Users.x...` on another. The last segment is the id the rule pack itself
 * writes, which is the one thing about it that does not depend on where the pack
 * was checked out — and a SARIF file whose rule ids change per machine is not
 * reproducible.
 */
export function shortRuleId(rule: string | null, known?: Iterable<string>): string | null {
  if (rule === null) return null;
  if (known) {
    // A rule id is the whole suffix a pack declares, and our own carry dots
    // (`arniko.command-injection.python`). Taking the last segment rendered
    // every one of them as its language: a report that says a finding came from
    // `python` names no rule at all.
    let best: string | null = null;
    for (const id of known) {
      if (!rule.endsWith(id) || (rule.length > id.length && !rule.slice(0, rule.length - id.length).endsWith('.'))) continue;
      if (best === null || id.length > best.length) best = id;
    }
    if (best !== null) return best;
  }
  const last = rule.split('.').filter((part) => part !== '').pop();
  return last ?? rule;
}

function extensionsFor(scanners: string[]): string[] {
  const out = new Set<string>();
  for (const scanner of scanners) {
    for (const extension of SCANNER_EXTENSIONS[scanner] ?? []) out.add(extension);
  }
  return [...out].sort();
}

/** Every file under a tree with one of these extensions, relative and sorted. */
function filesWithExtensions(root: string, extensions: string[]): string[] {
  const wanted = new Set(extensions);
  const out: string[] = [];
  const walk = (dir: string): void => {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
      if (entry.name === '.git') continue;
      const abs = join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(abs);
        continue;
      }
      if (!entry.isFile()) continue;
      const dot = entry.name.lastIndexOf('.');
      if (dot < 0 || !wanted.has(entry.name.slice(dot).toLowerCase())) continue;
      out.push(relative(root, abs).split(sep).join('/'));
    }
  };
  walk(root);
  return out.sort();
}

/**
 * A deterministic per-category sample.
 *
 * Only for a suite too large to scan whole, and only with its seed recorded: a
 * sampled run is a different number from a full one, and the frame and seed sit
 * in the result beside it. Drawn per category so no class of case is
 * over-weighted by whichever ids happen to sort first.
 */
export function sample(cases: SuiteCase[], n: number, seed: number): { kept: SuiteCase[]; dropped: Set<string>; categories: number } {
  const byCategory = new Map<string, SuiteCase[]>();
  for (const entry of cases) {
    const list = byCategory.get(entry.category) ?? [];
    list.push(entry);
    byCategory.set(entry.category, list);
  }
  const kept: SuiteCase[] = [];
  const dropped = new Set<string>();
  const categories = [...byCategory.keys()].sort();
  const share = Math.max(1, Math.floor(n / Math.max(1, categories.length)));
  for (const category of categories) {
    const entries = [...(byCategory.get(category) ?? [])].sort((a, b) => a.id.localeCompare(b.id));
    // A stable order per seed: sort by a hash of the case and the seed rather
    // than by the id, so two seeds draw different cases.
    const ranked = entries
      .map((entry) => ({ entry, key: rankingKey(entry.id, seed) }))
      .sort((a, b) => a.key.localeCompare(b.key) || a.entry.id.localeCompare(b.entry.id))
      .map((item) => item.entry);
    for (const [index, entry] of ranked.entries()) {
      if (index < share) kept.push(entry);
      else dropped.add(entry.id);
    }
  }
  return { kept, dropped, categories: categories.length };
}

function rankingKey(id: string, seed: number): string {
  // A tiny string hash with the seed folded in: deterministic across runs and
  // platforms, which `Math.random` and `crypto` ordering would not be.
  let hash = 2166136261 ^ seed;
  for (let i = 0; i < id.length; i++) {
    hash ^= id.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return (hash >>> 0).toString(16).padStart(8, '0');
}

/**
 * The pack behind a registry reference has no commit and no digest: it is
 * resolved from the registry when the scanner runs. The result says that
 * instead of printing a digest, because a digest it does not have would be a
 * reproducibility claim the run cannot back.
 */
export const REGISTRY_UNPINNED = 'unpinned:registry';

/**
 * The configuration a run uses: the one asked for, or the first one, which the
 * descriptor is required to mark as the configuration a default install runs.
 */
function configurationFor(descriptor: SuiteDescriptor, id: string | undefined): RuleConfiguration {
  const requested = id ?? descriptor.configurations[0]?.id;
  const found = descriptor.configurations.find((configuration) => configuration.id === requested);
  if (!found) {
    throw new SuiteError([
      `suite '${descriptor.id}' publishes no configuration '${requested}'; it publishes ${descriptor.configurations.map((configuration) => configuration.id).join(', ')}`,
    ]);
  }
  return found;
}

export interface SuiteRunOptions {
  descriptor: SuiteDescriptor;
  /** Where suites are cached; defaults to `~/.arniko/suites`. */
  cache?: string;
  /** A tree already on disk, instead of fetching the descriptor's source. */
  target?: string;
  /** A rule pack already on disk, instead of the configuration's own. */
  rules?: string;
  /**
   * Which of the descriptor's configurations to run. Defaults to the first,
   * which every descriptor is required to mark as the shipped one.
   */
  configuration?: string;
  graph: 'on' | 'off';
  sample?: { n: number; seed: number };
  /**
   * Attempt an executable proof for each reachable finding, up to `limit`.
   * Absent means no attempt was made, which the report says rather than
   * reporting a rate of zero.
   */
  verify?: { limit: number };
  onProgress?: (stage: string, detail: string) => void;
}

/**
 * Runs a suite end to end and returns the result document.
 *
 * A failure to materialise is a refusal, not a zero: the caller gets a
 * `SuiteError` naming what was missing, because "we could not obtain the suite"
 * and "we scored zero" are different statements and only one of them is true.
 */
/**
 * Every pack under a rule root that carries a citable header, in a stable order.
 *
 * The files come from `ruleFiles`, the reader the scanner uses, so a suite and a
 * scan name the same packs: a root may hold several packs (`rules/first-party`
 * holds three) or one file, and it may hold directories. A YAML with no header
 * is a rule the operator wrote rather than a pack, and it is not named as one
 * here because the pack list is what a pack's version is cited from.
 */
function packsUnder(root: string): string[] {
  return ruleFiles(root).filter((file) => /^\s*#\s*pack:\s*\S+/m.test(readFileSync(file, 'utf8')));
}

export async function runSuite(options: SuiteRunOptions): Promise<SuiteResult> {
  const { descriptor } = options;
  const progress = options.onProgress ?? (() => undefined);
  const extensions = extensionsFor(descriptor.scanners);

  progress('materialise', descriptor.source.kind === 'git' ? `${descriptor.source.repo}@${descriptor.source.commit.slice(0, 7)}` : descriptor.source.path);
  let tree;
  try {
    tree = await materialise({
      id: descriptor.id,
      source: options.target ? { kind: 'directory', path: options.target } : descriptor.source,
      ...(options.cache ? { cache: options.cache } : {}),
      analysed: ['python', 'java', 'javascript', 'typescript'],
      reuse: false,
    });
  } catch (error) {
    if (error instanceof FixtureError) throw new SuiteError([error.message]);
    throw error;
  }

  const configuration = configurationFor(descriptor, options.configuration);
  const spec = configuration.rules;
  progress('rules', spec.kind === 'registry' ? spec.locator : spec.kind === 'git' ? spec.repo : spec.path);
  let rules: { roots: string[]; labels: string[]; digest: string; source: string; packs: ExtraPackRecord[] };
  try {
    // A rule argument may name several packs, and each becomes its own root:
    // one `--config` each, the load a default install performs. Specifying it
    // overrides the descriptor's configuration, which is how a measurement is
    // pointed at the plan a user gets rather than a directory that happens to
    // hold the same files.
    const roots = options.rules ? options.rules.split(',').map((entry) => entry.trim()).filter(Boolean) : [];
    if (roots.length > 0) {
      const packs: ExtraPackRecord[] = roots.flatMap((root) =>
        packsUnder(root).map((file) => {
          const declared = readPackHeader(file);
          return {
            id: declared.id,
            version: declared.version,
            path: relative(fileURLToPath(new URL('../..', import.meta.url)), file),
            digest: `sha256:${createHash('sha256').update(readFileSync(file)).digest('hex')}`,
          };
        }),
      );
      rules = {
        roots,
        labels: roots,
        digest: roots.map((root) => treeDigest(root)).join('+'),
        source: packs.length === 0 ? roots.map((root) => `path:${root}`).join('+') : packs.map((pack) => `pack:${pack.id}@${pack.version}`).join('+'),
        packs,
      };
    } else {
      rules =
        spec.kind === 'registry'
          ? { roots: [spec.locator], labels: [spec.locator], digest: REGISTRY_UNPINNED, source: `registry:${spec.locator}`, packs: [] }
          : await materialiseRules({ id: `${descriptor.id}--${configuration.id}`, rules: spec, ...(options.cache ? { cache: options.cache } : {}) });
    }
  } catch (error) {
    if (error instanceof FixtureError) throw new SuiteError([error.message]);
    throw error;
  }

  // The rule packs the run configured, read for the tags each rule declares. A
  // finding carries the one tag its scanner reported; a rule that names the
  // same defect under a neighbouring CWE is a detection, and this is what lets
  // the `any` matching mode see it.
  const cweTags = loadCweTags(rules.roots);

  const problems: string[] = [];
  if (descriptor.labels.kind !== 'owasp-expected-results') problems.push(`the '${descriptor.labels.kind}' label source is not implemented`);
  if (!descriptor.labels.codeRoot) problems.push(`an owasp label source needs 'labels.codeRoot'`);
  if (!descriptor.labels.extension) problems.push(`an owasp label source needs 'labels.extension'`);
  if (problems.length > 0) throw new SuiteError(problems);

  const loaded = loadOwaspExpectedResults(labelPathFor(tree.root, descriptor.labels.path), {
    root: tree.root,
    codeRoot: descriptor.labels.codeRoot ?? '',
    extension: descriptor.labels.extension ?? '',
  });
  if (loaded.problems.length > 0) throw new SuiteError(loaded.problems);
  if (loaded.header?.version && loaded.header.version !== descriptor.version) {
    throw new SuiteError([
      `the suite's labels say version ${loaded.header.version} but the descriptor says ${descriptor.version}; that is a different suite and its digest changes with it`,
    ]);
  }

  const cases = loaded.cases;
  const sampled = options.sample && options.sample.n > 0 ? sample(cases, options.sample.n, options.sample.seed) : null;
  const dropped = sampled ? sampled.dropped : undefined;

  const missingScanners = descriptor.scanners.filter((scanner) => !(scanner in registry));
  if (missingScanners.length > 0) throw new SuiteError([`the descriptor names scanners this build does not register: ${missingScanners.join(', ')}`]);

  progress('scan', `${cases.length} labelled cases in one tree`);
  const workspace = createWorkspace();
  // One `--config` per directory; `resolveRuleSources` splits on commas, so the
  // environment carries the list the adapter will pass on.
  const ruleArgument = rules.roots.join(',');
  const restore = applyEnvironment({ rules: ruleArgument, graph: options.graph });
  const scannerOptions = configuration.options;
  const tagMode = scannerOptions?.cweTagMode ?? descriptor.matching.cweTagMode;
  let scanned;
  try {
    scanned = await scanTarget(
      workspace.target('suite', 'vulnerable', tree.root),
      'suite',
      'vulnerable',
      descriptor.scanners,
      {
        rules: ruleArgument,
        graph: options.graph,
      },
      scannerOptions,
    );
  } finally {
    restore();
    removeWorkspace(workspace.root);
  }

  const claimed = filesWithExtensions(tree.root, extensions);
  const scannedFiles = new Set(claimed);
  const stopped = scanned.scanners.filter((scanner) => scanner.status !== 'completed').map((scanner) => ({
    scanner: scanner.id,
    status: scanner.status,
    reason: scanner.reason,
  }));
  const complete = stopped.length === 0;

  // A proof attempt needs the materialised tree: the verifier reads the source
  // the finding points into and runs a check against it.
  let proof: ProofOutcome | null = null;
  if (options.verify) {
    // Findings from cases the sample left out are in no frame, so they are not
    // in the attempt set either: a proof rate over cases the result calls
    // `unscored` mixes two frames inside one number.
    const droppedFiles = new Set((dropped ? cases.filter((entry) => dropped.has(entry.id)) : []).flatMap((entry) => entry.where.files));
    const candidates: ProofCandidate[] = scanned.findings
      .filter((finding) => !(finding.file !== null && droppedFiles.has(finding.file)))
      .filter((finding) => finding.state === 'reachable' || finding.state === 'exploitable')
      .map((finding) => ({
        case: finding.case,
        file: finding.file ?? '',
        line: finding.line,
        cwe: finding.cwe ?? null,
        scanner: finding.scanner,
        rule: shortRuleId(finding.rule, cweTags.keys()),
      }))
      .filter((candidate) => candidate.file !== '')
      .sort(
        (a, b) =>
          a.file.localeCompare(b.file) ||
          (a.line ?? 0) - (b.line ?? 0) ||
          (a.rule ?? '').localeCompare(b.rule ?? ''),
      );
    progress('verify', `${Math.min(candidates.length, options.verify.limit)} of ${candidates.length} reachable findings`);
    proof = await attemptProofs({ root: tree.root, candidates, limit: options.verify.limit });
  }

  const scoring = scoreSuite({
    // The full labelled frame, not just the sample: a case the sample left out
    // is still a label, and it has to appear as `unscored` so the four outcomes
    // add up to the number of labels rather than to the number of cases kept.
    cases,
    findings: scanned.findings.map((finding) => ({
      scanner: finding.scanner,
      rule: shortRuleId(finding.rule, cweTags.keys()),
      cwe: finding.cwe ?? null,
      cwes: tagsFor(finding.rule, finding.cwe ?? null, cweTags),
      file: finding.file,
      line: finding.line,
      state: finding.state,
    })),
    scannedFiles,
    stopped,
    complete,
    cweTagMode: tagMode,
    analysedExtensions: extensions,
    ...(dropped ? { unscored: dropped } : {}),
    ...(proof ? { proof } : {}),
  });

  const findings = scanned.findings.map((finding) => ({ ...finding, rule: shortRuleId(finding.rule, cweTags.keys()) }));
  return {
    schema: 'arniko.benchmark.suite/1',
    suite: {
      id: descriptor.id,
      title: descriptor.title,
      version: descriptor.version,
      licence: descriptor.licence,
      digest: tree.digest,
      source: descriptor.source.kind === 'git' ? `gitsha:${descriptor.source.commit}` : `path:${descriptor.source.path}`,
      unsupported: tree.unsupported,
    },
    engine: { name: 'arniko', version: engineVersion(), graph: options.graph },
    generatedAt: new Date().toISOString(),
    configuration: {
      id: configuration.id,
      label: options.rules ? `${configuration.label} — overridden by --rules ${options.rules}` : configuration.label,
      shipped: configuration.shipped,
      ...(configuration.note ? { note: configuration.note } : {}),
      ...(configuration.env ? { env: configuration.env } : {}),
      ...(configuration.env
        ? {
            envSet: Object.keys(configuration.env).filter((name) =>
              (process.env[name] ?? '')
                .split(',')
                .map((entry) => entry.trim().toLowerCase())
                .includes(configuration.env![name]!.toLowerCase()),
            ),
          }
        : {}),
      scanners: scanned.scanners.map((scanner) => `${scanner.id}:${scanner.status}`),
      graph: options.graph,
      ...(configuration.options ? { options: configuration.options } : {}),
      rules: {
        source: rules.source,
        digest: rules.digest,
        paths: rules.labels,
        ...(rules.packs.length > 0 ? { packs: rules.packs } : {}),
      },
    },
    matching: { rule: descriptor.matching.rule, cweTagMode: tagMode },
    completeness: scoring.completeness,
    comparable: scoring.completeness.excluded === 0,
    standard: scoring.standard,
    standardByFile: scoring.standardByFile,
    evidence: scoring.evidence,
    claims: scoring.claims,
    ambiguous: scoring.ambiguous,
    proof,
    perCategory: scoring.perCategory,
    sample: sampled ? { n: sampled.kept.length, seed: options.sample?.seed ?? 0, frame: 'per-category', categories: sampled.categories } : null,
    falseNegatives: scoring.falseNegatives,
    exclusions: scoring.exclusions,
    unlabelled: scoring.unlabelled,
    findings,
    outcomes: scoring.outcomes,
    failure: complete ? null : `scanners did not complete: ${stopped.map((scanner) => `${scanner.scanner} ${scanner.status}`).join(', ')}`,
  };
}
