/**
 * The offline benchmark harness for Arniko's built-in scanners.
 *
 * It scores four first-party detection classes on a pinned synthetic corpus in
 * this repository: local SAST rules (through the local opengrep binary), the
 * in-process secrets pack, the in-process IaC check pack, and the in-process
 * dependency matcher against a local advisory database built from the corpus.
 *
 * The rules are the same ones the product-level benchmark uses, with one
 * difference of scope: this harness names its corpus and limitations beside
 * every number, reports explicit TP/FP counts, and makes no network call. A
 * scanner that did not run is reported as not run, never as a clean score.
 */

import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { isAbsolute, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { updateAdvisoryDatabase } from '../dependencies/database/update.js';
import { ECOSYSTEMS } from '../dependencies/ecosystems.js';
import { scanDependencies } from '../dependencies/scan.js';
import { ArnikoIacScanner } from '../scanners/arnikoIac.js';
import { findingFingerprint } from '../scanners/deterministic.js';
import { SecretsScanner } from '../secrets/index.js';
import { packIdentity } from '../secrets/pack.js';

const REPO = fileURLToPath(new URL('../../', import.meta.url));

export const OFFLINE_CORPUS_ROOT = 'benchmark/offline-corpus';
export const OFFLINE_CORPUS_SCHEMA = 'arniko.offline-corpus/1';
export const OFFLINE_RESULT_SCHEMA = 'arniko.offline-benchmark/1';

export type OfflineClass = 'sast' | 'secrets' | 'iac' | 'dependencies';
export type OfflineTargetKind = 'vulnerable' | 'safe' | 'negative';

export interface OfflineCase {
  id: string;
  class: OfflineClass;
  directory: string;
  description: string;
  expectRuleIds: string[];
  trees: Partial<Record<OfflineTargetKind, string>>;
}

export interface OfflineCorpus {
  root: string;
  manifest: {
    schema: string;
    version: string;
    description: string;
    fixedDate: string;
    pinned: string;
    limitations: string[];
  };
  digest: string;
  cases: OfflineCase[];
  tokens: Record<string, string>;
}

export interface OfflineFinding {
  ruleId: string;
  file: string | null;
  line: number | null;
  fingerprint: string | null;
}

export interface OfflineTreeRun {
  kind: OfflineTargetKind;
  status: 'ran' | 'not_run' | 'failed';
  reason?: string;
  findings: OfflineFinding[];
  coverage?: { checked?: number; complete?: boolean; unknown?: number };
}

export interface OfflineCaseResult {
  id: string;
  class: OfflineClass;
  expected: boolean;
  expectedRuleIds: string[];
  caught: boolean;
  truePositives: number;
  falsePositives: number;
  trees: OfflineTreeRun[];
}

export interface OfflineClassResult {
  class: OfflineClass;
  scanner: string;
  status: 'ran' | 'not_run';
  reason?: string;
  expected: number;
  caught: number;
  missed: number;
  recall: number | null;
  truePositives: number;
  falsePositives: number;
  precision: number | null;
  findings: number;
  cleanTrees: number;
  falsePositiveTrees: number;
  cases: OfflineCaseResult[];
}

export interface OfflineBenchmarkResult {
  schema: string;
  corpus: { root: string; version: string; digest: string; cases: number };
  scanners: Record<string, { name: string; version: string | null; status: 'ran' | 'not_run' }>;
  classes: OfflineClassResult[];
  totals: {
    scoredClasses: number;
    expected: number;
    caught: number;
    recall: number | null;
    truePositives: number;
    falsePositives: number;
    precision: number | null;
  };
  limitations: string[];
  network: { mode: 'offline'; secretValidation: 'off' };
}

const CLASS_ORDER: OfflineClass[] = ['sast', 'secrets', 'iac', 'dependencies'];

function binaryVersion(name: string): string | null {
  const probe = spawnSync(name, ['--version'], { encoding: 'utf8' });
  if (probe.error || probe.status !== 0) return null;
  return probe.stdout.trim().split('\n')[0] ?? null;
}

function sha256(value: string | Buffer): string {
  return createHash('sha256').update(value).digest('hex');
}

/** Every file under a root, relative and sorted by code unit. */
function filesUnder(root: string): string[] {
  const out: string[] = [];
  const walk = (current: string): void => {
    for (const entry of readdirSync(current, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))) {
      const path = join(current, entry.name);
      if (entry.isDirectory()) walk(path);
      else if (entry.isFile()) out.push(path);
    }
  };
  walk(root);
  return out.sort();
}

/** Digest over every corpus file except the manifest that stores the pin. */
export function offlineCorpusDigest(root = join(REPO, OFFLINE_CORPUS_ROOT)): string {
  const hash = createHash('sha256');
  for (const file of filesUnder(root)) {
    const rel = relative(root, file).replace(/\\/g, '/');
    if (rel === 'manifest.json') continue;
    hash.update(rel);
    hash.update('\u0000');
    hash.update(readFileSync(file));
    hash.update('\n');
  }
  return `sha256:${hash.digest('hex')}`;
}

export function loadOfflineCorpus(root = join(REPO, OFFLINE_CORPUS_ROOT)): OfflineCorpus {
  const manifestPath = join(root, 'manifest.json');
  if (!existsSync(manifestPath)) throw new Error(`no offline corpus manifest at ${manifestPath}`);
  const manifest = JSON.parse(readFileSync(manifestPath, 'utf8')) as OfflineCorpus['manifest'];
  if (manifest.schema !== OFFLINE_CORPUS_SCHEMA) {
    throw new Error(`offline corpus manifest schema is '${manifest.schema}', expected '${OFFLINE_CORPUS_SCHEMA}'`);
  }
  const digest = offlineCorpusDigest(root);
  if (manifest.pinned !== digest) {
    throw new Error(`offline corpus pin mismatch: manifest has ${manifest.pinned}, files digest to ${digest}`);
  }
  const tokensPath = join(root, 'synthetic-tokens.json');
  const rawTokens = JSON.parse(readFileSync(tokensPath, 'utf8')) as Record<string, string[]>;
  const tokens: Record<string, string> = {};
  for (const [name, fragments] of Object.entries(rawTokens)) {
    if (!Array.isArray(fragments) || fragments.some((entry) => typeof entry !== 'string')) {
      throw new Error(`synthetic token ${name} must be an array of string fragments`);
    }
    tokens[name] = fragments.join('');
  }

  const cases: OfflineCase[] = [];
  for (const klass of CLASS_ORDER) {
    const classDir = join(root, klass);
    if (!existsSync(classDir)) continue;
    for (const entry of readdirSync(classDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      if (!entry.isDirectory()) continue;
      const directory = join(classDir, entry.name);
      const labelPath = join(directory, 'case.json');
      if (!existsSync(labelPath)) continue;
      const label = JSON.parse(readFileSync(labelPath, 'utf8')) as {
        id?: unknown;
        class?: unknown;
        description?: unknown;
        expect?: { ruleIds?: unknown };
      };
      if (label.id !== entry.name) throw new Error(`${labelPath}: id must equal its directory name`);
      if (label.class !== klass) throw new Error(`${labelPath}: class must equal '${klass}'`);
      const ruleIds = label.expect?.ruleIds;
      if (!Array.isArray(ruleIds) || ruleIds.some((id) => typeof id !== 'string' || id === '')) {
        throw new Error(`${labelPath}: expect.ruleIds must be an array of rule ids`);
      }
      const trees: OfflineCase['trees'] = {};
      for (const kind of ['vulnerable', 'safe', 'negative'] as const) {
        const path = join(directory, kind);
        if (existsSync(path) && statSync(path).isDirectory()) trees[kind] = path;
      }
      if (ruleIds.length > 0) {
        if (!trees.vulnerable) throw new Error(`${labelPath}: an expected case needs a vulnerable/ tree`);
        if (!trees.safe) throw new Error(`${labelPath}: an expected case needs a safe/ twin`);
      } else if (!trees.negative) {
        throw new Error(`${labelPath}: a negative case needs a negative/ tree`);
      }
      cases.push({
        id: entry.name,
        class: klass,
        directory,
        description: String(label.description ?? ''),
        expectRuleIds: ruleIds as string[],
        trees,
      });
    }
  }
  if (cases.length === 0) throw new Error(`offline corpus at ${root} holds no cases`);
  return { root, manifest, digest, cases, tokens };
}

function materialiseTree(source: string, destination: string, tokens: Record<string, string>): void {
  cpSync(source, destination, { recursive: true });
  for (const file of filesUnder(destination)) {
    let text = readFileSync(file, 'utf8');
    for (const [name, value] of Object.entries(tokens)) text = text.split(`{{${name}}}`).join(value);
    writeFileSync(file, text);
  }
}

function normaliseSastRuleId(checkId: string): string {
  const at = checkId.indexOf('arniko.');
  return at >= 0 ? checkId.slice(at) : checkId;
}

function offlineEnv(): NodeJS.ProcessEnv {
  const dead = 'http://127.0.0.1:9';
  const env = { ...process.env };
  delete env['SEMGREP_RULES'];
  delete env['OPENGREP_RULES'];
  delete env['ARNIKO_RULES_SOURCES'];
  env['HTTP_PROXY'] = dead;
  env['HTTPS_PROXY'] = dead;
  env['http_proxy'] = dead;
  env['https_proxy'] = dead;
  return env;
}

function sastConfigs(): string[] {
  return [
    join(REPO, 'rules', 'first-party'),
    join(REPO, 'rules', 'python-web', 'python-web.yml'),
    join(REPO, 'rules', 'java-web', 'java-web.yml'),
    join(REPO, 'rules', 'security-extra', 'security-extra.yml'),
  ];
}

function runSastCorpus(sastRoot: string, available: boolean): { status: 'ran' | 'not_run' | 'failed'; reason?: string; byTree: Map<string, OfflineFinding[]> } {
  if (!available) {
    return { status: 'not_run', reason: 'opengrep is not on PATH, so no SAST rule was tested', byTree: new Map() };
  }
  const byTree = new Map<string, OfflineFinding[]>();
  const configs = sastConfigs();
  const argv = ['scan'];
  for (const config of configs) argv.push('--config', config);
  argv.push('--json', '--quiet', '--disable-version-check', '--no-git-ignore', sastRoot);
  const run = spawnSync('opengrep', argv, {
    encoding: 'utf8',
    env: offlineEnv(),
    maxBuffer: 64 * 1024 * 1024,
  });
  if (run.error) return { status: 'failed', reason: `opengrep could not start: ${run.error.message}`, byTree };
  if (run.status !== 0 && run.status !== 1) {
    return {
      status: 'failed',
      reason: `opengrep exited ${run.status}: ${(run.stderr ?? '').trim().split('\n').slice(-1)[0] ?? ''}`,
      byTree,
    };
  }
  let parsed: { results?: Array<{ check_id?: string; path?: string; start?: { line?: number }; extra?: { fingerprint?: string } }> };
  try {
    parsed = JSON.parse(run.stdout) as typeof parsed;
  } catch {
    return { status: 'failed', reason: 'opengrep printed no parseable JSON report', byTree };
  }
  if (!Array.isArray(parsed.results)) {
    return { status: 'failed', reason: 'opengrep report has no results array', byTree };
  }
  for (const result of parsed.results) {
    const rawPath = result.path ?? '';
    const absolute = rawPath === '' ? '' : isAbsolute(rawPath) ? rawPath : resolve(REPO, rawPath);
    const rel = absolute === '' ? '' : relative(sastRoot, absolute).replace(/\\/g, '/');
    const parts = rel.split('/');
    if (parts.length < 3) continue;
    const key = `${parts[0]}/${parts[1]}`;
    const list = byTree.get(key) ?? [];
    const ruleId = normaliseSastRuleId(String(result.check_id ?? ''));
    const file = parts.slice(2).join('/');
    const line = result.start?.line ?? null;
    list.push({
      ruleId,
      file,
      line,
      fingerprint: findingFingerprint({ tool: 'opengrep', ruleId, file, line: line ?? undefined }),
    });
    byTree.set(key, list);
  }
  for (const list of byTree.values()) {
    list.sort((a, b) => {
      const byFile = (a.file ?? '').localeCompare(b.file ?? '');
      if (byFile !== 0) return byFile;
      const byLine = (a.line ?? 0) - (b.line ?? 0);
      if (byLine !== 0) return byLine;
      return a.ruleId.localeCompare(b.ruleId);
    });
  }
  return { status: 'ran', byTree };
}

function pinDatabaseReadDate(database: string, readAt: string): void {
  const { DatabaseSync } = createRequire(import.meta.url)('node:sqlite') as {
    DatabaseSync: new (path: string) => { prepare(sql: string): { run(...args: unknown[]): unknown }; close(): void };
  };
  const handle = new DatabaseSync(database);
  try {
    handle.prepare('UPDATE source SET read_at = ?').run(readAt);
  } finally {
    handle.close();
  }
}

async function buildDependencyDatabase(corpus: OfflineCorpus, work: string): Promise<string> {
  const database = join(work, 'advisories.sqlite');
  const fromPaths: Partial<Record<(typeof ECOSYSTEMS)[number], string>> = {};
  for (const ecosystem of ECOSYSTEMS) {
    const path = join(corpus.root, 'dependencies', 'osv', ecosystem);
    if (existsSync(path)) fromPaths[ecosystem] = path;
  }
  await updateAdvisoryDatabase({
    output: database,
    fromPaths,
    offline: true,
    now: new Date(corpus.manifest.fixedDate),
  });
  pinDatabaseReadDate(database, corpus.manifest.fixedDate);
  return database;
}

async function runSecretsTree(tree: string): Promise<OfflineTreeRunSafe> {
  const result = await new SecretsScanner({}).run({ type: 'codebase', identifier: tree });
  if (result.status !== 'completed') {
    return { status: 'failed', reason: result.reason ?? result.error ?? `secrets scanner ${result.status}`, findings: [] };
  }
  return {
    status: 'ran',
    findings: result.findings.map((finding) => ({
      ruleId: finding.ruleId ?? '',
      file: finding.location?.file ?? null,
      line: finding.location?.line ?? null,
      fingerprint: typeof finding.metadata?.['fingerprint'] === 'string' ? finding.metadata['fingerprint'] : null,
    })),
  };
}

type OfflineTreeRunSafe = Omit<OfflineTreeRun, 'kind'>;

async function runIacTree(tree: string): Promise<OfflineTreeRunSafe> {
  const result = await new ArnikoIacScanner().scan({ type: 'codebase', identifier: tree });
  if (result.status !== 'completed') {
    return { status: 'failed', reason: result.reason ?? result.error ?? `iac scanner ${result.status}`, findings: [] };
  }
  return {
    status: 'ran',
    findings: result.findings.map((finding) => ({
      ruleId: finding.ruleId ?? '',
      file: finding.location?.file ?? null,
      line: finding.location?.line ?? null,
      fingerprint: typeof finding.metadata?.['fingerprint'] === 'string' ? finding.metadata['fingerprint'] : null,
    })),
  };
}

async function runDependenciesTree(tree: string, database: string, now: Date): Promise<OfflineTreeRunSafe> {
  const result = await scanDependencies({ projectPath: tree, databasePath: database, now });
  const unknown = result.resolutions.filter((resolution) => resolution.outcome.kind === 'unchecked').length;
  return {
    status: 'ran',
    findings: result.findings.map((finding) => ({
      ruleId: finding.id,
      file: finding.package.purl,
      line: null,
      fingerprint: `sha256:${sha256(`${finding.id}:${finding.package.purl}`)}`,
    })),
    coverage: {
      checked: result.coverage.checked,
      complete: result.coverage.complete,
      unknown,
    },
  };
}

function scannerName(klass: OfflineClass): string {
  switch (klass) {
    case 'sast':
      return 'opengrep-local-rules';
    case 'secrets':
      return 'arniko-secrets';
    case 'iac':
      return 'arniko-iac';
    case 'dependencies':
      return 'dependencies';
  }
}

export interface OfflineBenchmarkOptions {
  /** Corpus root; defaults to the committed corpus. */
  corpusRoot?: string;
  /** Keep the materialised scratch trees and database. */
  keep?: boolean;
}

/** Runs the pinned corpus and returns the per-class counts. */
export async function runOfflineBenchmark(options: OfflineBenchmarkOptions = {}): Promise<OfflineBenchmarkResult> {
  const corpus = loadOfflineCorpus(options.corpusRoot ?? join(REPO, OFFLINE_CORPUS_ROOT));
  const work = mkdtempSync(join(tmpdir(), 'arniko-offline-benchmark-'));
  const fixedDate = new Date(corpus.manifest.fixedDate);
  try {
    const database = await buildDependencyDatabase(corpus, work);
    const opengrepVersion = binaryVersion('opengrep');
    const sastAvailable = opengrepVersion !== null;
    const sastRoot = join(work, 'sast-corpus');
    if (sastAvailable) {
      for (const entry of corpus.cases.filter((item) => item.class === 'sast')) {
        for (const kind of ['vulnerable', 'safe', 'negative'] as const) {
          const source = entry.trees[kind];
          if (source) materialiseTree(source, join(sastRoot, entry.id, kind), corpus.tokens);
        }
      }
    }
    const sastRun = sastAvailable ? runSastCorpus(sastRoot, true) : null;

    const classes: OfflineClassResult[] = [];
    for (const klass of CLASS_ORDER) {
      const cases = corpus.cases.filter((entry) => entry.class === klass);
      const results: OfflineCaseResult[] = [];
      let expected = 0;
      let caught = 0;
      let truePositives = 0;
      let falsePositives = 0;
      let findingsTotal = 0;
      let cleanTrees = 0;
      let falsePositiveTrees = 0;
      let status: 'ran' | 'not_run' = 'ran';
      let reason: string | undefined;

      if (klass === 'sast' && (!sastAvailable || sastRun === null || sastRun.status !== 'ran')) {
        status = 'not_run';
        reason = sastRun?.reason ?? 'opengrep is not on PATH, so no SAST rule was tested';
      }

      for (const entry of cases) {
        const treeRuns: OfflineTreeRun[] = [];
        for (const kind of ['vulnerable', 'safe', 'negative'] as const) {
          const source = entry.trees[kind];
          if (!source) continue;
          if (status === 'not_run') {
            treeRuns.push({ kind, status: 'not_run', reason, findings: [] });
            continue;
          }
          const tree = klass === 'sast' ? join(sastRoot, entry.id, kind) : join(work, klass, entry.id, kind);
          if (klass !== 'sast') materialiseTree(source, tree, corpus.tokens);
          let run: OfflineTreeRunSafe;
          if (klass === 'sast') {
            const findings = sastRun?.byTree.get(`${entry.id}/${kind}`) ?? [];
            run = { status: 'ran', findings };
          } else if (klass === 'secrets') {
            run = await runSecretsTree(tree);
          } else if (klass === 'iac') {
            run = await runIacTree(tree);
          } else {
            run = await runDependenciesTree(tree, database, fixedDate);
          }
          if (run.status === 'failed') {
            status = 'not_run';
            reason = run.reason ?? `${klass} scanner failed`;
          }
          treeRuns.push({ kind, ...run });
        }

        const isExpected = entry.expectRuleIds.length > 0;
        const vulnerable = treeRuns.find((run) => run.kind === 'vulnerable');
        const matched = vulnerable
          ? vulnerable.findings.filter((finding) => entry.expectRuleIds.includes(finding.ruleId))
          : [];
        const unexpected = vulnerable
          ? vulnerable.findings.filter((finding) => !entry.expectRuleIds.includes(finding.ruleId))
          : [];
        const cleanRuns = treeRuns.filter((run) => run.kind === 'safe' || run.kind === 'negative');
        const cleanFindings = cleanRuns.reduce((sum, run) => sum + run.findings.length, 0);
        const caseTp = matched.length;
        const caseFp = unexpected.length + cleanFindings;
        if (isExpected) {
          expected += 1;
          if (matched.length > 0) caught += 1;
        }
        truePositives += caseTp;
        falsePositives += caseFp;
        findingsTotal += treeRuns.reduce((sum, run) => sum + run.findings.length, 0);
        cleanTrees += cleanRuns.length;
        if (cleanFindings > 0) falsePositiveTrees += 1;
        results.push({
          id: entry.id,
          class: klass,
          expected: isExpected,
          expectedRuleIds: entry.expectRuleIds,
          caught: matched.length > 0,
          truePositives: caseTp,
          falsePositives: caseFp,
          trees: treeRuns,
        });
      }

      const scored = status === 'ran';
      classes.push({
        class: klass,
        scanner: scannerName(klass),
        status,
        ...(reason ? { reason } : {}),
        expected,
        caught: scored ? caught : 0,
        missed: scored ? expected - caught : expected,
        recall: scored && expected > 0 ? caught / expected : null,
        truePositives: scored ? truePositives : 0,
        falsePositives: scored ? falsePositives : 0,
        precision: scored && truePositives + falsePositives > 0 ? truePositives / (truePositives + falsePositives) : null,
        findings: scored ? findingsTotal : 0,
        cleanTrees,
        falsePositiveTrees,
        cases: results,
      });
    }

    const scoredClasses = classes.filter((entry) => entry.status === 'ran');
    const totalExpected = scoredClasses.reduce((sum, entry) => sum + entry.expected, 0);
    const totalCaught = scoredClasses.reduce((sum, entry) => sum + entry.caught, 0);
    const totalTp = scoredClasses.reduce((sum, entry) => sum + entry.truePositives, 0);
    const totalFp = scoredClasses.reduce((sum, entry) => sum + entry.falsePositives, 0);

    return {
      schema: OFFLINE_RESULT_SCHEMA,
      corpus: {
        root: OFFLINE_CORPUS_ROOT,
        version: corpus.manifest.version,
        digest: corpus.digest,
        cases: corpus.cases.length,
      },
      scanners: {
        sast: { name: 'opengrep-local-rules', version: opengrepVersion, status: sastAvailable ? 'ran' : 'not_run' },
        secrets: { name: 'arniko-secrets', version: packIdentity().version, status: 'ran' },
        iac: { name: 'arniko-iac', version: '1.0.0', status: 'ran' },
        dependencies: { name: 'dependencies', version: '1.0.0', status: 'ran' },
      },
      classes,
      totals: {
        scoredClasses: scoredClasses.length,
        expected: totalExpected,
        caught: totalCaught,
        recall: totalExpected > 0 ? totalCaught / totalExpected : null,
        truePositives: totalTp,
        falsePositives: totalFp,
        precision: totalTp + totalFp > 0 ? totalTp / (totalTp + totalFp) : null,
      },
      limitations: corpus.manifest.limitations,
      network: { mode: 'offline', secretValidation: 'off' },
    };
  } finally {
    if (!options.keep) rmSync(work, { recursive: true, force: true });
  }
}

function percent(value: number | null): string {
  return value === null ? '—' : `${(value * 100).toFixed(1)}%`;
}

/** Markdown page rendered from a result; no timestamps, so reruns match. */
export function renderOfflineReport(result: OfflineBenchmarkResult): string {
  const lines: string[] = [];
  lines.push('# Offline built-in scanner benchmark');
  lines.push('');
  lines.push('Generated by `scripts/offline-benchmark.ts`.');
  lines.push('');
  lines.push(`Corpus: \`${result.corpus.root}\` version ${result.corpus.version}. Cases: ${result.corpus.cases}.`);
  lines.push('');
  lines.push(`Digest: \`${result.corpus.digest}\`.`);
  lines.push('');
  lines.push('No network call is made. Secret validation is off.');
  lines.push('');
  lines.push('**These labels are ours.** The corpus is written by this project.');
  lines.push('It tests built-in offline scanners on planted weaknesses and safe twins.');
  lines.push('It is not an independent benchmark. It is not comparable with an external suite.');
  lines.push('The counts below are the whole claim.');
  lines.push('');
  lines.push('## Recall and precision by class');
  lines.push('');
  lines.push('| Class | Scanner | Status | Expected | Caught | Recall | TP | FP | Precision | Findings | Clean trees | FP trees |');
  lines.push('| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |');
  for (const entry of result.classes) {
    lines.push(
      `| ${entry.class} | \`${entry.scanner}\` | ${entry.status}${entry.reason ? ` (${entry.reason})` : ''} | ${entry.expected} | ${entry.caught} | ${percent(entry.recall)} | ${entry.truePositives} | ${entry.falsePositives} | ${percent(entry.precision)} | ${entry.findings} | ${entry.cleanTrees} | ${entry.falsePositiveTrees} |`,
    );
  }
  lines.push(
    `| **All scored classes** | — | — | ${result.totals.expected} | ${result.totals.caught} | ${percent(result.totals.recall)} | ${result.totals.truePositives} | ${result.totals.falsePositives} | ${percent(result.totals.precision)} | — | — | — |`,
  );
  lines.push('');
  lines.push('## Cases');
  lines.push('');
  lines.push('| Class | Case | Expected | Caught | TP | FP |');
  lines.push('| --- | --- | --- | --- | --- | --- |');
  for (const entry of result.classes) {
    for (const item of entry.cases) {
      lines.push(`| ${entry.class} | \`${item.id}\` | ${item.expected ? item.expectedRuleIds.map((id) => `\`${id}\``).join(', ') : 'negative'} | ${item.caught ? 'yes' : 'no'} | ${item.truePositives} | ${item.falsePositives} |`);
    }
  }
  lines.push('');
  lines.push('## Limitations');
  lines.push('');
  for (const limitation of result.limitations) lines.push(`- ${limitation}`);
  lines.push('');
  lines.push('## Reproduce');
  lines.push('');
  lines.push('```bash');
  lines.push('node --import tsx scripts/offline-benchmark.ts --json benchmark/offline-results.json --report docs/offline-benchmark.md');
  lines.push('```');
  lines.push('');
  return `${lines.join('\n')}`;
}
