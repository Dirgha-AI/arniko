/**
 * The freeze document's arithmetic and its refusal to compare unlike runs.
 *
 * The corpus is built on disk so the content digest and the cost estimate read
 * real files, while the scan result is synthetic: these tests are about the
 * document, not about a scanner.
 */
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { corpusDigest } from '../../src/benchmark/corpus.js';
import {
  buildFreeze,
  compareFreezes,
  renderFreezeBoard,
  renderFreezeJson,
  runFreeze,
  writeFreeze,
  type BuildFreezeInput,
} from '../../src/benchmark/freeze.js';
import { CorpusError } from '../../src/benchmark/run.js';
import { scoreRun } from '../../src/benchmark/score.js';
import type { BenchmarkResult, CorpusCase, ScoredFinding, TargetKind, TargetRun } from '../../src/benchmark/types.js';
import type { GitState } from '../../src/version/git.js';

const roots: string[] = [];

function corpusRoot(): string {
  const root = mkdtempSync(join(tmpdir(), 'arniko-freeze-'));
  roots.push(root);
  return root;
}

function writeCase(
  root: string,
  category: string,
  id: string,
  label: Record<string, unknown>,
  trees: Partial<Record<TargetKind, Record<string, string>>>,
): CorpusCase {
  const directory = join(root, category, id);
  mkdirSync(directory, { recursive: true });
  writeFileSync(join(directory, 'case.json'), JSON.stringify({ id, category, added: '2026-12-04', ...label }));
  const targets: CorpusCase['targets'] = {};
  for (const [kind, files] of Object.entries(trees) as Array<[TargetKind, Record<string, string>]>) {
    const target = join(directory, kind);
    for (const [path, text] of Object.entries(files)) {
      mkdirSync(join(target, path, '..'), { recursive: true });
      writeFileSync(join(target, path), text);
    }
    targets[kind] = target;
  }
  return {
    label: {
      id,
      category: category as CorpusCase['label']['category'],
      cwe: (label['cwe'] as string | null | undefined) ?? null,
      cve: null,
      reachable: (label['reachable'] as boolean | undefined) ?? false,
      justification: (label['justification'] as string | undefined) ?? 'a test case',
      added: '2026-12-04',
      scanners: (label['scanners'] as string[]) ?? [],
      expect: (label['expect'] as string[]) ?? [],
      vulnerable: (label['vulnerable'] as CorpusCase['label']['vulnerable'] | undefined) ?? null,
    },
    directory,
    targets,
  };
}

function finding(
  caseId: string,
  target: TargetKind,
  scanner: string,
  state: string,
  file: string,
  line: number | null,
): ScoredFinding {
  return { case: caseId, target, scanner, rule: null, state, file, line, matched: false };
}

const GIT: GitState = {
  available: true,
  reason: null,
  commit: 'a'.repeat(40),
  shortCommit: 'aaaaaaa',
  branch: 'main',
  tag: 'v0.2.1',
  nearestTag: 'v0.2.1',
  describe: 'v0.2.1',
  dirty: false,
  aheadOfTag: 0,
};

function caseSet(root: string): CorpusCase[] {
  return [
    writeCase(
      root,
      'command-injection',
      'exec-route',
      {
        cwe: 'CWE-78',
        reachable: true,
        justification: 'request value reaches exec',
        scanners: ['opengrep'],
        expect: ['opengrep'],
        vulnerable: { files: ['app.ts'], lines: { 'app.ts': [2] } },
      },
      { vulnerable: { 'app.ts': 'exec(input)\n' }, safe: { 'app.ts': 'execFile(input)\n' } },
    ),
    writeCase(
      root,
      'sql-injection',
      'sql-concat',
      {
        cwe: 'CWE-89',
        reachable: false,
        justification: 'a query is concatenated',
        scanners: ['opengrep', 'bearer'],
        expect: ['opengrep', 'bearer'],
        vulnerable: { files: ['db.ts'], lines: { 'db.ts': [4] } },
      },
      { vulnerable: { 'db.ts': 'db.query("select " + id)\n' }, safe: { 'db.ts': 'db.query("select 1")\n' } },
    ),
    writeCase(
      root,
      'secrets',
      'base64-blob',
      {
        cwe: null,
        reachable: false,
        justification: 'not a credential',
        scanners: ['betterleaks'],
        expect: [],
      },
      { negative: { 'codec.ts': 'const x = "AAAA";\n' } },
    ),
  ];
}

function resultFor(cases: CorpusCase[]): BenchmarkResult {
  const runs: TargetRun[] = [
    {
      case: 'exec-route',
      kind: 'vulnerable',
      scanners: [{ id: 'opengrep', status: 'completed', reason: null }],
      findings: [finding('exec-route', 'vulnerable', 'opengrep', 'reachable', 'app.ts', 2)],
    },
    {
      case: 'exec-route',
      kind: 'safe',
      scanners: [{ id: 'opengrep', status: 'completed', reason: null }],
      findings: [finding('exec-route', 'safe', 'opengrep', 'present', 'app.ts', 2)],
    },
    {
      case: 'sql-concat',
      kind: 'vulnerable',
      scanners: [
        { id: 'opengrep', status: 'completed', reason: null },
        { id: 'bearer', status: 'completed', reason: null },
      ],
      findings: [finding('sql-concat', 'vulnerable', 'bearer', 'unknown', 'other.ts', 99)],
    },
    {
      case: 'base64-blob',
      kind: 'negative',
      scanners: [{ id: 'betterleaks', status: 'completed', reason: null }],
      findings: [finding('base64-blob', 'negative', 'betterleaks', 'present', 'codec.ts', 1)],
    },
  ];
  const scoring = scoreRun({ cases, runs });
  return {
    schema: 'arniko.benchmark/1',
    engine: { name: 'arniko', version: '0.2.1' },
    generated_at: '2026-12-04T00:00:00.000Z',
    corpus: {
      cases: cases.length,
      vulnerable: cases.filter((entry) => entry.targets.vulnerable).length,
      safe: cases.filter((entry) => entry.targets.safe).length,
      negative: cases.filter((entry) => entry.targets.negative).length,
      by_category: {},
      digest: corpusDigest(cases),
    },
    rules: { source: 'path:rules', digest: 'sha256:rules' },
    graph: 'on',
    scanners: scoring.scanners,
    overall: scoring.overall,
    product: scoring.product,
    states: scoring.states,
    false_negatives: scoring.falseNegatives,
    exclusions: scoring.exclusions,
    findings: scoring.findings,
  };
}

function inputFor(root: string, cases: CorpusCase[]): BuildFreezeInput {
  return {
    cases,
    result: resultFor(cases),
    corpusRoot: root,
    corpusDisplay: 'corpus',
    command: 'arniko benchmark freeze --corpus corpus --rules rules',
    generatedAt: '2026-12-04T00:00:00.000Z',
    engineVersion: '0.2.1',
    git: GIT,
    jobs: 2,
  };
}

afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

describe('a frozen run', () => {
  it('serialises the same inputs to the same bytes, whatever order they arrive in', () => {
    const root = corpusRoot();
    const cases = caseSet(root);
    const input = inputFor(root, cases);
    const first = renderFreezeJson(buildFreeze(input));
    const reorderedResult = { ...input.result, findings: [...input.result.findings].reverse() };
    const second = renderFreezeJson(
      buildFreeze({ ...input, cases: [...cases].reverse(), result: reorderedResult }),
    );
    expect(second).toBe(first);
  });

  it('publishes each case outcome and the false negative that caused it', () => {
    const root = corpusRoot();
    const document = buildFreeze(inputFor(root, caseSet(root)));
    const byId = new Map(document.cases.map((entry) => [entry.id, entry]));
    expect(byId.get('exec-route')?.outcome).toBe('caught');
    expect(byId.get('sql-concat')?.outcome).toBe('missed');
    expect(byId.get('sql-concat')?.caughtBy).toEqual([]);
    expect(byId.get('base64-blob')?.outcome).toBe('false_positive');
    expect(document.aggregates.falseNegatives).toBe(2);
    expect(document.falseNegatives.map((miss) => `${miss.case}:${miss.scanner}`).sort()).toEqual([
      'sql-concat:bearer',
      'sql-concat:opengrep',
    ]);
    expect(document.unknowns.map((entry) => `${entry.case}:${entry.scanner}`)).toEqual(['sql-concat:bearer']);
    expect(document.costPerReview.status).toBe('estimated');
    expect(document.costPerReview.reviews).toBe(3);
    expect(document.costPerReview.cpuSecondsPerReview).not.toBeNull();
  });

  it('makes no comparability claim when no baseline was supplied', () => {
    const root = corpusRoot();
    const document = buildFreeze(inputFor(root, caseSet(root)));
    expect(document.comparability.comparable).toBeNull();
    expect(document.comparability.differences).toEqual([]);
  });

  it('writes the versioned JSON and a static board that carries the same numbers', () => {
    const root = corpusRoot();
    const document = buildFreeze(inputFor(root, caseSet(root)));
    const paths = writeFreeze(document, {
      json: join(root, 'out', 'freeze.json'),
      html: join(root, 'out', 'board.html'),
    });
    expect(existsSync(paths.json)).toBe(true);
    expect(existsSync(paths.html)).toBe(true);
    expect(readFileSync(paths.json, 'utf8')).toBe(renderFreezeJson(document));
    const html = readFileSync(paths.html, 'utf8');
    expect(html).toContain(document.schema);
    expect(html).toContain(document.corpus.digest);
    expect(html).toContain('Cost per review');
    expect(html).not.toContain('<script');
  });
});

describe('refusing a false comparison', () => {
  it('calls an identical run comparable', () => {
    const root = corpusRoot();
    const cases = caseSet(root);
    const baseline = buildFreeze(inputFor(root, cases));
    const candidate = buildFreeze(inputFor(root, cases));
    expect(compareFreezes(baseline, candidate).comparable).toBe(true);
  });

  it('refuses two corpora whose labels differ', () => {
    const firstRoot = corpusRoot();
    const secondRoot = corpusRoot();
    const first = buildFreeze(inputFor(firstRoot, caseSet(firstRoot)));
    const second = buildFreeze(inputFor(secondRoot, caseSet(secondRoot).slice(0, 2)));
    expect(second.corpus.digest).not.toBe(first.corpus.digest);
    const comparison = compareFreezes(first, second);
    expect(comparison.comparable).toBe(false);
    expect(comparison.differences.join('\n')).toMatch(/corpus labels differ/);
  });

  it('refuses two corpora with the same labels but different content', () => {
    const root = corpusRoot();
    const cases = caseSet(root);
    const baseline = buildFreeze(inputFor(root, cases));
    writeFileSync(join(root, 'command-injection', 'exec-route', 'vulnerable', 'app.ts'), 'exec(other)\n');
    const candidate = buildFreeze(inputFor(root, cases));
    expect(candidate.corpus.digest).toBe(baseline.corpus.digest);
    expect(candidate.corpus.contentDigest).not.toBe(baseline.corpus.contentDigest);
    const comparison = compareFreezes(baseline, candidate);
    expect(comparison.comparable).toBe(false);
    expect(comparison.differences.join('\n')).toMatch(/corpus content differs/);
  });

  it('refuses a different engine version', () => {
    const root = corpusRoot();
    const cases = caseSet(root);
    const baseline = buildFreeze(inputFor(root, cases));
    const candidate = buildFreeze({ ...inputFor(root, cases), engineVersion: '0.2.2' });
    const comparison = compareFreezes(baseline, candidate);
    expect(comparison.comparable).toBe(false);
    expect(comparison.differences.join('\n')).toMatch(/engine version differs/);
  });

  it('refuses a different command', () => {
    const root = corpusRoot();
    const cases = caseSet(root);
    const baseline = buildFreeze(inputFor(root, cases));
    const candidate = buildFreeze({
      ...inputFor(root, cases),
      command: 'arniko benchmark freeze --corpus corpus --rules rules --no-graph',
    });
    const comparison = compareFreezes(baseline, candidate);
    expect(comparison.comparable).toBe(false);
    expect(comparison.differences.join('\n')).toMatch(/command differs/);
  });

  it('marks the board as not comparable instead of printing matching rows', () => {
    const root = corpusRoot();
    const cases = caseSet(root);
    const baseline = buildFreeze(inputFor(root, cases));
    const candidate = buildFreeze({ ...inputFor(root, cases), engineVersion: '0.2.2', baseline, baselinePath: 'old.json' });
    const html = renderFreezeBoard(candidate);
    expect(html).toContain('Not comparable to the baseline');
    expect(html).toContain('engine version differs');
    expect(html).not.toContain('<script');
  });
});

describe('a corpus that is not there', () => {
  it('refuses to freeze a missing corpus rather than publishing an empty board', async () => {
    const root = corpusRoot();
    await expect(
      runFreeze({
        corpus: join(root, 'missing'),
        rules: null,
        graph: 'off',
        jobs: 1,
        command: 'arniko benchmark freeze --corpus missing --rules rules',
      }),
    ).rejects.toBeInstanceOf(CorpusError);
  });
});
