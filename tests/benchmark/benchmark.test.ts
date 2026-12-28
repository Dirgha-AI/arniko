/**
 * The benchmark's own arithmetic, without a scanner.
 *
 * These tests build a corpus on disk and hand the scorer synthetic runs, so the
 * numbers a report prints can be checked against cases whose answer is known by
 * construction: a caught case, a missed one, a false positive on a safe twin, an
 * unknown state, and a tree nothing ran on.
 */
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { corpusDigest, loadCorpus } from '../../src/benchmark/corpus.js';
import { lostDetections } from '../../src/benchmark/run.js';
import { renderReport } from '../../src/benchmark/report.js';
import { matchesLabel, scoreRun } from '../../src/benchmark/score.js';
import type { BenchmarkResult, CorpusCase, ScoredFinding, TargetRun } from '../../src/benchmark/types.js';

const roots: string[] = [];

function corpusRoot(): string {
  const root = mkdtempSync(join(tmpdir(), 'arniko-corpus-'));
  roots.push(root);
  return root;
}

function writeCase(
  root: string,
  category: string,
  id: string,
  label: Record<string, unknown>,
  trees: { vulnerable?: Record<string, string>; safe?: Record<string, string>; negative?: Record<string, string> },
): void {
  const directory = join(root, category, id);
  mkdirSync(directory, { recursive: true });
  writeFileSync(join(directory, 'case.json'), JSON.stringify({ id, category, added: '2026-11-24', ...label }));
  for (const [kind, files] of Object.entries(trees)) {
    for (const [path, text] of Object.entries(files ?? {})) {
      mkdirSync(join(directory, kind, path, '..'), { recursive: true });
      writeFileSync(join(directory, kind, path), text);
    }
  }
}

function finding(caseId: string, target: ScoredFinding['target'], scanner: string, state: string, file: string, line: number | null): ScoredFinding {
  return { case: caseId, target, scanner, rule: null, state, file, line, matched: false };
}

function caseWithTargets(id: string, category: string, expect: string[], scanners: string[]): CorpusCase {
  return {
    label: {
      id,
      category: category as CorpusCase['label']['category'],
      cwe: 'CWE-78',
      cve: null,
      reachable: true,
      justification: 'a test case',
      added: '2026-11-24',
      scanners,
      expect,
      vulnerable: { files: ['app.ts'], lines: { 'app.ts': [10] } },
    },
    directory: `/tmp/${id}`,
    targets: {},
  };
}

afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

describe('the corpus loader', () => {
  it('loads a vulnerable case with its safe twin and a negative beside it', () => {
    const root = corpusRoot();
    writeCase(
      root,
      'command-injection',
      'exec-route',
      {
        cwe: 'CWE-78',
        cve: null,
        reachable: true,
        justification: 'request value reaches exec',
        scanners: ['opengrep'],
        expect: ['opengrep'],
        vulnerable: { files: ['app.ts'], lines: { 'app.ts': [2] } },
      },
      { vulnerable: { 'app.ts': 'exec(input)\n' }, safe: { 'app.ts': 'execFile(input)\n' } },
    );
    writeCase(
      root,
      'secrets',
      'base64-blob',
      { cwe: null, cve: null, reachable: false, justification: 'not a credential', scanners: ['betterleaks'], expect: [] },
      { negative: { 'codec.ts': 'const x = "AAAA";\n' } },
    );

    const loaded = loadCorpus(root, ['opengrep', 'betterleaks']);
    expect(loaded.problems).toEqual([]);
    expect(loaded.cases.map((entry) => entry.label.id).sort()).toEqual(['base64-blob', 'exec-route']);
    expect(loaded.cases.find((entry) => entry.label.id === 'exec-route')?.targets.safe).toBeTruthy();
  });

  it('refuses an expectation with no safe twin, because the pair is the point', () => {
    const root = corpusRoot();
    writeCase(
      root,
      'command-injection',
      'exec-route',
      {
        cwe: 'CWE-78',
        cve: null,
        reachable: true,
        justification: 'request value reaches exec',
        scanners: ['opengrep'],
        expect: ['opengrep'],
        vulnerable: { files: ['app.ts'] },
      },
      { vulnerable: { 'app.ts': 'exec(input)\n' } },
    );
    writeCase(
      root,
      'secrets',
      'base64-blob',
      { cwe: null, cve: null, reachable: false, justification: 'not a credential', scanners: ['betterleaks'], expect: [] },
      { negative: { 'codec.ts': 'const x = "AAAA";\n' } },
    );

    const loaded = loadCorpus(root, ['opengrep', 'betterleaks']);
    expect(loaded.problems.join('\n')).toMatch(/no safe\/ twin/);
  });

  it('refuses an expectation for a scanner the case never runs', () => {
    const root = corpusRoot();
    writeCase(
      root,
      'command-injection',
      'exec-route',
      {
        cwe: 'CWE-78',
        cve: null,
        reachable: true,
        justification: 'request value reaches exec',
        scanners: ['opengrep'],
        expect: ['bearer'],
        vulnerable: { files: ['app.ts'] },
      },
      { vulnerable: { 'app.ts': 'exec(input)\n' }, safe: { 'app.ts': 'execFile(input)\n' } },
    );
    writeCase(
      root,
      'secrets',
      'base64-blob',
      { cwe: null, cve: null, reachable: false, justification: 'not a credential', scanners: ['betterleaks'], expect: [] },
      { negative: { 'codec.ts': 'const x = "AAAA";\n' } },
    );

    const loaded = loadCorpus(root, ['opengrep', 'betterleaks', 'bearer']);
    expect(loaded.problems.join('\n')).toMatch(/not in scanners, so it would never run/);
  });

  it('digests the labels, so a changed corpus is a changed report', () => {
    const root = corpusRoot();
    writeCase(
      root,
      'secrets',
      'base64-blob',
      { cwe: null, cve: null, reachable: false, justification: 'not a credential', scanners: ['betterleaks'], expect: [] },
      { negative: { 'codec.ts': 'const x = "AAAA";\n' } },
    );
    writeCase(
      root,
      'command-injection',
      'exec-route',
      {
        cwe: 'CWE-78',
        cve: null,
        reachable: true,
        justification: 'request value reaches exec',
        scanners: ['opengrep'],
        expect: ['opengrep'],
        vulnerable: { files: ['app.ts'] },
      },
      { vulnerable: { 'app.ts': 'exec(input)\n' }, safe: { 'app.ts': 'execFile(input)\n' } },
    );
    const loaded = loadCorpus(root, ['opengrep', 'betterleaks']);
    expect(corpusDigest(loaded.cases)).toBe(corpusDigest([...loaded.cases].reverse()));
    expect(corpusDigest(loaded.cases)).toMatch(/^sha256:[0-9a-f]{64}$/);
  });
});

describe('matching a finding to a label', () => {
  const entry = caseWithTargets('exec-route', 'command-injection', ['opengrep'], ['opengrep']);

  it('accepts the labelled file inside the line window and rejects the rest', () => {
    expect(matchesLabel(entry, { file: 'app.ts', line: 10 })).toBe(true);
    expect(matchesLabel(entry, { file: 'app.ts', line: 11 })).toBe(true);
    expect(matchesLabel(entry, { file: 'app.ts', line: 40 })).toBe(false);
    expect(matchesLabel(entry, { file: 'other.ts', line: 10 })).toBe(false);
    expect(matchesLabel(entry, { file: 'app.ts', line: null })).toBe(false);
  });

  it('requires one of the named rules when the label narrows to them', () => {
    const narrowed = caseWithTargets('dockerfile', 'iac', ['checkov'], ['checkov']);
    narrowed.label.vulnerable = { files: ['Dockerfile'] };
    narrowed.label.rules = ['CKV_DOCKER_7', 'CKV_DOCKER_8'];
    expect(matchesLabel(narrowed, { file: 'Dockerfile', line: 1, rule: 'CKV_DOCKER_2' })).toBe(false);
    expect(matchesLabel(narrowed, { file: 'Dockerfile', line: 1, rule: 'ckv_docker_7' })).toBe(true);
    expect(matchesLabel(narrowed, { file: 'Dockerfile', line: 1, rule: null })).toBe(false);
  });

  it('takes any line when the label names the file alone', () => {
    const loose = caseWithTargets('tree', 'iac', ['checkov'], ['checkov']);
    loose.label.vulnerable = { files: ['main.tf'] };
    expect(matchesLabel(loose, { file: 'main.tf', line: null })).toBe(true);
    expect(matchesLabel(loose, { file: 'main.tf', line: 412 })).toBe(true);
  });
});

describe('scoring a run', () => {
  const caught = caseWithTargets('exec-route', 'command-injection', ['opengrep'], ['opengrep']);
  const missed = caseWithTargets('sql-concat', 'sql-injection', ['opengrep', 'bearer'], ['opengrep', 'bearer']);

  const runs: TargetRun[] = [
    {
      case: 'exec-route',
      kind: 'vulnerable',
      scanners: [{ id: 'opengrep', status: 'completed', reason: null }],
      findings: [finding('exec-route', 'vulnerable', 'opengrep', 'reachable', 'app.ts', 10)],
    },
    {
      // The safe twin: anything reported here is a false positive.
      case: 'exec-route',
      kind: 'safe',
      scanners: [{ id: 'opengrep', status: 'completed', reason: null }],
      findings: [finding('exec-route', 'safe', 'opengrep', 'present', 'app.ts', 10)],
    },
    {
      case: 'sql-concat',
      kind: 'vulnerable',
      scanners: [
        { id: 'opengrep', status: 'completed', reason: null },
        { id: 'bearer', status: 'completed', reason: null },
      ],
      findings: [finding('sql-concat', 'vulnerable', 'bearer', 'unknown', 'app.ts', 44)],
    },
  ];

  const scored = scoreRun({ cases: [caught, missed], runs });

  it('counts recall per scanner over the cases that scanner was responsible for', () => {
    const opengrep = scored.scanners.find((entry) => entry.scanner === 'opengrep');
    expect(opengrep).toMatchObject({ expected: 2, caught: 1, missed: 1 });
    expect(opengrep?.recall).toBe(0.5);
    const bearer = scored.scanners.find((entry) => entry.scanner === 'bearer');
    expect(bearer).toMatchObject({ expected: 1, caught: 0, missed: 1 });
    expect(bearer?.recall).toBe(0);
  });

  it('counts a finding off the label and a finding on a safe twin as false positives', () => {
    const opengrep = scored.scanners.find((entry) => entry.scanner === 'opengrep');
    expect(opengrep).toMatchObject({ true_positives: 1, false_positives: 1 });
    expect(opengrep?.precision).toBe(0.5);
  });

  it('publishes each expected detection that did not happen', () => {
    const published = scored.falseNegatives.map((miss) => `${miss.case}:${miss.scanner}`).sort();
    expect(published).toEqual(['sql-concat:bearer', 'sql-concat:opengrep']);
    const bearerMiss = scored.falseNegatives.find((miss) => miss.scanner === 'bearer');
    expect(bearerMiss?.detail).toMatch(/reported 1 finding\(s\) elsewhere/);
  });

  it('reports the state the pipeline gave a reachable case, and its unknown rate', () => {
    expect(scored.states).toEqual({ judged: 1, exploitable: 0, reachable: 1, present: 0, unknown: 0, other: 0 });
    const bearer = scored.scanners.find((entry) => entry.scanner === 'bearer');
    expect(bearer?.unknown).toBe(1);
    expect(bearer?.unknown_rate).toBe(1);
  });

  it('scores the product case-wise: caught if any responsible scanner caught it', () => {
    expect(scored.product).toMatchObject({ expected: 2, caught: 1 });
    expect(scored.product.recall).toBe(0.5);
  });

  it('records a scanner that failed on a tree another scanner saved', () => {
    const partial: TargetRun = {
      case: 'sql-concat',
      kind: 'vulnerable',
      scanners: [
        { id: 'opengrep', status: 'completed', reason: null },
        { id: 'bearer', status: 'failed', reason: 'exit_nonzero' },
      ],
      findings: [finding('sql-concat', 'vulnerable', 'opengrep', 'present', 'app.ts', 10)],
    };
    const result = scoreRun({ cases: [missed], runs: [partial] });
    expect(result.exclusions.map((exclusion) => exclusion.reason)).toEqual(['bearer failed (exit_nonzero)']);
    expect(result.scanners.find((entry) => entry.scanner === 'bearer')?.excluded).toBe(1);
  });

  it('excludes a tree nothing ran on instead of scoring it as clean', () => {
    const dead: TargetRun = {
      case: 'exec-route',
      kind: 'vulnerable',
      scanners: [{ id: 'opengrep', status: 'skipped', reason: 'binary_missing' }],
      findings: [],
    };
    const result = scoreRun({ cases: [caught], runs: [dead] });
    expect(result.exclusions).toHaveLength(1);
    expect(result.exclusions[0]?.reason).toMatch(/binary_missing/);
    // The scanner never completed, so it has no recall denominator at all
    // rather than a zero out of zero that would read as a perfect score.
    expect(result.scanners.find((entry) => entry.scanner === 'opengrep')).toBeUndefined();
  });
});

describe('the regression check', () => {
  const base = (findings: ScoredFinding[]): BenchmarkResult =>
    ({ findings, corpus: { cases: 0, vulnerable: 0, safe: 0, negative: 0, by_category: {}, digest: '' } }) as unknown as BenchmarkResult;

  it('names a case and scanner that was caught before and is not caught now', () => {
    const before = base([{ ...finding('exec-route', 'vulnerable', 'opengrep', 'reachable', 'app.ts', 10), matched: true }]);
    const after = base([]);
    const lost = lostDetections(before, after);
    expect(lost).toEqual([{ case: 'exec-route', scanner: 'opengrep' }]);
  });

  it('is quiet when nothing was lost', () => {
    const before = base([{ ...finding('exec-route', 'vulnerable', 'opengrep', 'reachable', 'app.ts', 10), matched: true }]);
    expect(lostDetections(before, before)).toEqual([]);
  });

  it('reads a baseline record that carries caught pairs and no findings', () => {
    const before = {
      caught: [{ case: 'exec-route', scanner: 'opengrep' }],
      findingsOmitted: 1,
    } as unknown as BenchmarkResult;
    expect(lostDetections(before, base([]))).toEqual([{ case: 'exec-route', scanner: 'opengrep' }]);
  });

  it('refuses a baseline with neither findings nor caught pairs by name', () => {
    const before = { findingsOmitted: 4 } as unknown as BenchmarkResult;
    expect(() => lostDetections(before, base([]))).toThrow(/neither findings nor caught pairs/);
  });
});

describe('the report', () => {
  it('carries the tables, the false-negative list and the rules', () => {
    const result = {
      schema: 'arniko.benchmark/1',
      engine: { name: 'arniko', version: '0.2.0' },
      generated_at: '2026-11-24T00:00:00.000Z',
      corpus: { cases: 2, vulnerable: 1, safe: 1, negative: 1, by_category: { secrets: 1 }, digest: 'sha256:abc' },
      rules: { source: 'path:benchmark/rules', digest: 'sha256:rules' },
      graph: 'on',
      scanners: [
        { scanner: 'opengrep', expected: 1, caught: 0, missed: 1, recall: 0, true_positives: 0, false_positives: 2, precision: 0, findings: 2, unknown: 0, unknown_rate: 0, excluded: 0 },
      ],
      overall: { expected: 1, caught: 0, missed: 1, recall: 0, true_positives: 0, false_positives: 2, precision: 0, findings: 2, unknown: 0, unknown_rate: 0 },
      product: { expected: 1, caught: 0, missed: 1, recall: 0, true_positives: 0, false_positives: 2, precision: 0, findings: 2, unknown: 0, unknown_rate: 0 },
      states: { judged: 0, exploitable: 0, reachable: 0, present: 0, unknown: 0, other: 0 },
      false_negatives: [{ case: 'exec-route', category: 'command-injection', scanner: 'opengrep', detail: 'completed and reported nothing in the tree' }],
      exclusions: [{ case: 'deps', target: 'vulnerable', reason: 'grype skipped (binary_missing)' }],
      findings: [],
    } as unknown as BenchmarkResult;
    const markdown = renderReport(result);
    expect(markdown).toContain('# The benchmark report');
    expect(markdown).toContain('| Case | Category | Expected from | What ran instead |');
    expect(markdown).toContain('`exec-route`');
    expect(markdown).toContain('grype skipped (binary_missing)');
    expect(markdown).toContain('| opengrep |');
    expect(markdown).toContain('False positives');
    expect(markdown).toContain('No per-case tuning');
  });
});
