/**
 * The suite harness's own arithmetic, without a scanner.
 *
 * Every number here is checked against a case whose answer is known by
 * construction: a positive that was caught, a positive nobody looked at, a
 * negative that was flagged, and a case whose file was never read. The
 * assertions that matter most are the negative ones — a case that could not be
 * analysed is `excluded` and not `missed`, `inconclusive` proofs never count as
 * passes, and the four outcomes always add up to the number of labels.
 */

import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import { materialise, treeDigest, unsupportedLanguages } from '../../src/benchmark/fixtures.js';
import { loadOwaspExpectedResults } from '../../src/benchmark/labels.js';
import { toSarif } from '../../src/benchmark/sarif.js';
import { loadSuite, readSuite, suiteDirectory, type SuiteCase } from '../../src/benchmark/suite.js';
import { runSuite, sample } from '../../src/benchmark/suiteRun.js';
import { matchesCase, scoreSuite, type SuiteFinding } from '../../src/benchmark/suiteScore.js';

const roots: string[] = [];

function scratch(prefix = 'arniko-suite-'): string {
  const root = mkdtempSync(join(tmpdir(), prefix));
  roots.push(root);
  return root;
}

afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

const REPO = fileURLToPath(new URL('../..', import.meta.url));

function aCase(id: string, positive: boolean, cwe = 'CWE-89'): SuiteCase {
  return { id, category: 'sqli', positive, where: { files: [`testcode/${id}.py`], cwes: [cwe] } };
}

function aFinding(file: string, cwe: string | null, state = 'present'): SuiteFinding {
  return { scanner: 'opengrep', rule: 'r', cwe, file, line: 3, state };
}

function everything(scanned: string[]): Set<string> {
  return new Set(scanned);
}

describe('the suite descriptors committed in this checkout', () => {
  it('loads every one of them', () => {
    const directory = suiteDirectory(join(REPO, 'benchmark', 'corpus'));
    for (const id of ['owasp-python', 'owasp-java']) {
      const loaded = loadSuite(directory, id);
      expect(loaded.problems).toEqual([]);
      expect(loaded.descriptor?.id).toBe(id);
      expect(loaded.descriptor?.shape).toBe('whole-tree');
      expect(loaded.descriptor?.source.kind).toBe('git');
    }
  });

  it('refuses a descriptor whose suite is not pinned', () => {
    const loaded = readSuite(
      {
        id: 'x',
        title: 'X',
        version: '1',
        shape: 'whole-tree',
        licence: 'CC0',
        source: { kind: 'git', repo: 'https://example.invalid/x.git' },
        rules: { kind: 'directory', path: '.' },
        labels: { kind: 'owasp-expected-results', path: 'labels.csv' },
        // The subject here is the missing commit; `first` is the mode the scorer
        // implements, so the only problem this descriptor has is the one named.
        matching: { rule: 'owasp-cwe', cweTagMode: 'first' },
        scanners: ['opengrep'],
        languages: ['python'],
      },
      'x',
    );
    expect(loaded.descriptor).toBeNull();
    expect(loaded.problems.join(' ')).toMatch(/not pinned|commit/);
  });

  it('rejects a file whose id does not match its name', () => {
    const loaded = readSuite(
      {
        id: 'y',
        title: 'X',
        version: '1',
        shape: 'whole-tree',
        licence: 'CC0',
        source: { kind: 'directory', path: '.' },
        rules: { kind: 'directory', path: '.' },
        labels: { kind: 'owasp-expected-results', path: 'labels.csv' },
        matching: { rule: 'owasp-cwe', cweTagMode: 'sometimes' },
        scanners: [],
        languages: ['python'],
      },
      'x',
    );
    expect(loaded.problems.length).toBeGreaterThan(1);
    expect(loaded.problems.join(' ')).toMatch(/cweTagMode/);
  });
});

describe('reading OWASP own expected results', () => {
  function suiteWith(rows: string[], files: string[]): { csv: string; root: string } {
    const root = scratch();
    mkdirSync(join(root, 'testcode'), { recursive: true });
    for (const file of files) writeFileSync(join(root, 'testcode', `${file}.py`), 'x = 1\n');
    const csv = join(root, 'expectedresults-0.1.csv');
    writeFileSync(csv, `# test name, category, real vulnerability, cwe, Benchmark version: 0.1, 2026-01-9\n${rows.join('\n')}\n`);
    return { csv, root };
  }

  it('reads the header, the polarity and the CWE, and nothing else', () => {
    const { csv, root } = suiteWith(['BenchmarkTest00001,pathtraver,true,22', 'BenchmarkTest00002,pathtraver,false,22'], ['BenchmarkTest00001', 'BenchmarkTest00002']);
    const loaded = loadOwaspExpectedResults(csv, { root, codeRoot: 'testcode', extension: '.py' });
    expect(loaded.problems).toEqual([]);
    expect(loaded.header).toEqual({ version: '0.1', generated: '2026-01-9' });
    expect(loaded.cases.map((entry) => [entry.id, entry.positive, entry.where.cwes[0]])).toEqual([
      ['BenchmarkTest00001', true, 'CWE-22'],
      ['BenchmarkTest00002', false, 'CWE-22'],
    ]);
    expect(loaded.cases[0]?.where.files).toEqual(['testcode/BenchmarkTest00001.py']);
  });

  it('refuses a row whose test file is not in the tree', () => {
    const { csv, root } = suiteWith(['BenchmarkTest00001,sqli,true,89', 'BenchmarkTest99999,sqli,true,89'], ['BenchmarkTest00001']);
    const loaded = loadOwaspExpectedResults(csv, { root, codeRoot: 'testcode', extension: '.py' });
    expect(loaded.cases).toHaveLength(1);
    expect(loaded.problems.join(' ')).toMatch(/not in/);
  });

  it('refuses a non-boolean vote and a duplicate case', () => {
    const { csv, root } = suiteWith(
      ['BenchmarkTest00001,sqli,maybe,89', 'BenchmarkTest00001,sqli,true,89', 'BenchmarkTest00001,sqli,true,89'],
      ['BenchmarkTest00001'],
    );
    const loaded = loadOwaspExpectedResults(csv, { root, codeRoot: 'testcode', extension: '.py' });
    expect(loaded.problems.join(' ')).toMatch(/true or false/);
    expect(loaded.problems.join(' ')).toMatch(/appears twice/);
  });
});

describe('matching a detection to a case', () => {
  it('needs the file, and needs the CWE when the rule says so', () => {
    const entry = aCase('BenchmarkTest00001', true, 'CWE-89');
    expect(matchesCase(entry, aFinding('testcode/BenchmarkTest00001.py', 'CWE-89'), { cwe: true })).toBe(true);
    expect(matchesCase(entry, aFinding('testcode/BenchmarkTest00001.py', 'CWE-79'), { cwe: true })).toBe(false);
    // The file-only convention is what most published readers use; it is
    // reported beside the CWE-matched number rather than instead of it.
    expect(matchesCase(entry, aFinding('testcode/BenchmarkTest00001.py', 'CWE-79'), { cwe: false })).toBe(true);
    expect(matchesCase(entry, aFinding('testcode/Other.py', 'CWE-89'), { cwe: true })).toBe(false);
  });

  it('honours a line label when the suite gives one', () => {
    const entry: SuiteCase = { id: 'c', category: 'x', positive: true, where: { files: ['a.py'], lines: { 'a.py': [10] }, cwes: ['CWE-78'] } };
    expect(matchesCase(entry, { file: 'a.py', line: 11, cwe: 'CWE-78' }, { cwe: true })).toBe(true);
    expect(matchesCase(entry, { file: 'a.py', line: 40, cwe: 'CWE-78' }, { cwe: true })).toBe(false);
  });
});

describe('scoring a suite', () => {
  const cases = [aCase('positive-caught', true), aCase('positive-missed', true), aCase('negative-flagged', false), aCase('negative-clean', false)];

  it('counts TP, FN, FP and TN the way the suite does', () => {
    const scored = scoreSuite({
      cases,
      findings: [aFinding('testcode/positive-caught.py', 'CWE-89'), aFinding('testcode/negative-flagged.py', 'CWE-89')],
      scannedFiles: everything(cases.flatMap((entry) => entry.where.files)),
      stopped: [],
      complete: true,
    });
    expect(scored.standard).toMatchObject({ tp: 1, fn: 1, fp: 1, tn: 1, tpr: 0.5, fpr: 0.5, precision: 0.5, score: 0 });
    expect(scored.completeness).toEqual({ labelled: 4, scored: 4, caught: 2, missed: 2, excluded: 0, unscored: 0 });
  });

  it('publishes a false negative with what ran instead of a detection', () => {
    const scored = scoreSuite({
      cases,
      findings: [aFinding('testcode/positive-missed.py', 'CWE-79')],
      scannedFiles: everything(cases.flatMap((entry) => entry.where.files)),
      stopped: [],
      complete: true,
    });
    const missed = scored.falseNegatives.find((entry) => entry.case === 'positive-missed');
    expect(missed?.why).toMatch(/CWE 79/);
  });

  it('excludes a case whose file was never read instead of calling it a miss', () => {
    const scored = scoreSuite({
      cases,
      findings: [],
      scannedFiles: everything(['testcode/positive-caught.py', 'testcode/negative-flagged.py', 'testcode/negative-clean.py']),
      stopped: [],
      complete: true,
      analysedExtensions: ['.py'],
    });
    const excluded = scored.outcomes.find((entry) => entry.case === 'positive-missed');
    expect(excluded?.outcome).toBe('excluded');
    expect(excluded?.why).toMatch(/not_read/);
    expect(scored.standard.fn).toBe(1);
    expect(scored.completeness.excluded).toBe(1);
  });

  it('excludes everything, and excludes nothing as a miss, when no scanner ran', () => {
    const scored = scoreSuite({
      cases,
      findings: [],
      scannedFiles: new Set<string>(),
      stopped: [{ scanner: 'opengrep', status: 'skipped', reason: 'binary_missing' }],
      complete: false,
      analysedExtensions: ['.py'],
    });
    expect(scored.completeness).toMatchObject({ excluded: 4, scored: 0, caught: 0, missed: 0 });
    expect(scored.standard.tpr).toBeNull();
    expect(scored.standard.precision).toBeNull();
    expect(scored.falseNegatives).toEqual([]);
  });

  it('excludes a case a failed scanner never read, even though the file exists', () => {
    // A file with a supported extension is not evidence that anything read it:
    // scoring these as misses would turn a missing binary into a clean precision.
    const scored = scoreSuite({
      cases,
      findings: [],
      scannedFiles: everything(cases.flatMap((entry) => entry.where.files)),
      stopped: [{ scanner: 'opengrep', status: 'skipped', reason: 'binary_missing' }],
      complete: false,
      analysedExtensions: ['.py'],
    });
    expect(scored.completeness.excluded).toBe(cases.length);
    expect(scored.completeness.missed).toBe(0);
    expect(scored.standard.tn).toBe(0);
  });

  it('keeps the four outcomes adding up to the labels', () => {
    const scored = scoreSuite({
      cases: [...cases, aCase('sampled-out', true)],
      findings: [aFinding('testcode/positive-caught.py', 'CWE-89')],
      scannedFiles: everything([...cases, aCase('sampled-out', true)].flatMap((entry) => entry.where.files)),
      stopped: [],
      complete: true,
      unscored: new Set(['sampled-out']),
    });
    const c = scored.completeness;
    expect(c.caught + c.missed + c.excluded + c.unscored).toBe(c.labelled);
    expect(c.unscored).toBe(1);
  });

  it('denominates the evidence rate on caught cases, and the over-claim rate on false positives', () => {
    const scored = scoreSuite({
      cases,
      findings: [
        aFinding('testcode/positive-caught.py', 'CWE-89', 'reachable'),
        aFinding('testcode/negative-flagged.py', 'CWE-89', 'reachable'),
        aFinding('testcode/negative-clean.py', 'CWE-89', 'present'),
      ],
      scannedFiles: everything(cases.flatMap((entry) => entry.where.files)),
      stopped: [],
      complete: true,
    });
    // One caught positive, and it carried a path.
    expect(scored.evidence.evidenceCases).toBe(1);
    expect(scored.evidence.evidenceCaseRate).toBe(1);
    // Two findings on labelled-safe places; one of them asserted reachable.
    expect(scored.claims.falsePositiveFindings).toBe(2);
    expect(scored.claims.overclaim).toBe(1);
    expect(scored.claims.overclaimRate).toBe(0.5);
  });

  it('does not score `present` or `unknown` as a claim, right or wrong', () => {
    const scored = scoreSuite({
      cases,
      findings: [
        aFinding('testcode/positive-caught.py', 'CWE-89', 'present'),
        aFinding('testcode/negative-clean.py', 'CWE-89', 'unknown'),
      ],
      scannedFiles: everything(cases.flatMap((entry) => entry.where.files)),
      stopped: [],
      complete: true,
    });
    // Both cases were detected; neither finding made a claim a label can check.
    expect(scored.standard.tp).toBe(1);
    expect(scored.claims.asserted).toBe(0);
    expect(scored.claims.refuted).toBe(0);
    expect(scored.claims.accuracy).toBeNull();
    expect(scored.claims.unclaimed).toBe(2);
  });

  it('counts a denial on a vulnerable case as a wrong claim, and a path on a safe one as another', () => {
    const scored = scoreSuite({
      cases,
      findings: [
        aFinding('testcode/positive-caught.py', 'CWE-89', 'unreachable'),
        aFinding('testcode/positive-missed.py', 'CWE-89', 'reachable'),
        aFinding('testcode/negative-clean.py', 'CWE-79', 'reachable'),
      ],
      scannedFiles: everything(cases.flatMap((entry) => entry.where.files)),
      stopped: [],
      complete: true,
    });
    expect(scored.claims.asserted).toBe(3);
    expect(scored.claims.confirmed).toBe(1);
    expect(scored.claims.refuted).toBe(2);
    expect(scored.claims.falseDenial).toBe(1);
    expect(scored.claims.overclaim).toBe(1);
    expect(scored.claims.accuracy).toBeCloseTo(1 / 3);
  });

  it('publishes a file where the same state word covers a right and a wrong finding', () => {
    const scored = scoreSuite({
      cases: [aCase('positive-caught', true)],
      findings: [
        aFinding('testcode/positive-caught.py', 'CWE-89', 'present'),
        { ...aFinding('testcode/positive-caught.py', 'CWE-79', 'present'), rule: 'noise' },
      ],
      scannedFiles: everything(['testcode/positive-caught.py']),
      stopped: [],
      complete: true,
    });
    expect(scored.ambiguous.pairs).toBe(1);
    expect(scored.ambiguous.files).toBe(1);
    expect(scored.ambiguous.findings).toBe(2);
    expect(scored.ambiguous.examples[0]?.state).toBe('present');
    expect(scored.ambiguous.examples[0]?.falseRules).toEqual(['noise']);
  });

  it('reports a proof rate as unmeasured until something was attempted, and never counts inconclusive as proven', () => {
    const none = scoreSuite({ cases, findings: [], scannedFiles: everything(cases.map((entry) => entry.where.files[0]!)), stopped: [], complete: true });
    expect(none.evidence.proofRate).toBeNull();
    expect(none.evidence.proofAttempted).toBe(0);

    const ran = scoreSuite({
      cases,
      findings: [],
      scannedFiles: everything(cases.map((entry) => entry.where.files[0]!)),
      stopped: [],
      complete: true,
      proof: { attempted: 4, proven: 1, refuted: 1, inconclusive: 2 },
    });
    expect(ran.evidence.proofRate).toBe(0.25);
    expect(ran.evidence.proofInconclusive).toBe(2);
    expect(ran.evidence.proofProven).toBe(1);
  });

  it('scores findings in unlabelled code as neither true nor false, and counts them', () => {
    const scored = scoreSuite({
      cases,
      findings: [aFinding('helpers/Utils.py', 'CWE-89')],
      scannedFiles: everything(['testcode/positive-caught.py']),
      stopped: [],
      complete: true,
    });
    expect(scored.unlabelled).toHaveLength(1);
    expect(scored.standard.unlabelled).toBe(1);
    expect(scored.standard.fp).toBe(0);
  });
});

describe('the SARIF projection', () => {
  it('names the CWE in rule tags and keeps paths relative', () => {
    const result = scoreSuite({
      cases: [aCase('positive-caught', true)],
      findings: [aFinding('testcode/positive-caught.py', 'CWE-89', 'reachable')],
      scannedFiles: everything(['testcode/positive-caught.py']),
      stopped: [],
      complete: true,
    });
    const log = toSarif({
      schema: 'arniko.benchmark.suite/1',
      suite: { id: 'x', title: 'X', version: '1', licence: 'CC0', digest: 'sha256:0', source: 'gitsha:0', unsupported: [] },
      engine: { name: 'arniko', version: '0.0.0', graph: 'on' },
      generatedAt: '2026-01-01T00:00:00.000Z',
      configuration: {
        id: 'shipped-default',
        label: 'Arniko first-party rules',
        shipped: true,
        scanners: ['opengrep:completed'],
        graph: 'on',
        rules: { source: 'path:.', digest: 'sha256:0', paths: ['.'] },
      },
      matching: { rule: 'owasp-cwe', cweTagMode: 'first' },
      completeness: result.completeness,
      comparable: true,
      standard: result.standard,
      standardByFile: result.standardByFile,
      evidence: result.evidence,
      claims: result.claims,
      ambiguous: result.ambiguous,
      proof: null,
      perCategory: result.perCategory,
      sample: null,
      falseNegatives: result.falseNegatives,
      exclusions: result.exclusions,
      unlabelled: result.unlabelled,
      findings: [{ case: 'positive-caught', target: 'vulnerable', scanner: 'opengrep', rule: 'sql-injection', state: 'reachable', cwe: 'CWE-89', file: 'testcode/positive-caught.py', line: 3, matched: true }],
      outcomes: result.outcomes,
      failure: null,
    });
    const run = log.runs[0];
    expect(run?.tool.driver.name).toBe('arniko');
    expect(run?.tool.driver.rules[0]?.properties.tags[0]).toBe('CWE-89: SQL Injection');
    expect(run?.results[0]?.locations[0]?.physicalLocation.artifactLocation.uri).toBe('testcode/positive-caught.py');
    expect(run?.results[0]?.locations[0]?.physicalLocation.region.startLine).toBe(3);
  });
});

describe('materialising a suite', () => {
  it('digests the tree and names the languages it cannot analyse', async () => {
    const root = scratch();
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'src', 'A.java'), 'class A {}\n');
    const first = await materialise({ id: 'x', source: { kind: 'directory', path: root }, analysed: ['python'] });
    expect(first.unsupported).toContain('java');
    const before = first.digest;
    writeFileSync(join(root, 'src', 'A.java'), 'class A { int x; }\n');
    expect(treeDigest(root)).not.toBe(before);
    expect(unsupportedLanguages(root, ['java'])).toEqual([]);
  });
});

/**
 * The whole harness, over a six-case webapp, through the real pipeline.
 *
 * The point is not the number but the honesty of the four outcomes: with
 * opengrep installed the cases are caught, missed or flagged exactly as their
 * code says; without it every case is excluded and the run says so rather than
 * reporting six misses or a perfect precision on nothing.
 */
describe('a six-case webapp, end to end', () => {
  const OPENGREP = spawnSync('opengrep', ['--version'], { encoding: 'utf8' }).status === 0;

  it('scores the cases the suite labels, or excludes them and says why', async () => {
    const root = scratch();
    mkdirSync(join(root, 'testcode'), { recursive: true });
    writeFileSync(join(root, 'testcode', 'BenchmarkTest00001.py'), 'import sqlite3\ndef f(u):\n    cur = sqlite3.connect("x").cursor()\n    cur.execute("SELECT * FROM t WHERE n = \'" + u + "\'")\n');
    writeFileSync(join(root, 'testcode', 'BenchmarkTest00002.py'), 'import sqlite3\ndef f(u):\n    cur = sqlite3.connect("x").cursor()\n    cur.execute("SELECT * FROM t WHERE n = ?", (u,))\n');
    writeFileSync(join(root, 'testcode', 'BenchmarkTest00003.py'), 'def f():\n    return 1\n');
    writeFileSync(join(root, 'testcode', 'BenchmarkTest00004.py'), 'def f():\n    return 2\n');
    writeFileSync(join(root, 'testcode', 'BenchmarkTest00005.py'), 'def f():\n    return 3\n');
    writeFileSync(join(root, 'testcode', 'BenchmarkTest00006.py'), 'def f():\n    return 4\n');
    writeFileSync(
      join(root, 'expectedresults-0.1.csv'),
      [
        '# test name, category, real vulnerability, cwe, Benchmark version: 0.1, 2026-01-9',
        'BenchmarkTest00001,sqli,true,89',
        'BenchmarkTest00002,sqli,false,89',
        'BenchmarkTest00003,sqli,true,89',
        'BenchmarkTest00004,sqli,false,89',
        'BenchmarkTest00005,sqli,true,89',
        'BenchmarkTest00006,sqli,false,89',
      ].join('\n'),
    );
    const rules = join(root, 'rules');
    mkdirSync(rules, { recursive: true });
    writeFileSync(
      join(rules, 'sqli.yml'),
      `rules:\n  - id: test-sqli-concat\n    languages: [python]\n    severity: ERROR\n    message: sql built by concatenation\n    metadata:\n      cwe: "CWE-89: SQL Injection"\n    patterns:\n      - pattern: $X.execute($A + $B, ...)\n`,
    );

    const descriptor = {
      id: 'fixture',
      title: 'Fixture',
      version: '0.1',
      shape: 'whole-tree' as const,
      licence: 'none',
      source: { kind: 'directory' as const, path: root },
      configurations: [{ id: 'shipped-default', label: 'fixture pack', shipped: true, rules: { kind: 'directory' as const, path: rules } }],
      labels: { kind: 'owasp-expected-results' as const, path: 'expectedresults-0.1.csv', codeRoot: 'testcode', extension: '.py' },
      matching: { rule: 'owasp-cwe', cweTagMode: 'first' as const },
      scanners: ['opengrep'],
      languages: ['python'],
    };

    const result = await runSuite({ descriptor, graph: 'off', target: root, rules });
    const c = result.completeness;
    expect(c.labelled).toBe(6);
    expect(c.caught + c.missed + c.excluded + c.unscored).toBe(6);

    if (!OPENGREP) {
      expect(c.excluded).toBe(6);
      expect(c.scored).toBe(0);
      expect(result.comparable).toBe(false);
      return;
    }

    expect(c.excluded).toBe(0);
    expect(result.comparable).toBe(true);
    expect(result.standard.tp + result.standard.fn).toBe(3);
    // The concatenated query is caught and the parameterised one is not.
    const caught = result.outcomes.filter((entry) => entry.outcome === 'caught').map((entry) => entry.case);
    expect(caught).toContain('BenchmarkTest00001');
    expect(caught).not.toContain('BenchmarkTest00002');
  }, 120000);
});

describe('the result document', () => {
  it('carries both metric families and the completeness that decides if it is a score', () => {
    const directory = suiteDirectory(join(REPO, 'benchmark', 'corpus'));
    const loaded = loadSuite(directory, 'owasp-python');
    expect(loaded.descriptor).not.toBeNull();
    const keys = ['standard', 'standardByFile', 'evidence', 'claims', 'ambiguous', 'completeness', 'comparable', 'matching', 'configuration'];
    const report = readFileSync(join(REPO, 'src', 'benchmark', 'suiteRun.ts'), 'utf8');
    for (const key of keys) expect(report).toContain(`${key}:`);
  });
});

describe('sampling a suite', () => {
  it('draws per category, deterministically for a seed, and records what it left out', () => {
    const cases: SuiteCase[] = [];
    for (const category of ['sqli', 'xss']) {
      for (let i = 0; i < 10; i++) {
        cases.push({ id: `${category}-${i}`, category, positive: i % 2 === 0, where: { files: [`${category}-${i}.py`], cwes: ['CWE-89'] } });
      }
    }
    const first = sample(cases, 4, 7);
    expect(first.kept.map((entry) => entry.id)).toEqual(sample(cases, 4, 7).kept.map((entry) => entry.id));
    expect(first.kept).toHaveLength(4);
    // Both categories are represented, so no class of case is over-weighted.
    expect(first.kept.some((entry) => entry.category === 'sqli')).toBe(true);
    expect(first.kept.some((entry) => entry.category === 'xss')).toBe(true);
    expect(first.dropped.size).toBe(16);
    expect(first.kept.map((entry) => entry.id)).not.toEqual(sample(cases, 4, 11).kept.map((entry) => entry.id));
  });
});
