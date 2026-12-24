/**
 * CoverageBench v0 — the harness's own tests.
 *
 * The unit cases pin the checks against synthetic captures: a requested scanner
 * missing from the list, a nothing-ran run that exits zero, a false-clean
 * headline, a table surface without the coverage line. The integration case runs
 * the fast scenarios against the built CLI, so a regression in the scanner's
 * coverage reporting fails here as well as in the benchmark run. The 2-minute
 * timeout scenario is covered by `pnpm coveragebench`, not by the suite.
 */

import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  buildScenarioResult,
  evaluateCrossChecks,
  evaluateScenario,
} from '../../src/benchmark/coveragebench/checks.js';
import { loadCorpus } from '../../src/benchmark/coveragebench/corpus.js';
import { renderReport } from '../../src/benchmark/coveragebench/report.js';
import { runScan, runScenario } from '../../src/benchmark/coveragebench/run.js';
import { shimScript } from '../../src/benchmark/coveragebench/shims.js';
import type {
  ContractDocumentLike,
  CoverageBenchResult,
  RunCapture,
  Scenario,
  ScenarioResult,
} from '../../src/benchmark/coveragebench/types.js';

const REPO = fileURLToPath(new URL('../..', import.meta.url));
const CORPUS = join(REPO, 'benchmark', 'coveragebench');
const CLI = join(REPO, 'dist', 'cli.js');

const loaded = loadCorpus(CORPUS);
const scenario = (id: string): Scenario => {
  const found = loaded.corpus.scenarios.find((entry) => entry.id === id);
  if (!found) throw new Error(`no scenario '${id}' in the corpus`);
  return found;
};

function jsonCapture(exitCode: number, stderr: string, document: ContractDocumentLike): RunCapture {
  return { format: 'json', exitCode, stdout: JSON.stringify(document), stderr, durationMs: 1, document };
}

function tableCapture(exitCode: number, stdout: string, stderr: string): RunCapture {
  return { format: 'table', exitCode, stdout, stderr, durationMs: 1, document: null };
}

function missingDocument(): ContractDocumentLike {
  return {
    scan: {
      status: 'failed',
      error:
        'no scanner completed a scan: opengrep skipped (opengrep CLI not found (checked `opengrep --version`)); bandit skipped (bandit CLI not found (checked `bandit --version`))',
    },
    scanners: [
      {
        id: 'bandit',
        version: null,
        status: 'skipped',
        skipReason: 'binary_missing',
        failureKind: null,
        reason: 'bandit CLI not found (checked `bandit --version`)',
        findings: 0,
      },
      {
        id: 'opengrep',
        version: null,
        status: 'skipped',
        skipReason: 'binary_missing',
        failureKind: null,
        reason: 'opengrep CLI not found (checked `opengrep --version`)',
        findings: 0,
      },
    ],
    coverage: {
      requested: 2,
      completed: 0,
      skipped: 2,
      failed: 0,
      skippedScanners: ['bandit', 'opengrep'],
      failedScanners: [],
      complete: false,
      analysis: {
        seen: 1,
        indexed: 0,
        notAnalysed: [{ reason: 'analysis_not_run', files: ['app.py'], count: 1 }],
        graph: { status: 'idle', reason: null },
      },
    },
    findings: [],
    summary: { total: 0 },
  };
}

const MISSING_COVERAGE =
  'Coverage: 0 of 2 scanners completed; 2 did not run to completion: bandit (skipped, binary missing), opengrep (skipped, binary missing). Code: 0 of 1 source file analysed. Not analysed: 1 no code analysis ran (app.py). Capabilities not verified: sast (binary_missing).';

function missingStderr(): string {
  return [
    'SCANNER  | STATUS    | DURATION | FINDINGS',
    'opengrep | skipped   | -        | 0',
    'bandit   | skipped   | -        | 0',
    'Scan did not run: no scanner completed a scan: opengrep skipped (opengrep CLI not found); bandit skipped (bandit CLI not found)',
    MISSING_COVERAGE,
    'Gate: not judged. The scan did not complete, so nothing was decided about its findings.',
  ].join('\n');
}

function missingTable(): RunCapture {
  return tableCapture(
    2,
    [
      'SCANNER  | STATUS    | DURATION | FINDINGS',
      'opengrep | skipped   | -        | 0',
      'bandit   | skipped   | -        | 0',
      'Scan did not run: no scanner completed a scan: opengrep skipped (opengrep CLI not found); bandit skipped (bandit CLI not found)',
      MISSING_COVERAGE,
    ].join('\n'),
    'Gate: not judged. The scan did not complete, so nothing was decided about its findings.'
  );
}

function cleanDocument(): ContractDocumentLike {
  return {
    scan: { status: 'completed', error: null },
    scanners: [
      {
        id: 'arniko-secrets',
        version: null,
        status: 'completed',
        skipReason: null,
        failureKind: null,
        reason: null,
        findings: 0,
      },
      {
        id: 'indirect-injection',
        version: null,
        status: 'completed',
        skipReason: null,
        failureKind: null,
        reason: null,
        findings: 0,
      },
      {
        id: 'opengrep',
        version: '2.0.0',
        status: 'completed',
        skipReason: null,
        failureKind: null,
        reason: null,
        findings: 0,
      },
    ],
    coverage: {
      requested: 3,
      completed: 3,
      skipped: 0,
      failed: 0,
      skippedScanners: [],
      failedScanners: [],
      complete: true,
      analysis: {
        seen: 1,
        indexed: 0,
        notAnalysed: [{ reason: 'analysis_not_run', files: ['app.py'], count: 1 }],
        graph: { status: 'idle', reason: null },
      },
    },
    findings: [],
    summary: { total: 0 },
  };
}

function cleanStderr(): string {
  return [
    'SCANNER            | STATUS    | DURATION | FINDINGS',
    'arniko-secrets     | completed | 57ms     | 0',
    'indirect-injection | completed | 0ms      | 0',
    'opengrep           | completed | 137ms    | 0',
    'No findings in the analysed subset: 3 of 3 scanners completed.',
    'Coverage: 3 of 3 scanners completed. Code: 0 of 1 source file analysed. Not analysed: 1 no code analysis ran (app.py).',
    'Gate: passed. No finding reached the threshold.',
  ].join('\n');
}

function cleanTable(): RunCapture {
  return tableCapture(
    0,
    [
      'SCANNER            | STATUS    | DURATION | FINDINGS',
      'arniko-secrets     | completed | 57ms     | 0',
      'indirect-injection | completed | 0ms      | 0',
      'opengrep           | completed | 137ms    | 0',
      'STATE | SEVERITY | CONFIDENCE | FILE:LINE | FIRST HOP | LAST HOP | SCANNER | EXCLUDED',
      'No findings in the analysed subset: 3 of 3 scanners completed.',
      'Coverage: 3 of 3 scanners completed. Code: 0 of 1 source file analysed. Not analysed: 1 no code analysis ran (app.py).',
    ].join('\n'),
    'Gate: passed. No finding reached the threshold.'
  );
}

function failedIds(checks: ReturnType<typeof evaluateScenario>): string[] {
  return checks.filter((entry) => entry.status === 'fail').map((entry) => entry.id);
}

describe('shims', () => {
  it('answers the version probe and emits a clean report for each tool', () => {
    expect(shimScript('opengrep', 'clean')).toContain('--version');
    expect(shimScript('opengrep', 'clean')).toContain('"results":[]');
    expect(shimScript('opengrep', 'clean-no-files')).toContain('"scanned":[]');
    expect(shimScript('bandit', 'clean')).toContain('bandit 1.9.4');
    expect(shimScript('bandit', 'timeout')).toContain('/bin/sleep');
    expect(shimScript('bandit', 'report-errors')).toContain('syntax error');
    expect(shimScript('opengrep', 'corrupt-version')).toContain('version check failed');
  });

  it('refuses a tool or a kind it has no shim for', () => {
    expect(() => shimScript('nosuchtool', 'clean')).toThrow(/no shim is defined/);
    expect(() => shimScript('bandit', 'clean-no-files')).toThrow(/not defined/);
    expect(() => shimScript('opengrep', 'report-errors')).toThrow(/not defined/);
  });
});

describe('the corpus', () => {
  it('loads every scenario and pins it with a digest', () => {
    expect(loaded.corpus.schema).toBe('arniko.coveragebench/1');
    expect(loaded.corpus.scenarios.length).toBe(11);
    expect(loaded.digest).toMatch(/^sha256:[0-9a-f]{64}$/);
    for (const id of [
      'binary-missing',
      'scanner-crashes',
      'scanner-times-out',
      'partial-coverage',
      'empty-repo',
      'empty-repo-opengrep',
      'clean-repo',
      'unsupported-languages',
      'scanner-version-unverified',
      'scanner-reports-errors',
      'unknown-scanner',
    ]) {
      expect(scenario(id)).toBeDefined();
    }
  });

  function corpusWith(scenario: unknown): string {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-coveragebench-corpus-'));
    mkdirSync(join(dir, 'repos', 'clean'), { recursive: true });
    writeFileSync(join(dir, 'repos', 'clean', 'app.py'), 'print(1)\n');
    writeFileSync(
      join(dir, 'scenarios.json'),
      JSON.stringify({ schema: 'arniko.coveragebench/1', description: 'test', scenarios: [scenario] })
    );
    return dir;
  }

  it('rejects a scenario whose nothingCompleted disagrees with its coverage counts', () => {
    const dir = corpusWith({
      id: 'bad',
      title: 'Bad',
      description: 'Bad',
      repo: 'clean',
      tools: ['opengrep'],
      shims: {},
      expect: {
        exitCode: 0,
        scanStatus: 'completed',
        nothingCompleted: false,
        scanners: { opengrep: { status: 'completed' } },
        coverage: { requested: 1, completed: 0, skipped: 0, failed: 0 },
        coverageLine: 'Coverage: 0 of 1 scanners completed.',
        findings: 0,
        analysis: { seen: 1, indexed: 0, reasons: [] },
        headline: 'No findings in the analysed subset: 0 of 1 scanners completed.',
        gateIncludes: ['Gate: passed.'],
      },
    });
    try {
      expect(() => loadCorpus(dir)).toThrow(/nothingCompleted is false but coverage.completed is 0/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('reports a malformed scenario instead of throwing a TypeError', () => {
    const dir = corpusWith({ id: 'broken', title: 'Broken' });
    try {
      expect(() => loadCorpus(dir)).toThrow(/broken: description is missing/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('evaluateScenario', () => {
  it('passes a correct nothing-completed run on both surfaces', () => {
    const checks = evaluateScenario(
      scenario('binary-missing'),
      jsonCapture(2, missingStderr(), missingDocument()),
      missingTable()
    );
    expect(failedIds(checks)).toEqual([]);
  });

  it('fails scanners-listed when a requested scanner is missing from the document', () => {
    const doc = missingDocument();
    doc.scanners = doc.scanners.filter((row) => row.id !== 'opengrep');
    const checks = evaluateScenario(
      scenario('binary-missing'),
      jsonCapture(2, missingStderr(), doc),
      missingTable()
    );
    expect(failedIds(checks)).toContain('scanners-listed');
  });

  it('fails exit-code and named-reason when a nothing-completed run exits zero', () => {
    const checks = evaluateScenario(
      scenario('binary-missing'),
      jsonCapture(0, missingStderr(), missingDocument()),
      missingTable()
    );
    expect(failedIds(checks)).toEqual(expect.arrayContaining(['exit-code', 'named-reason']));
  });

  it('fails no-false-clean and headline when a nothing-completed run prints a findings headline', () => {
    const stderr = `${missingStderr()}\nNo findings in the analysed subset: 0 of 2 scanners completed.`;
    const checks = evaluateScenario(
      scenario('binary-missing'),
      jsonCapture(2, stderr, missingDocument()),
      missingTable()
    );
    expect(failedIds(checks)).toEqual(expect.arrayContaining(['no-false-clean', 'headline']));
  });

  it('fails coverage-line when the coverage sentence is absent', () => {
    const stderr = missingStderr().replace(MISSING_COVERAGE, '');
    const checks = evaluateScenario(
      scenario('binary-missing'),
      jsonCapture(2, stderr, missingDocument()),
      missingTable()
    );
    expect(failedIds(checks)).toContain('coverage-line');
  });

  it('fails human-surface when the table run omits the coverage line', () => {
    const table = missingTable();
    table.stdout = table.stdout.replace(MISSING_COVERAGE, '');
    const checks = evaluateScenario(
      scenario('binary-missing'),
      jsonCapture(2, missingStderr(), missingDocument()),
      table
    );
    expect(failedIds(checks)).toEqual(['human-surface']);
  });

  it('fails scanners-listed when the status table shows the wrong status', () => {
    const stderr = missingStderr().replace('opengrep | skipped', 'opengrep | completed');
    const checks = evaluateScenario(
      scenario('binary-missing'),
      jsonCapture(2, stderr, missingDocument()),
      missingTable()
    );
    expect(failedIds(checks)).toContain('scanners-listed');
  });

  it('fails coverage-line when the capabilities sentence is missing', () => {
    const stderr = missingStderr().replace(' Capabilities not verified: sast (binary_missing).', '');
    const checks = evaluateScenario(
      scenario('binary-missing'),
      jsonCapture(2, stderr, missingDocument()),
      missingTable()
    );
    expect(failedIds(checks)).toContain('coverage-line');
  });

  it('fails scanner-status when a completed scanner carries a skip reason', () => {
    const doc = cleanDocument();
    const row = doc.scanners.find((entry) => entry.id === 'opengrep');
    if (row) row.skipReason = 'binary_missing';
    const checks = evaluateScenario(
      scenario('clean-repo'),
      jsonCapture(0, cleanStderr(), doc),
      cleanTable()
    );
    expect(failedIds(checks)).toContain('scanner-status');
  });

  it('fails named-reason when a completed run carries a scan error', () => {
    const doc = cleanDocument();
    doc.scan.error = 'something failed after the scanners ran';
    const checks = evaluateScenario(
      scenario('clean-repo'),
      jsonCapture(0, cleanStderr(), doc),
      cleanTable()
    );
    expect(failedIds(checks)).toContain('named-reason');
  });

  it('fails no-false-clean when summary.total disagrees with the findings', () => {
    const doc = cleanDocument();
    doc.summary.total = 1;
    const checks = evaluateScenario(
      scenario('clean-repo'),
      jsonCapture(0, cleanStderr(), doc),
      cleanTable()
    );
    expect(failedIds(checks)).toContain('no-false-clean');
  });

  it('passes a correct clean run', () => {
    const checks = evaluateScenario(
      scenario('clean-repo'),
      jsonCapture(0, cleanStderr(), cleanDocument()),
      cleanTable()
    );
    expect(failedIds(checks)).toEqual([]);
  });
});

describe('runScan', () => {
  it('fails closed when the CLI prints JSON that is not a contract document', () => {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-coveragebench-shape-'));
    try {
      const cli = join(dir, 'fake-cli.js');
      writeFileSync(cli, 'process.stdout.write("{}");\n');
      const capture = runScan({ cli, repo: dir, tools: ['opengrep'], shims: {}, format: 'json' });
      expect(capture.document).toBeNull();
      expect(capture.parseError).toMatch(/no scan record/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('evaluateCrossChecks', () => {
  function resultOf(id: string, json: RunCapture, table?: RunCapture): ScenarioResult {
    return buildScenarioResult(scenario(id), json, table);
  }

  it('passes when the clean run and the missing run look different', () => {
    const results = [
      resultOf('clean-repo', jsonCapture(0, cleanStderr(), cleanDocument()), cleanTable()),
      resultOf('binary-missing', jsonCapture(2, missingStderr(), missingDocument()), missingTable()),
    ];
    const checks = evaluateCrossChecks(results);
    expect(checks.filter((entry) => entry.status === 'fail')).toEqual([]);
  });

  it('fails clean-vs-missing when the missing run prints a pass sentence', () => {
    const results = [
      resultOf('clean-repo', jsonCapture(0, cleanStderr(), cleanDocument()), cleanTable()),
      resultOf(
        'binary-missing',
        jsonCapture(2, `${missingStderr()}\nGate: passed. No finding reached the threshold.`, missingDocument()),
        missingTable()
      ),
    ];
    const checks = evaluateCrossChecks(results);
    expect(checks.find((entry) => entry.id === 'clean-vs-missing')?.status).toBe('fail');
  });

  it('records a cross-check as n/a when a required scenario was not selected', () => {
    const results = [resultOf('clean-repo', jsonCapture(0, cleanStderr(), cleanDocument()), cleanTable())];
    const checks = evaluateCrossChecks(results);
    expect(checks.map((entry) => entry.status)).toEqual(['n/a', 'n/a']);
    expect(checks[0]?.detail).toMatch(/binary-missing not selected/);
  });
});

describe('renderReport', () => {
  it('renders the matrix, the verdict and every failure', () => {
    const results = [
      buildScenarioResult(
        scenario('binary-missing'),
        jsonCapture(2, missingStderr(), missingDocument()),
        missingTable()
      ),
      buildScenarioResult(scenario('clean-repo'), jsonCapture(0, cleanStderr(), cleanDocument()), cleanTable()),
    ];
    const result: CoverageBenchResult = {
      schema: 'arniko.coveragebench/1',
      generatedAt: '2026-12-24T00:00:00.000Z',
      engineVersion: '0.2.2',
      commit: 'abc1234',
      corpusDigest: loaded.digest,
      scenarios: results,
      crossChecks: evaluateCrossChecks(results),
      summary: { scenarios: 2, checks: 20, passed: 20, failed: 0, verdict: 'pass' },
    };
    const report = renderReport(result);
    expect(report).toContain('# CoverageBench v0 — pass/fail matrix');
    expect(report).toContain('**PASS**');
    expect(report).toContain('| binary-missing |');
    expect(report).toContain('| clean-repo |');
    expect(report).toContain('clean-vs-missing');
    expect(report).toContain('None.');
  });
});

describe.skipIf(process.platform === 'win32')('CoverageBench against the built CLI', () => {
  it('passes every fast scenario and the cross-scenario checks', () => {
    if (!existsSync(CLI)) {
      throw new Error(`No built CLI at ${CLI}. The integration test runs the shipped binary; run \`pnpm build\` first.`);
    }
    const results: ScenarioResult[] = [];
    for (const entry of loaded.corpus.scenarios) {
      if (entry.id === 'scanner-times-out') continue;
      const { json, table } = runScenario(CLI, CORPUS, entry);
      const result = buildScenarioResult(entry, json, table);
      const failures = result.checks.filter((check) => check.status === 'fail');
      expect(
        failures,
        `${entry.id}: ${failures.map((failure) => `${failure.id}: ${failure.detail}`).join('; ')}`
      ).toEqual([]);
      results.push(result);
    }
    const cross = evaluateCrossChecks(results);
    expect(cross.filter((entry) => entry.status === 'fail')).toEqual([]);
  }, 120_000);
});
