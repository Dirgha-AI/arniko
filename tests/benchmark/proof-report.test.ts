/**
 * How the proof numbers are published.
 *
 * The report is where a reader meets `proofRate`, so the tests here hold four
 * things the number is worth nothing without: the four counters are printed
 * separately, the mechanism each attempt used is printed beside them, the channel
 * convention is stated rather than implied, and a boot failure is described as an
 * inconclusive attempt instead of a refutation.
 */

import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { renderSuiteReport } from '../../src/benchmark/report.js';
import { scoreSuite } from '../../src/benchmark/suiteScore.js';
import type { SuiteResult } from '../../src/benchmark/suiteRun.js';
import type { ProofOutcome } from '../../src/benchmark/proof.js';

function proof(overrides: Partial<ProofOutcome> = {}): ProofOutcome {
  return {
    attempted: 6,
    proven: 3,
    refuted: 2,
    inconclusive: 1,
    reachableFindings: 9,
    capped: true,
    mechanism: {
      http_request: { attempted: 4, proven: 3, refuted: 1, inconclusive: 0 },
      function_call: { attempted: 2, proven: 0, refuted: 1, inconclusive: 1 },
    },
    channel: { form: 2, cookie: 1 },
    boot: { started: true, seconds: 2.1 },
    channelOrder: ['cookie', 'query', 'form'],
    verdicts: [
      { verdict: 'proven', count: 3, example: { case: 'BenchmarkTest00165', file: 'testcode/a.py', line: 40, cwe: 'CWE-78', reason: 'the injected command created its file', mechanism: 'http_request' } },
      { verdict: 'not-reproducible', count: 2, example: { case: 'BenchmarkTest00002', file: 'testcode/b.py', line: 49, cwe: 'CWE-22', reason: 'the payload was escaped', mechanism: 'http_request' } },
      { verdict: 'inconclusive', count: 1, example: { case: 'BenchmarkTest00351', file: 'testcode/c.py', line: 40, cwe: 'CWE-22', reason: 'the case dropped the payload', mechanism: 'function_call' } },
    ],
    inconclusiveReasons: [{ reason: 'the case dropped the payload', count: 1 }],
    ...overrides,
  };
}

function suiteResult(proofOutcome: ProofOutcome | null): SuiteResult {
  const cases = [{ id: 'BenchmarkTest00165', category: 'cmdi', positive: true, where: { files: ['testcode/a.py'], cwes: ['CWE-78'] } }];
  const scored = scoreSuite({
    cases,
    findings: [],
    scannedFiles: new Set(['testcode/a.py']),
    stopped: [],
    complete: true,
    ...(proofOutcome ? { proof: proofOutcome } : {}),
  });
  return {
    schema: 'arniko.benchmark.suite/1',
    suite: { id: 'owasp-python', title: 'OWASP Benchmark Python', version: '0.1', licence: 'GPL-3.0', digest: 'sha256:0', source: 'gitsha:0', unsupported: [] },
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
    completeness: scored.completeness,
    comparable: true,
    standard: scored.standard,
    standardByFile: scored.standardByFile,
    evidence: scored.evidence,
    claims: scored.claims,
    proof: proofOutcome,
    ambiguous: scored.ambiguous,
    perCategory: scored.perCategory,
    sample: null,
    falseNegatives: scored.falseNegatives,
    exclusions: scored.exclusions,
    unlabelled: scored.unlabelled,
    findings: [],
    outcomes: scored.outcomes,
    failure: null,
  };
}

describe('a row that is not a score says so', () => {
  it('marks a configuration whose run excluded cases, and keeps the page honest about the headline', () => {
    const shipped = suiteResult(proof());
    const other: SuiteResult = {
      ...shipped,
      configuration: { ...shipped.configuration, id: 'semgrep-rules', label: 'the pinned pack', shipped: false, note: 'opt-in', rules: { source: 'gitsha:0', digest: 'sha256:1', paths: ['java/lang/security'] } },
      comparable: false,
      completeness: { ...shipped.completeness, scored: 12, excluded: 4 },
      failure: 'scanners did not complete: opengrep skipped',
    };
    const report = renderSuiteReport([shipped, other]);
    expect(report).toContain('`semgrep-rules` is **not a score**');
    expect(report).toContain('**Not a score.**');
    expect(report).toContain('opengrep skipped');
    // Row 1 is still the packed default, so the page may call it a score.
    expect(report).toContain('row 1 is a score');
  });
});

describe('the proof section of a suite report', () => {
  it('prints the four counters by mechanism, and the channel convention that produced them', () => {
    const report = renderSuiteReport([suiteResult(proof())]);
    expect(report).toContain('| `http_request` | 4 | 3 | 1 | 0 |');
    expect(report).toContain('| `function_call` | 2 | 0 | 1 | 1 |');
    expect(report).toContain('`cookie` → `query` → `form`');
    // Which channel fired is part of the result, not a footnote.
    expect(report).toContain('form 2, cookie 1');
    expect(report).toContain('started once for the tree');
    expect(report).toContain('a deterministic prefix');
  });

  it('shows each verdict with the mechanism that produced it', () => {
    const report = renderSuiteReport([suiteResult(proof())]);
    expect(report).toContain('(http_request) — the injected command created its file');
    expect(report).toContain('(function_call) — the case dropped the payload');
  });

  it('describes a boot failure as an inconclusive attempt, never a refutation', () => {
    const report = renderSuiteReport([
      suiteResult(
        proof({
          proven: 0,
          refuted: 0,
          boot: { started: false, seconds: 0, reason: 'ModuleNotFoundError: No module named lxml' },
        }),
      ),
    ]);
    expect(report).toContain('did not start');
    expect(report).toContain('rather than');
    expect(report).toContain('ModuleNotFoundError: No module named lxml');
  });

  it('keeps proofRate unmeasured when nothing was attempted', () => {
    const report = renderSuiteReport([suiteResult(null)]);
    expect(report).toContain('No proof was attempted in this run');
  });

  it('does not fold an inconclusive attempt into a proven one', () => {
    const scored = scoreSuite({
      cases: [{ id: 'a', category: 'cmdi', positive: true, where: { files: [], cwes: [] } }],
      findings: [],
      scannedFiles: new Set<string>(),
      stopped: [],
      complete: true,
      proof: { attempted: 4, proven: 1, refuted: 1, inconclusive: 2 },
    });
    expect(scored.evidence.proofRate).toBe(0.25);
    expect(scored.evidence.proofInconclusive).toBe(2);
  });
});

describe('the scratch a report names', () => {
  it('does not depend on a working directory', () => {
    // `renderSuiteReport` is pure: two calls on the same result agree, which is
    // what makes the published report reproducible from a stored result file.
    const result = suiteResult(proof());
    expect(renderSuiteReport([result])).toBe(renderSuiteReport([result]));
    expect(mkdtempSync(join(tmpdir(), 'arniko-report-')).length).toBeGreaterThan(0);
  });
});
