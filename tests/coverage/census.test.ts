/**
 * The census is the answer to "how much of the target can this scan speak for".
 *
 * These tests fail on the behaviour that shipped a false clean three times in
 * this project: a value that was never read answering as though it had been. The
 * cases below are the three ways a scan record can be short — no census, a census
 * whose parts do not add up, and a census written by another version — and each
 * one asserts the same thing: the answer is `not_measured` with a reason, and the
 * coverage sentence says so instead of printing a denominator it does not have.
 */

import { describe, expect, it } from 'vitest';
import {
  CENSUS_RECORD_VERSION,
  analysisRecordFor,
  censusAddsUp,
  readAnalysisRecord,
  readableCensus,
  scanCensus,
  statesOf,
  type CensusInput,
} from '../../src/coverage/census.js';
import { mkdtempSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { ScannerReport } from '../../src/types/index.js';

const completed = (tool: string): ScannerReport => ({ tool, status: 'completed', durationMs: 10, findings: 0 });

const census = (input: Partial<CensusInput> & Pick<CensusInput, 'scanners'>): CensusInput => ({
  scanId: 'scan-1',
  status: 'completed',
  targetType: 'repository',
  targetId: '/repo',
  findings: [],
  analysis: undefined,
  ...input,
});

/** A census that adds up: 3 files seen, 2 indexed, 1 not. */
const FULL = {
  seen: 3,
  indexed: 2,
  notAnalysed: [{ reason: 'parse_failure' as const, files: ['src/broken.py'], count: 1 }],
  graph: { status: 'ready' as const, reason: null },
};

describe('what a scan can speak for', () => {
  it('reports a measured census with the files it actually read', () => {
    const result = scanCensus(
      census({
        scanners: [completed('opengrep')],
        analysis: { version: CENSUS_RECORD_VERSION, kind: 'measured', coverage: FULL },
        findings: [
          { severity: 'high', state: 'reachable', file: 'src/a.py', line: 4 },
          { severity: 'low', state: 'unreachable', file: 'src/b.py', line: 9 },
        ],
      })
    );

    expect(result.files.measured).toBe(true);
    expect(result.files.seen).toBe(3);
    expect(result.files.indexed).toBe(2);
    expect(result.verdict).toBe('partial');
    expect(result.line).toContain('Code: 2 of 3 source files analysed.');
    expect(result.line).toContain('1 not parsed cleanly');
  });

  it('says `analysed` only when every scanner finished and every file was read', () => {
    const result = scanCensus(
      census({
        scanners: [completed('opengrep'), completed('trivy')],
        analysis: {
          version: CENSUS_RECORD_VERSION,
          kind: 'measured',
          coverage: { seen: 2, indexed: 2, notAnalysed: [], graph: { status: 'ready', reason: null } },
        },
      })
    );

    expect(result.verdict).toBe('analysed');
    expect(result.line).toBe('Coverage: 2 of 2 scanners completed. Code: 2 of 2 source files analysed.');
  });

  it('refuses a census whose parts do not reach the files it saw', () => {
    // The defect: a stored census that lost a group still has a `seen` and an
    // `indexed`, and printing them reports the loss as coverage.
    const result = scanCensus(
      census({
        scanners: [completed('opengrep')],
        analysis: {
          version: CENSUS_RECORD_VERSION,
          kind: 'measured',
          coverage: { seen: 10, indexed: 4, notAnalysed: [], graph: { status: 'ready', reason: null } },
        },
      })
    );

    expect(result.files.measured).toBe(false);
    expect(result.verdict).toBe('not_measured');
    expect(result.files.reason).toContain('does not add up');
    expect(result.line).not.toContain('4 of 10');
    expect(result.line).toContain('not recorded');
  });

  it('reports a scan whose record carries no census at all as not recorded, never as covered', () => {
    const result = scanCensus(census({ scanners: [completed('opengrep')], analysis: undefined }));

    expect(result.files.measured).toBe(false);
    expect(result.verdict).toBe('not_measured');
    expect(result.files.reason).toBe('this scan record does not carry a file census');
    expect(result.line).toContain('Coverage: 1 of 1 scanners completed.');
    expect(result.line).toContain('The files this scan analysed are not recorded');
  });

  it('refuses a census written by another version of the record', () => {
    const result = scanCensus(
      census({
        scanners: [completed('opengrep')],
        analysis: { version: CENSUS_RECORD_VERSION + 1, kind: 'measured', coverage: FULL },
      })
    );

    expect(result.files.measured).toBe(false);
    expect(result.files.reason).toContain('written by another version');
  });

  it('refuses a stored census that is missing the field it counts, instead of throwing', () => {
    // A row written by another version can lack `notAnalysed`. Reading it used to
    // throw out of `scanCensus`, and that throw is inside the history route, so one
    // malformed row took down the whole page.
    const malformed = {
      version: CENSUS_RECORD_VERSION,
      kind: 'measured',
      coverage: { seen: 4, indexed: 4, graph: { status: 'ready', reason: null } },
    };
    expect(() => scanCensus(census({ scanners: [completed('opengrep')], analysis: malformed }))).not.toThrow();
    const result = scanCensus(census({ scanners: [completed('opengrep')], analysis: malformed }));
    expect(result.files.measured).toBe(false);
    expect(result.verdict).toBe('not_measured');
    expect(readableCensus(malformed)).toBeNull();
    expect(readableCensus({ version: CENSUS_RECORD_VERSION, kind: 'measured', coverage: FULL })).toEqual(FULL);
    expect(readableCensus(null)).toBeNull();
    expect(readableCensus({ version: 9, kind: 'measured', coverage: FULL })).toBeNull();
  });

  it('names the findings a policy rule removed rather than reporting a quiet target', () => {
    const result = scanCensus(
      census({
        scanners: [completed('opengrep')],
        analysis: { version: CENSUS_RECORD_VERSION, kind: 'measured', coverage: FULL },
        findings: [],
        policy: [{ ruleId: 'fixtures-are-not-secrets', action: 'suppress', matched: 3 }],
      })
    );
    expect(result.findings.suppressed).toBe(3);
    expect(result.line).toContain('Excluded from the actionable set: 3 removed by a policy rule (fixtures-are-not-secrets).');
  });

  it('does not claim a scan asked for no scanners when the record has no reports', () => {
    const result = scanCensus(census({ scanners: [], analysis: undefined }));
    expect(result.line).toContain('carries no scanner reports');
    expect(result.line).not.toContain('no scanner was requested');
    expect(result.verdict).toBe('nothing_analysed');
  });

  it('outranks a full census when no scanner completed', () => {
    // A census can be complete and the scan still have no answer: nothing ran.
    // The verdict is decided by the scanners, so no census can talk it out of it.
    const result = scanCensus(
      census({
        status: 'failed',
        scanners: [
          { tool: 'opengrep', status: 'failed', durationMs: 5, findings: 0, failureKind: 'timeout' },
          { tool: 'trivy', status: 'skipped', durationMs: 0, findings: 0, reason: 'binary missing: trivy' },
        ],
        analysis: {
          version: CENSUS_RECORD_VERSION,
          kind: 'measured',
          coverage: { seen: 2, indexed: 2, notAnalysed: [], graph: { status: 'ready', reason: null } },
        },
      })
    );

    expect(result.verdict).toBe('nothing_analysed');
    expect(result.line).toContain('Coverage: 0 of 2 scanners completed');
    expect(result.line).toContain('opengrep (failed, timeout)');
    expect(result.line).toContain('trivy (skipped, binary missing: trivy)');
  });

  it('separates a target with no source tree from a census that was lost', () => {
    const container = scanCensus(
      census({
        targetType: 'container',
        targetId: 'alpine:3.19',
        scanners: [completed('trivy')],
        analysis: { version: CENSUS_RECORD_VERSION, kind: 'not_measured', targetType: 'container', applies: 'not_applicable', reason: 'a container target has no source tree, so no file census applies to it' },
      })
    );
    expect(container.files.measured).toBe(false);
    expect(container.files.applies).toBe(false);
    expect(container.line).toContain('There is no file census for this scan');
    expect(container.line).not.toContain('not recorded');

    const lost = scanCensus(census({ scanners: [completed('opengrep')], analysis: undefined }));
    expect(lost.files.applies).toBe(true);
    expect(lost.line).toContain('are not recorded');
  });

  it('gives a scan still in flight no verdict instead of a partial one', () => {
    const running = scanCensus(
      census({ status: 'running', scanners: [], analysis: undefined, findings: [] })
    );
    expect(running.verdict).toBe('running');
    expect(running.line).toContain('has no coverage verdict yet');
    expect(running.line).not.toContain('no scanner was requested');
  });

  it('names a scan with no scanners as nothing analysed rather than as clean', () => {
    const result = scanCensus(census({ scanners: [] }));

    expect(result.verdict).toBe('nothing_analysed');
    expect(result.line).toContain('nothing in it establishes that a scanner ran');
  });

  it('counts a finding with no recorded state apart from `present`', () => {
    const result = scanCensus(
      census({
        scanners: [completed('opengrep')],
        analysis: { version: CENSUS_RECORD_VERSION, kind: 'measured', coverage: FULL },
        findings: [
          { severity: 'high', state: 'present', file: 'a.py', line: 1 },
          { severity: 'high', file: 'b.py', line: 2 },
          { severity: 'high', state: 'unknown', file: '', line: null },
        ],
      })
    );

    expect(result.findings.byState.present).toBe(1);
    expect(result.findings.byState.unstated).toBe(1);
    expect(result.findings.byState.unknown).toBe(1);
    expect(result.findings.total).toBe(3);
    expect(result.findings.unlocated).toBe(1);
  });

  it('counts an unrecognised state as unstated rather than trusting it', () => {
    const states = statesOf([{ severity: 'high', state: 'fine' as never }]);
    expect(states.byState.unstated).toBe(1);
    expect(Object.values(states.byState).reduce((a, b) => a + b, 0)).toBe(1);
  });
});

describe('the record a scan writes', () => {
  it('takes the census from the analysis description when there is one', () => {
    const record = analysisRecordFor('repository', '/repo', {
      status: 'ready',
      analysisId: 'an-1',
      files: 3,
      entries: 1,
      sinks: 1,
      indexMs: 5,
      incremental: false,
      reparsed: 3,
      census: FULL,
    });

    expect(record.kind).toBe('measured');
    expect(record.kind === 'measured' && record.coverage).toEqual(FULL);
  });

  it('records why a non-repository target has no census, without walking anything', () => {
    const record = analysisRecordFor('container', 'alpine:3.19', null);

    expect(record.kind).toBe('not_measured');
    expect(record.kind === 'not_measured' && record.reason).toContain('a container target has no source tree');
  });

  it('walks the tree when no analysis ran, and reports every file as unanalysed', () => {
    const target = mkdtempSync(join(tmpdir(), 'arniko-census-'));
    mkdirSync(join(target, 'src'));
    writeFileSync(join(target, 'src', 'a.py'), 'print("a")\n');
    writeFileSync(join(target, 'src', 'b.ts'), 'export const b = 1;\n');

    const record = analysisRecordFor('repository', target, null);
    expect(record.kind).toBe('measured');
    const coverage = record.kind === 'measured' ? record.coverage : undefined;
    expect(coverage?.graph.status).toBe('off');
    expect(coverage?.seen).toBe(2);
    expect(coverage?.indexed).toBe(0);
    expect(coverage?.notAnalysed[0]?.reason).toBe('analysis_not_run');
  });

  it('reads back what it wrote, and refuses a version it does not know', () => {
    const written = {
      version: CENSUS_RECORD_VERSION,
      kind: 'measured' as const,
      coverage: FULL,
    };
    expect(readAnalysisRecord({ analysis: written })?.kind).toBe('measured');
    expect(readAnalysisRecord({ analysis: { ...written, version: 99 } })?.kind).toBe('not_measured');
    expect(readAnalysisRecord({})).toBeNull();
  });

  it('agrees with itself about adding up', () => {
    expect(censusAddsUp(FULL)).toBe(true);
    expect(censusAddsUp({ ...FULL, seen: 4 })).toBe(false);
    expect(
      censusAddsUp({ seen: 1, indexed: 2, notAnalysed: [], graph: { status: 'ready', reason: null } })
    ).toBe(false);
    expect(
      censusAddsUp({
        seen: 2,
        indexed: 0,
        notAnalysed: [
          { reason: 'excluded', files: ['vendor/'], count: 2 },
          { reason: 'parse_failure', files: ['a.py'], count: 1 },
        ],
        graph: { status: 'ready', reason: null },
      })
    ).toBe(false);
  });
});
