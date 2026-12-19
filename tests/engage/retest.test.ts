import { describe, expect, it } from 'vitest';
import { diffRetest, summariseRetest } from '../../src/engage/retest.js';
import type { StepRecord } from '../../src/engage/plan.js';
import type { DynamicEvidence, OracleResult } from '../../src/oracle/types.js';

const evidence: DynamicEvidence = {
  oracle: 'differential',
  transcripts: [],
  transcriptDigest: 'sha256:test',
  replayCommand: 'curl https://example.test',
  scopeVerdicts: [],
  executedAt: '2026-12-19T00:00:00.000Z',
};

const proved: OracleResult = { outcome: 'proved', evidence };
const notProved: OracleResult = { outcome: 'not-proved', evidence };
const inconclusive: OracleResult = {
  outcome: 'inconclusive',
  reason: 'step-errored',
  detail: 'boom',
};

function record(stepId: string, result: OracleResult): StepRecord {
  return { stepId, class: 'sqli', result, evidence: null };
}

describe('diffRetest', () => {
  it('calls proved -> not-proved fixed', () => {
    const diffs = diffRetest([record('s1', proved)], [record('s1', notProved)]);
    expect(diffs).toEqual([
      { stepId: 's1', before: 'proved', after: 'not-proved', verdict: 'fixed' },
    ]);
  });

  it('calls proved -> proved still-present', () => {
    const diffs = diffRetest([record('s1', proved)], [record('s1', proved)]);
    expect(diffs).toEqual([
      { stepId: 's1', before: 'proved', after: 'proved', verdict: 'still-present' },
    ]);
  });

  it('calls proved -> inconclusive unknown with both outcomes recorded', () => {
    const diffs = diffRetest([record('s1', proved)], [record('s1', inconclusive)]);
    expect(diffs).toEqual([
      { stepId: 's1', before: 'proved', after: 'inconclusive', verdict: 'unknown' },
    ]);
  });

  it('calls inconclusive on either side unknown', () => {
    const before = [
      record('s1', inconclusive),
      record('s2', inconclusive),
      record('s3', notProved),
    ];
    const after = [record('s1', proved), record('s2', notProved), record('s3', inconclusive)];
    const diffs = diffRetest(before, after);
    expect(diffs.map((d) => d.verdict)).toEqual(['unknown', 'unknown', 'unknown']);
    expect(diffs.map((d) => [d.before, d.after])).toEqual([
      ['inconclusive', 'proved'],
      ['inconclusive', 'not-proved'],
      ['not-proved', 'inconclusive'],
    ]);
  });

  it('calls a step missing from either side unknown', () => {
    const diffs = diffRetest(
      [record('s1', proved), record('s2', proved)],
      [record('s2', notProved), record('s3', proved)],
    );
    expect(diffs).toEqual([
      { stepId: 's1', before: 'proved', after: 'missing', verdict: 'unknown' },
      { stepId: 's2', before: 'proved', after: 'not-proved', verdict: 'fixed' },
      { stepId: 's3', before: 'missing', after: 'proved', verdict: 'unknown' },
    ]);
  });

  it('calls a step never proved before unknown, not fixed', () => {
    const diffs = diffRetest(
      [record('s1', notProved), record('s2', notProved)],
      [record('s1', notProved), record('s2', proved)],
    );
    expect(diffs.map((d) => d.verdict)).toEqual(['unknown', 'unknown']);
  });

  it('orders deterministically by stepId regardless of input order', () => {
    const before = [record('b', proved), record('c', proved), record('a', proved)];
    const after = [record('c', proved), record('a', notProved), record('b', notProved)];
    const diffs = diffRetest(before, after);
    expect(diffs.map((d) => d.stepId)).toEqual(['a', 'b', 'c']);
    expect(diffs.map((d) => d.verdict)).toEqual(['fixed', 'fixed', 'still-present']);
  });
});

describe('summariseRetest', () => {
  it('counts fixed, stillPresent and unknown so the counts add up', () => {
    const before = [
      record('s1', proved),
      record('s2', proved),
      record('s3', proved),
      record('s4', inconclusive),
    ];
    const after = [
      record('s1', notProved),
      record('s2', proved),
      record('s3', inconclusive),
      record('s4', notProved),
    ];
    const diffs = diffRetest(before, after);
    const summary = summariseRetest(diffs);
    expect(summary).toEqual({ fixed: 1, stillPresent: 1, unknown: 2 });
    expect(summary.fixed + summary.stillPresent + summary.unknown).toBe(diffs.length);
  });

  it('returns zeroes for an empty diff', () => {
    expect(summariseRetest([])).toEqual({ fixed: 0, stillPresent: 0, unknown: 0 });
  });
});
