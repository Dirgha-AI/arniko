/**
 * The timing oracle: a median delay that clears both the threshold and
 * k times the baseline proves; a well-measured delay that does not is
 * not-proved; and missing evidence — too few samples, no baseline, no
 * threshold — is inconclusive, never a negative.
 */

import { describe, expect, it } from 'vitest';
import { TimingOracle, medianElapsedMs } from '../../src/oracle/timing.js';
import type { AttackProbe, Transcript } from '../../src/oracle/types.js';

function transcript(url: string): Transcript {
  return {
    request: { method: 'GET', url, headers: { accept: 'application/json' } },
    response: {
      status: 200,
      headers: { 'content-type': 'application/json' },
      bodyDigest: `sha256:${'a'.repeat(64)}`,
    },
    evidenceRef: 'evidence:test',
  };
}

/** The default timing oracle, typed so the extended observations are accepted. */
const timing = new TimingOracle();

const probe: AttackProbe = {
  id: 'probe-timing-1',
  class: 'sql-injection',
  oracle: 'timing',
  request: { method: 'GET', path: '/search?q=1' },
  timingThresholdMs: 1000,
};

describe('timing oracle', () => {
  it('proves when the median clears the threshold and k times the baseline', () => {
    const result = timing.judge(probe, {
      baselineElapsedMs: 100,
      candidateElapsedMsSamples: [1200, 1500, 1100],
      baseline: transcript('https://api.example.com/search?q=ok'),
      candidate: transcript('https://api.example.com/search?q=1'),
    });
    expect(result.outcome).toBe('proved');
    if (result.outcome !== 'proved') return;
    expect(result.evidence.oracle).toBe('timing');
    expect(result.evidence.transcripts).toHaveLength(2);
    expect(result.evidence.transcriptDigest).toMatch(/^sha256:[0-9a-f]{64}$/);
  });

  it('proves at the boundary: median equal to the threshold and to k times the baseline', () => {
    const result = timing.judge(probe, {
      baselineElapsedMs: 250,
      candidateElapsedMsSamples: [1000, 1000, 1000],
    });
    expect(result.outcome).toBe('proved');
  });

  it('is not-proved when enough samples fall below the threshold', () => {
    const result = timing.judge(probe, {
      baselineElapsedMs: 100,
      candidateElapsedMsSamples: [200, 210, 190],
    });
    expect(result.outcome).toBe('not-proved');
    if (result.outcome !== 'not-proved') return;
    expect(result.evidence.transcriptDigest).toMatch(/^sha256:[0-9a-f]{64}$/);
  });

  it('is not-proved when the median clears the threshold but not k times the baseline', () => {
    const result = timing.judge(probe, {
      baselineElapsedMs: 500,
      candidateElapsedMsSamples: [1500, 1500, 1500],
    });
    expect(result.outcome).toBe('not-proved');
  });

  it('judges the median, not the mean: one huge outlier cannot prove', () => {
    // Mean is ~3620ms, above both bars; the median (950ms) is below the
    // 1000ms threshold. Only the median is honest here.
    const result = timing.judge(probe, {
      baselineElapsedMs: 100,
      candidateElapsedMsSamples: [10000, 900, 950],
    });
    expect(result.outcome).toBe('not-proved');
    expect(medianElapsedMs([10000, 900, 950])).toBe(950);
    expect(medianElapsedMs([100, 200, 300, 400])).toBe(250);
  });

  it('is inconclusive with timing-below-threshold when too few samples were supplied', () => {
    const result = timing.judge(probe, {
      baselineElapsedMs: 100,
      candidateElapsedMsSamples: [5000, 5000],
    });
    expect(result).toMatchObject({ outcome: 'inconclusive', reason: 'timing-below-threshold' });
    if (result.outcome === 'inconclusive') expect(result.detail).toContain('only 2 candidate sample(s)');
  });

  it('counts a lone elapsedMs as one sample, below the default minimum of three', () => {
    const result = timing.judge(probe, {
      baselineElapsedMs: 100,
      elapsedMs: 5000,
    });
    expect(result).toMatchObject({ outcome: 'inconclusive', reason: 'timing-below-threshold' });
  });

  it('is inconclusive with baseline-missing when no baseline elapsed time was observed', () => {
    const result = timing.judge(probe, {
      candidateElapsedMsSamples: [5000, 5000, 5000],
    });
    expect(result).toMatchObject({ outcome: 'inconclusive', reason: 'baseline-missing' });
  });

  it('uses the median of baseline samples when they are supplied', () => {
    const result = timing.judge(probe, {
      baselineElapsedMsSamples: [90, 100, 10000],
      candidateElapsedMsSamples: [1200, 1200, 1200],
    });
    expect(result.outcome).toBe('proved');
  });

  it('honours a configurable multiplier and minimum sample count', () => {
    const oracle = new TimingOracle({ multiplierK: 2, minSamples: 2 });
    const result = oracle.judge(probe, {
      baselineElapsedMs: 600,
      candidateElapsedMsSamples: [1500, 1500],
    });
    // 1500 >= 1000 threshold and >= 2 * 600, on 2 samples: proved only
    // under this configuration; the defaults (k=4, N=3) would refuse it.
    expect(result.outcome).toBe('proved');
    expect(timing.judge(probe, {
      baselineElapsedMs: 600,
      candidateElapsedMsSamples: [1500, 1500],
    })).toMatchObject({ outcome: 'inconclusive', reason: 'timing-below-threshold' });
  });

  it('is inconclusive when neither the probe nor the oracle declares a threshold', () => {
    const unthresholded: AttackProbe = { ...probe, timingThresholdMs: undefined };
    const result = timing.judge(unthresholded, {
      baselineElapsedMs: 100,
      candidateElapsedMsSamples: [5000, 5000, 5000],
    });
    expect(result).toMatchObject({ outcome: 'inconclusive', reason: 'timing-below-threshold' });

    const withDefault = new TimingOracle({ defaultThresholdMs: 1000 });
    expect(withDefault.judge(unthresholded, {
      baselineElapsedMs: 100,
      candidateElapsedMsSamples: [5000, 5000, 5000],
    }).outcome).toBe('proved');
  });

  it('refuses invalid samples instead of guessing', () => {
    const result = timing.judge(probe, {
      baselineElapsedMs: 100,
      candidateElapsedMsSamples: [5000, Number.NaN, 5000],
    });
    expect(result).toMatchObject({ outcome: 'inconclusive', reason: 'step-errored' });
  });

  it('refuses a probe that declares a different oracle', () => {
    const result = timing.judge({ ...probe, oracle: 'differential' }, {
      baselineElapsedMs: 100,
      candidateElapsedMsSamples: [5000, 5000, 5000],
    });
    expect(result).toMatchObject({ outcome: 'inconclusive', reason: 'step-errored' });
  });

  it('rejects nonsensical configuration at construction', () => {
    expect(() => new TimingOracle({ multiplierK: 0 })).toThrow(RangeError);
    expect(() => new TimingOracle({ minSamples: 0 })).toThrow(RangeError);
  });

  it('is deterministic: the same samples produce the same digest', () => {
    const observed = {
      baselineElapsedMs: 100,
      candidateElapsedMsSamples: [1200, 1500, 1100],
    };
    const first = timing.judge(probe, observed);
    const second = timing.judge(probe, observed);
    expect(first.outcome).toBe('proved');
    expect(second.outcome).toBe('proved');
    if (first.outcome !== 'proved' || second.outcome !== 'proved') return;
    expect(second.evidence.transcriptDigest).toBe(first.evidence.transcriptDigest);
  });
});
