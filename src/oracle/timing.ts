/**
 * Timing oracle: blind inference from a measured delay.
 *
 * A candidate request that sleeps only when the injected condition holds is
 * evidence, but one slow response is not: networks hiccup. So this oracle
 * requires a baseline elapsed time the candidate must clear by a multiplier,
 * an absolute threshold from the probe, and at least N candidate samples,
 * judged by their median. It never sleeps and never reads a clock — the
 * samples arrive in the observations, measured by whoever made the requests.
 *
 * The verdicts follow the contract in `types.ts`:
 *
 * - `proved`: at least N samples were supplied, a baseline was observed, and
 *   the candidate median is at least the threshold and at least k times the
 *   baseline.
 * - `not-proved`: enough samples and a baseline were supplied, so the
 *   comparison was performed, and the median falls below the threshold or
 *   below k times the baseline — the check ran and the delay did not occur.
 * - `inconclusive`: the comparison could not discriminate. `baseline-missing`
 *   when no baseline elapsed time was observed, and `timing-below-threshold`
 *   when too few candidate samples were supplied to judge a median, or the
 *   probe declares no threshold. Too few samples is `unknown`, never a
 *   negative.
 *
 * The frozen `OracleObservations` carries single elapsed times. Samples
 * therefore arrive on the extended `TimingObservations` shape below; a lone
 * `elapsedMs` is treated as one sample, which the default minimum of three
 * refuses. A caller that wants single-shot timing sets `minSamples: 1`
 * explicitly and owns that weaker claim.
 */

import { digest } from '../contract/canonical.js';
import type { ScopeVerdict } from '../scope/types.js';
import type {
  AttackProbe,
  DynamicEvidence,
  Oracle,
  OracleObservations,
  OracleResult,
  Transcript,
} from './types.js';

/**
 * Observations plus the elapsed-time samples the timing oracle judges, and
 * the scope verdicts the harness collected when it can supply them. The
 * frozen contract carries neither channel, so a caller using plain
 * `OracleObservations` supplies one candidate sample via `elapsedMs` and
 * gets an empty verdict list in the evidence rather than invented ones.
 */
export interface TimingObservations extends OracleObservations {
  readonly candidateElapsedMsSamples?: readonly number[];
  readonly baselineElapsedMsSamples?: readonly number[];
  readonly scopeVerdicts?: readonly ScopeVerdict[];
}

export interface TimingOracleOptions {
  /** The candidate median must be at least this many times the baseline. Default 4. */
  readonly multiplierK?: number;
  /** Minimum candidate samples required before a median is judged. Default 3. */
  readonly minSamples?: number;
  /** Threshold used when the probe declares none. Without either, the judge is inconclusive. */
  readonly defaultThresholdMs?: number;
}

export const DEFAULT_TIMING_MULTIPLIER_K = 4;
export const DEFAULT_TIMING_MIN_SAMPLES = 3;

/** The median of a non-empty list of elapsed times. */
export function medianElapsedMs(values: readonly number[]): number {
  const sorted = [...values].sort((a, b) => a - b);
  const middle = Math.floor(sorted.length / 2);
  const upper = sorted[middle] as number;
  if (sorted.length % 2 === 1) return upper;
  return (upper + (sorted[middle - 1] as number)) / 2;
}

function firstInvalidSample(values: readonly number[]): number | undefined {
  return values.find((value) => !Number.isFinite(value) || value < 0);
}

const CREDENTIAL_HEADER = /authorization|cookie|api-key|token|secret/i;

function shellQuoted(text: string): string {
  return `'${text.replace(/'/g, `'\\''`)}'`;
}

/** A curl command a reviewer can run, with credential values redacted. */
function replayCommandFor(probe: AttackProbe, transcript?: Transcript): string {
  if (!transcript) {
    const parts = ['curl', '-sS', '-i', '-X', probe.request.method.toUpperCase()];
    for (const name of Object.keys(probe.request.headers ?? {}).sort()) {
      const value = CREDENTIAL_HEADER.test(name) ? '<redacted>' : probe.request.headers?.[name] ?? '';
      parts.push('-H', shellQuoted(`${name}: ${value}`));
    }
    parts.push(shellQuoted(probe.request.path));
    return parts.join(' ');
  }
  const { request } = transcript;
  const parts = ['curl', '-sS', '-i', '-X', request.method.toUpperCase()];
  for (const name of Object.keys(request.headers).sort()) {
    const value = CREDENTIAL_HEADER.test(name) ? '<redacted>' : request.headers[name] ?? '';
    parts.push('-H', shellQuoted(`${name}: ${value}`));
  }
  parts.push(shellQuoted(request.url));
  return parts.join(' ');
}

export class TimingOracle implements Oracle {
  readonly kind = 'timing' as const;

  private readonly multiplierK: number;
  private readonly minSamples: number;
  private readonly defaultThresholdMs?: number;

  constructor(options: TimingOracleOptions = {}) {
    this.multiplierK = options.multiplierK ?? DEFAULT_TIMING_MULTIPLIER_K;
    this.minSamples = options.minSamples ?? DEFAULT_TIMING_MIN_SAMPLES;
    this.defaultThresholdMs = options.defaultThresholdMs;
    if (!Number.isFinite(this.multiplierK) || this.multiplierK <= 0) {
      throw new RangeError(`timing oracle multiplierK must be a positive number, got ${this.multiplierK}`);
    }
    if (!Number.isInteger(this.minSamples) || this.minSamples < 1) {
      throw new RangeError(`timing oracle minSamples must be an integer of at least 1, got ${this.minSamples}`);
    }
    if (this.defaultThresholdMs !== undefined && (!Number.isFinite(this.defaultThresholdMs) || this.defaultThresholdMs < 0)) {
      throw new RangeError(`timing oracle defaultThresholdMs must be a non-negative number, got ${this.defaultThresholdMs}`);
    }
  }

  judge(probe: AttackProbe, observed: TimingObservations): OracleResult {
    if (probe.oracle !== this.kind) {
      return {
        outcome: 'inconclusive',
        reason: 'step-errored',
        detail: `probe ${probe.id} declares a ${probe.oracle} oracle; this is the timing oracle`,
      };
    }

    const candidateSamples = observed.candidateElapsedMsSamples ??
      (observed.elapsedMs !== undefined ? [observed.elapsedMs] : []);
    const invalidCandidate = firstInvalidSample(candidateSamples);
    if (invalidCandidate !== undefined) {
      return {
        outcome: 'inconclusive',
        reason: 'step-errored',
        detail: `candidate elapsed sample ${invalidCandidate}ms is not a finite, non-negative time`,
      };
    }

    const baselineSamples = observed.baselineElapsedMsSamples?.length
      ? observed.baselineElapsedMsSamples
      : observed.baselineElapsedMs !== undefined
        ? [observed.baselineElapsedMs]
        : undefined;
    if (!baselineSamples) {
      return {
        outcome: 'inconclusive',
        reason: 'baseline-missing',
        detail: 'no baseline elapsed time was observed; a timing oracle cannot judge a delay against an absent baseline',
      };
    }
    const invalidBaseline = firstInvalidSample(baselineSamples);
    if (invalidBaseline !== undefined) {
      return {
        outcome: 'inconclusive',
        reason: 'step-errored',
        detail: `baseline elapsed sample ${invalidBaseline}ms is not a finite, non-negative time`,
      };
    }

    const thresholdMs = probe.timingThresholdMs ?? this.defaultThresholdMs;
    if (thresholdMs === undefined) {
      return {
        outcome: 'inconclusive',
        reason: 'timing-below-threshold',
        detail: `probe ${probe.id} declares no timing threshold and the oracle has no default threshold`,
      };
    }
    if (!Number.isFinite(thresholdMs) || thresholdMs < 0) {
      return {
        outcome: 'inconclusive',
        reason: 'step-errored',
        detail: `timing threshold ${thresholdMs}ms is not a finite, non-negative time`,
      };
    }

    if (candidateSamples.length < this.minSamples) {
      return {
        outcome: 'inconclusive',
        reason: 'timing-below-threshold',
        detail: `only ${candidateSamples.length} candidate sample(s) supplied; the timing oracle requires at least ${this.minSamples} and judges the median`,
      };
    }

    const baselineMedianMs = medianElapsedMs(baselineSamples);
    const candidateMedianMs = medianElapsedMs(candidateSamples);
    const transcripts = [observed.baseline, observed.candidate].filter(
      (transcript): transcript is Transcript => transcript !== undefined,
    );
    const evidence: DynamicEvidence = {
      oracle: this.kind,
      transcripts,
      transcriptDigest: digest({
        oracle: this.kind,
        probe: { id: probe.id, class: probe.class },
        transcripts,
        parameters: {
          thresholdMs,
          multiplierK: this.multiplierK,
          minSamples: this.minSamples,
          candidateSamplesMs: [...candidateSamples],
          candidateMedianMs,
          baselineSamplesMs: [...baselineSamples],
          baselineMedianMs,
        },
      }),
      replayCommand: replayCommandFor(probe, observed.candidate ?? observed.baseline),
      scopeVerdicts: observed.scopeVerdicts ?? [],
      executedAt: new Date().toISOString(),
    };

    if (candidateMedianMs >= thresholdMs && candidateMedianMs >= this.multiplierK * baselineMedianMs) {
      return { outcome: 'proved', evidence };
    }
    return { outcome: 'not-proved', evidence };
  }
}

export function createTimingOracle(options: TimingOracleOptions = {}): Oracle {
  return new TimingOracle(options);
}

/** The timing oracle with the default multiplier (4) and minimum samples (3). */
export const timingOracle: Oracle = createTimingOracle();
