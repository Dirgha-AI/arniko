/**
 * Measuring a dedup pass.
 *
 * The corpus metric is `DedupMetrics` from the pass itself: before and after
 * counts, per class and per severity. The false-merge metric needs labels,
 * because "these two were merged" is only right or wrong against an answer
 * somebody wrote down.
 *
 * Method. A labelled pair says whether two findings describe the same
 * underlying issue. A pair that is merged by fingerprint but labelled different
 * is a false merge; a pair that is correlated but labelled different is a false
 * correlation. Each rate is reported over the pairs it applies to (merges,
 * correlations) and over every labelled pair, so neither a tiny denominator nor
 * a large one can hide the number. The acceptance requirement is a rate below
 * 2% on both relations.
 */

import { fingerprintFinding, type FingerprintOptions } from './fingerprint.js';
import type { TriageFinding } from './types.js';

/** One labelled pair: same issue or not, with an optional note for the failure report. */
export interface LabelledPair {
  a: TriageFinding;
  b: TriageFinding;
  same: boolean;
  note?: string;
}

export interface FalseMergeEstimate {
  pairs: number;
  samePairs: number;
  differentPairs: number;
  /** Pairs whose exact-duplicate keys are equal. */
  exactMerges: number;
  falseMerges: number;
  /** `falseMerges / exactMerges`; 0 when nothing merged. */
  falseMergeRate: number;
  /** Pairs that share a correlation key. */
  correlations: number;
  falseCorrelations: number;
  /** `falseCorrelations / correlations`; 0 when nothing correlated. */
  falseCorrelationRate: number;
  /** The requirement both rates are held to. */
  requirement: number;
  meetsRequirement: boolean;
  failures: Array<{ index: number; relation: 'merge' | 'correlation'; note?: string }>;
}

/** Estimates false merges and false correlations from labelled pairs. */
export function estimateFalseMerge(
  pairs: LabelledPair[],
  options: FingerprintOptions & { requirement?: number } = {},
): FalseMergeEstimate {
  const requirement = options.requirement ?? 0.02;
  let exactMerges = 0;
  let falseMerges = 0;
  let correlations = 0;
  let falseCorrelations = 0;
  const failures: FalseMergeEstimate['failures'] = [];

  for (const [index, pair] of pairs.entries()) {
    const left = fingerprintFinding(pair.a, options);
    const right = fingerprintFinding(pair.b, options);
    if (left.key === right.key) {
      exactMerges += 1;
      if (!pair.same) {
        falseMerges += 1;
        failures.push({ index, relation: 'merge', note: pair.note });
      }
    }
    if (left.correlationKey === right.correlationKey) {
      correlations += 1;
      if (!pair.same) {
        falseCorrelations += 1;
        failures.push({ index, relation: 'correlation', note: pair.note });
      }
    }
  }

  const falseMergeRate = exactMerges === 0 ? 0 : falseMerges / exactMerges;
  const falseCorrelationRate = correlations === 0 ? 0 : falseCorrelations / correlations;
  return {
    pairs: pairs.length,
    samePairs: pairs.filter((pair) => pair.same).length,
    differentPairs: pairs.filter((pair) => !pair.same).length,
    exactMerges,
    falseMerges,
    falseMergeRate,
    correlations,
    falseCorrelations,
    falseCorrelationRate,
    requirement,
    meetsRequirement: falseMergeRate < requirement && falseCorrelationRate < requirement,
    failures,
  };
}
