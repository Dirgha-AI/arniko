/**
 * Retest diff: what a second engagement run says about the first one's steps.
 *
 * A retest is a comparison, not a new verdict. `fixed` needs a step that was
 * proved before and is no longer proved after. `still-present` needs proof on
 * both sides. Everything else is `unknown`, including an `inconclusive` arm, a
 * step missing from either run, and a step that was never proved before: a
 * step that never proved has nothing to fix.
 */

import type { StepRecord } from './plan.js';

export type RetestVerdict = 'fixed' | 'still-present' | 'unknown';

export interface RetestDiff {
  readonly stepId: string;
  readonly before: string;
  readonly after: string;
  readonly verdict: RetestVerdict;
}

export interface RetestSummary {
  readonly fixed: number;
  readonly stillPresent: number;
  readonly unknown: number;
}

const MISSING = 'missing';

function outcomeOf(records: readonly StepRecord[], stepId: string): string {
  const record = records.find((candidate) => candidate.stepId === stepId);
  return record ? record.result.outcome : MISSING;
}

function verdictFor(before: string, after: string): RetestVerdict {
  if (before === MISSING || after === MISSING) return 'unknown';
  // Anything with an inconclusive arm is unknown; inconclusive is not a negative.
  if (before === 'inconclusive' || after === 'inconclusive') return 'unknown';
  // A step never proved before has nothing to fix, whatever the retest shows.
  if (before !== 'proved') return 'unknown';
  if (after === 'not-proved') return 'fixed';
  if (after === 'proved') return 'still-present';
  return 'unknown';
}

/** Compare two runs step by step, ordered deterministically by stepId. */
export function diffRetest(
  before: readonly StepRecord[],
  after: readonly StepRecord[],
): RetestDiff[] {
  const ids = new Set<string>();
  for (const record of before) ids.add(record.stepId);
  for (const record of after) ids.add(record.stepId);

  const ordered = [...ids].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return ordered.map((stepId) => {
    const beforeOutcome = outcomeOf(before, stepId);
    const afterOutcome = outcomeOf(after, stepId);
    return {
      stepId,
      before: beforeOutcome,
      after: afterOutcome,
      verdict: verdictFor(beforeOutcome, afterOutcome),
    };
  });
}

export function summariseRetest(diffs: readonly RetestDiff[]): RetestSummary {
  let fixed = 0;
  let stillPresent = 0;
  let unknown = 0;
  for (const diff of diffs) {
    if (diff.verdict === 'fixed') fixed += 1;
    else if (diff.verdict === 'still-present') stillPresent += 1;
    else unknown += 1;
  }
  return { fixed, stillPresent, unknown };
}
