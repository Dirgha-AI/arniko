/**
 * The engagement: the noun a pentest has and a scan does not.
 *
 * An engagement has a signed mandate, a step log, budgets, and a report. It can
 * be stopped and resumed, and it ends `partial` when a step did not finish - a
 * partial engagement is not a clean one.
 *
 * FROZEN CONTRACT (2026-12-19). Implementations live in `src/engage/*`.
 */

import type { BlastRadius } from '../target/types.js';

export type EngagementState = 'created' | 'authorised' | 'running' | 'stopped' | 'partial' | 'complete' | 'failed';

export type StepOutcome =
  | { readonly kind: 'proved'; readonly findingId: string }
  | { readonly kind: 'not-proved'; readonly findingId: string }
  | { readonly kind: 'inconclusive'; readonly reason: string }
  | { readonly kind: 'skipped'; readonly reason: string }
  | { readonly kind: 'blocked'; readonly reason: string }
  | { readonly kind: 'errored'; readonly reason: string };

export interface Budget {
  /** Wall-clock ceiling for the whole engagement. */
  readonly maxDurationMs: number;
  readonly maxSteps: number;
  readonly maxRequests: number;
  /** Spend ceiling in minor units of the engagement's currency. */
  readonly maxSpendMinor: number;
  readonly currency: string;
}

export interface BudgetUsage {
  readonly startedAt: string;
  readonly elapsedMs: number;
  readonly steps: number;
  readonly requests: number;
  readonly spendMinor: number;
}

export interface EngagementStep {
  readonly id: string;
  readonly index: number;
  readonly class: string;
  readonly startedAt?: string;
  readonly finishedAt?: string;
  readonly outcome?: StepOutcome;
  /** The checkpoint a resume continues from. Written after the step, never before. */
  readonly checkpointAfter?: string;
}

export interface Engagement {
  readonly version: 1;
  readonly id: string;
  readonly mandateId: string;
  readonly mandateDigest: string;
  readonly blastRadius: BlastRadius;
  readonly state: EngagementState;
  readonly budget: Budget;
  readonly usage: BudgetUsage;
  readonly steps: readonly EngagementStep[];
  /** Why the engagement is `partial` or `failed`; empty otherwise. */
  readonly unfinished: readonly { readonly stepId: string; readonly reason: string }[];
  readonly receiptChainId?: string;
}

/** Exit codes are part of the CLI contract and are not free choices. */
export const ENGAGE_EXIT = {
  complete: 0,
  failedOrPartial: 1,
  findingMeetsFailOn: 2,
  cancelled: 130,
} as const;
