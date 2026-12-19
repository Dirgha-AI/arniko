/**
 * The engagement lifecycle: pure transitions over `Engagement`, no I/O.
 *
 * Persistence is the caller's concern (`store.ts` here; anything else in a
 * deployment). Every function takes an engagement and returns the next one, so
 * the same transitions run in memory, in a test, or against a file a killed
 * process left behind - and a transition either returns a whole new engagement
 * or throws, never a half-updated one.
 *
 * The rules that matter, and where each is enforced:
 *
 * - No mandate, no engagement. `createEngagement` refuses an unverified mandate
 *   and one whose verification carries no digest, because the digest is what a
 *   receipt names. There is no path from "probably authorised" to `created`.
 * - A step is written after it completes, never before. Planned steps sit in
 *   `steps` with no outcome; `recordStep` is the only writer of `outcome`,
 *   `finishedAt` and `checkpointAfter`, and it requires a `running` engagement.
 *   A process killed mid-step therefore leaves a step with no outcome, which is
 *   exactly what a resume re-runs - and nothing it completed.
 * - Resume never re-runs a completed step. Steps record strictly in plan order
 *   (`recordStep` refuses anything but the next incomplete step), a step with
 *   an outcome can never be recorded again, and `nextStep` / `resume` derive
 *   the continuation from the outcomes present, not from the caller's memory.
 * - Budgets stop the engagement; they do not trim it silently. Exceeding
 *   `maxSteps`, `maxRequests`, `maxDurationMs` or `maxSpendMinor` moves the
 *   engagement to `stopped` with the breach named on every unfinished step,
 *   and a stopped engagement records no further steps.
 * - `finish` is `complete` only when every planned step has an outcome.
 *   Otherwise it is `partial` - a partial engagement is not a clean one - and
 *   `unfinished` names each step that has no outcome, with its reason.
 *
 * Clocks are injected (`now` everywhere) so a caller, and a test, can say
 * exactly when a transition happened; elapsed time is derived from
 * `usage.startedAt`, never accumulated by hand.
 */

import { randomUUID } from 'node:crypto';
import type { Mandate, MandateVerification } from '../scope/types.js';
import {
  ENGAGE_EXIT,
  type Budget,
  type BudgetUsage,
  type Engagement,
  type EngagementStep,
  type StepOutcome,
} from './types.js';

/** A step as planned at creation: identity and class, nothing has happened to it yet. */
export interface PlannedStep {
  readonly id: string;
  readonly class: string;
}

export interface CreateEngagementInput {
  /** Defaults to a random UUID. Must name a file under the store's rules if persisted there. */
  readonly id?: string;
  readonly mandate: Mandate;
  /** Must be `valid` and carry the digest; anything else is refused. */
  readonly verification: MandateVerification;
  readonly budget: Budget;
  /** The steps to run, in order. At least one; ids unique. */
  readonly plan: readonly PlannedStep[];
  readonly now?: ClockInput;
}

export interface TransitionOptions {
  readonly now?: ClockInput;
}

export interface RecordStepInput {
  readonly stepId: string;
  readonly outcome: StepOutcome;
  /** Requests this step issued, added to `usage.requests`. */
  readonly requests?: number;
  /** Spend this step incurred, in `budget.currency` minor units, added to `usage.spendMinor`. */
  readonly spendMinor?: number;
  /** The checkpoint a resume continues from. Set on this write, after the step. */
  readonly checkpointAfter?: string;
  readonly startedAt?: string;
  readonly now?: ClockInput;
}

export type ClockInput = string | Date | number;

/** Which budget a breach names. The string is the `Budget` field, so nothing is paraphrased. */
export type BudgetField = 'maxSteps' | 'maxRequests' | 'maxDurationMs' | 'maxSpendMinor';

export interface BudgetBreach {
  readonly field: BudgetField;
  readonly used: number;
  readonly limit: number;
  /** One sentence naming the field and both numbers, fit for `unfinished[].reason`. */
  readonly reason: string;
}

/** A creation refused before any engagement exists: unverified mandate, empty plan, bad budget. */
export class EngagementRefusedError extends Error {
  readonly reason: string;

  constructor(reason: string) {
    super(reason);
    this.name = 'EngagementRefusedError';
    this.reason = reason;
  }
}

/** A transition the engagement's current state does not allow. */
export class EngagementStateError extends Error {
  readonly action: string;
  readonly state: string;

  constructor(action: string, engagement: Engagement, detail: string) {
    super(`${action} refused for engagement ${engagement.id} in state ${engagement.state}: ${detail}`);
    this.name = 'EngagementStateError';
    this.action = action;
    this.state = engagement.state;
  }
}

function toTime(input: ClockInput | undefined): number {
  if (input === undefined) return Date.now();
  if (typeof input === 'number') return input;
  if (input instanceof Date) return input.getTime();
  const parsed = Date.parse(input);
  return Number.isNaN(parsed) ? Date.now() : parsed;
}

function iso(input: ClockInput | undefined): string {
  return new Date(toTime(input)).toISOString();
}

function elapsedSince(startedAt: string, at: number): number {
  const start = Date.parse(startedAt);
  if (Number.isNaN(start)) return 0;
  return Math.max(0, at - start);
}

function completedCount(engagement: Engagement): number {
  return engagement.steps.filter((step) => step.outcome !== undefined).length;
}

/** The first planned step with no outcome - the one a resume runs next. */
export function nextStep(engagement: Engagement): EngagementStep | undefined {
  return engagement.steps.find((step) => step.outcome === undefined);
}

/**
 * The budget this engagement has exceeded, if any, at `now`.
 *
 * `maxSteps` compares against steps with an outcome (steps actually run), the
 * counters against `usage`, and `maxDurationMs` against wall-clock elapsed
 * since `usage.startedAt`. Exceeding is strict - using exactly a ceiling is
 * using it - with one exception: at exactly `maxSteps` with steps still to
 * run, the next step can only exceed it, so the breach is already named.
 */
export function budgetBreach(engagement: Engagement, options: TransitionOptions = {}): BudgetBreach | null {
  const { budget, usage } = engagement;
  const checks: readonly (BudgetBreach | null)[] = [
    stepsBreach(engagement),
    breach('maxRequests', usage.requests, budget.maxRequests),
    breach('maxDurationMs', elapsedSince(usage.startedAt, toTime(options.now)), budget.maxDurationMs),
    breach('maxSpendMinor', usage.spendMinor, budget.maxSpendMinor),
  ];
  return checks.find((candidate) => candidate !== null) ?? null;
}

/**
 * The `maxSteps` breach: over the ceiling, or exactly at it with steps left to
 * run, where the next step could only exceed it. The latter names the numbers
 * that prove it: all of them used, and work remaining.
 */
function stepsBreach(engagement: Engagement): BudgetBreach | null {
  const used = completedCount(engagement);
  const limit = engagement.budget.maxSteps;
  if (used > limit) {
    return { field: 'maxSteps', used, limit, reason: `budget exceeded: maxSteps ${used} > ${limit}` };
  }
  if (used === limit && nextStep(engagement) !== undefined) {
    return {
      field: 'maxSteps',
      used,
      limit,
      reason: `budget exceeded: maxSteps ${used} of ${limit} used and steps remain`,
    };
  }
  return null;
}

/** The breach for one ceiling, or null while `used` is within it (equal is within). */
function breach(field: BudgetField, used: number, limit: number): BudgetBreach | null {
  if (used <= limit) return null;
  return {
    field,
    used,
    limit,
    reason: `budget exceeded: ${field} ${used} > ${limit}`,
  };
}

/** The usage as it stands at `now`, with the elapsed ceiling applied to the clock. */
function usageAt(engagement: Engagement, at: number): BudgetUsage {
  return {
    ...engagement.usage,
    steps: completedCount(engagement),
    elapsedMs: elapsedSince(engagement.usage.startedAt, at),
  };
}

function unfinishedFor(
  engagement: Engagement,
  reasonFor: (step: EngagementStep) => string,
): Engagement['unfinished'] {
  const carried = new Map(engagement.unfinished.map((entry) => [entry.stepId, entry.reason]));
  return engagement.steps
    .filter((step) => step.outcome === undefined)
    .map((step) => ({ stepId: step.id, reason: carried.get(step.id) ?? reasonFor(step) }));
}

/** Stops an engagement for a budget breach, naming the breach on every step that has not run. */
function stoppedForBreach(engagement: Engagement, exceeded: BudgetBreach): Engagement {
  return {
    ...engagement,
    state: 'stopped',
    unfinished: unfinishedFor(engagement, () => exceeded.reason),
  };
}

function assertBudget(budget: Budget): void {
  const fields: readonly (readonly [BudgetField, number])[] = [
    ['maxSteps', budget.maxSteps],
    ['maxRequests', budget.maxRequests],
    ['maxDurationMs', budget.maxDurationMs],
    ['maxSpendMinor', budget.maxSpendMinor],
  ];
  for (const [field, value] of fields) {
    if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) {
      throw new EngagementRefusedError(`budget.${field} is ${String(value)}; a ceiling must be a finite number >= 0`);
    }
  }
  if (budget.maxSteps < 1) {
    throw new EngagementRefusedError(`budget.maxSteps is ${budget.maxSteps}; an engagement that may run no steps is not an engagement`);
  }
  if (typeof budget.currency !== 'string' || budget.currency.trim() === '') {
    throw new EngagementRefusedError('budget.currency is empty; spend is denominated in minor units of a currency');
  }
}

/**
 * Creates an engagement in `created`, or refuses.
 *
 * The mandate must verify: `verification.valid` with a digest. The engagement
 * records the mandate's id and that digest - the digest is what a receipt names,
 * so an engagement carrying a mandate id with no digest could never be tied
 * back to the signed text. The plan is stored as steps with no outcome and no
 * checkpoint; nothing in a fresh engagement claims anything has happened.
 */
export function createEngagement(input: CreateEngagementInput): Engagement {
  const { mandate, verification } = input;
  if (!verification.valid) {
    const failures = verification.failures.length > 0 ? verification.failures.join(', ') : 'no reason given';
    throw new EngagementRefusedError(
      `mandate ${mandate.id} does not verify (${failures}); an engagement is only created under a verified mandate`,
    );
  }
  if (typeof verification.digest !== 'string' || verification.digest.trim() === '') {
    throw new EngagementRefusedError(
      `mandate ${mandate.id} verifies but the verification carries no digest; the engagement must name the mandate by its digest`,
    );
  }
  assertBudget(input.budget);
  if (input.plan.length === 0) {
    throw new EngagementRefusedError('the plan is empty; an engagement with no steps has nothing to complete or to leave partial');
  }
  const seen = new Set<string>();
  for (const step of input.plan) {
    if (step.id.trim() === '' || step.class.trim() === '') {
      throw new EngagementRefusedError(`planned step ${JSON.stringify(step.id)} has no id or no class`);
    }
    if (seen.has(step.id)) {
      throw new EngagementRefusedError(`planned step id ${step.id} appears twice; unfinished reasons name steps by id`);
    }
    seen.add(step.id);
  }

  const at = iso(input.now);
  return {
    version: 1,
    id: input.id ?? randomUUID(),
    mandateId: mandate.id,
    mandateDigest: verification.digest,
    blastRadius: mandate.blastRadius,
    state: 'created',
    budget: { ...input.budget },
    usage: { startedAt: at, elapsedMs: 0, steps: 0, requests: 0, spendMinor: 0 },
    steps: input.plan.map((step, index) => ({ id: step.id, index, class: step.class })),
    unfinished: [],
  };
}

/** `created -> authorised`. Authorisation is a decision about this engagement, recorded by moving it. */
export function authorise(engagement: Engagement): Engagement {
  if (engagement.state !== 'created') {
    throw new EngagementStateError('authorise', engagement, 'only a created engagement can be authorised');
  }
  return { ...engagement, state: 'authorised', unfinished: [] };
}

/**
 * `authorised -> running`.
 *
 * The duration budget's clock starts here, not at creation: time spent waiting
 * for authorisation is not time the engagement was allowed to run. A first
 * start only - `resume` keeps the original `startedAt`, because the ceiling is
 * for the whole engagement.
 */
export function start(engagement: Engagement, options: TransitionOptions = {}): Engagement {
  if (engagement.state !== 'authorised') {
    throw new EngagementStateError('start', engagement, 'only an authorised engagement can be started');
  }
  const at = toTime(options.now);
  return {
    ...engagement,
    state: 'running',
    unfinished: [],
    usage: { ...usageAt(engagement, at), startedAt: new Date(at).toISOString(), elapsedMs: 0 },
  };
}

/**
 * Records a completed step: its outcome, its finish time, and the checkpoint a
 * resume continues from - all written now, after the step ran, and nowhere else.
 *
 * Only the next incomplete step may be recorded, in plan order, and only while
 * `running`. Re-recording a completed step is refused rather than overwritten:
 * its outcome is the record, and a resume that re-ran it would spend the budget
 * twice on one fact. Usage deltas are added first and the budgets checked
 * second; a breach stops the engagement with the breach named on each step that
 * has not run, so the step that spent the money is recorded truthfully and no
 * further step is silently continued.
 */
export function recordStep(engagement: Engagement, input: RecordStepInput): Engagement {
  if (engagement.state !== 'running') {
    throw new EngagementStateError('recordStep', engagement, 'steps are recorded only while running');
  }
  const step = engagement.steps.find((candidate) => candidate.id === input.stepId);
  if (!step) {
    throw new EngagementStateError('recordStep', engagement, `no planned step ${input.stepId}`);
  }
  if (step.outcome !== undefined) {
    throw new EngagementStateError('recordStep', engagement, `step ${step.id} already has an outcome and is never re-run`);
  }
  const next = nextStep(engagement);
  if (!next || next.id !== step.id) {
    throw new EngagementStateError(
      'recordStep',
      engagement,
      `step ${step.id} is not next; ${next?.id ?? '(none)'} is the first step with no outcome`,
    );
  }
  const requests = input.requests ?? 0;
  const spendMinor = input.spendMinor ?? 0;
  if (!Number.isFinite(requests) || requests < 0 || !Number.isFinite(spendMinor) || spendMinor < 0) {
    throw new EngagementRefusedError(
      `step ${step.id} reports requests ${String(input.requests)} and spendMinor ${String(input.spendMinor)}; both must be finite numbers >= 0`,
    );
  }

  const at = toTime(input.now);
  const finishedAt = new Date(at).toISOString();
  const recorded: Engagement = {
    ...engagement,
    steps: engagement.steps.map((candidate) =>
      candidate.id === step.id
        ? {
            ...candidate,
            ...(input.startedAt !== undefined ? { startedAt: input.startedAt } : {}),
            finishedAt,
            outcome: input.outcome,
            checkpointAfter: input.checkpointAfter ?? `${engagement.id}:${step.id}:after-step-${step.index}`,
          }
        : candidate,
    ),
    usage: {
      ...usageAt(engagement, at),
      steps: completedCount(engagement) + 1,
      requests: engagement.usage.requests + requests,
      spendMinor: engagement.usage.spendMinor + spendMinor,
    },
  };

  const exceeded = budgetBreach(recorded, { now: at });
  return exceeded === null ? recorded : stoppedForBreach(recorded, exceeded);
}

/**
 * Stops a `created`, `authorised` or `running` engagement, naming the reason on
 * every step that has not run. The steps keep their (absent) outcomes: a stopped
 * engagement is resumable, and `resume` continues from the last completed step.
 */
export function stop(engagement: Engagement, reason: string): Engagement {
  if (engagement.state !== 'created' && engagement.state !== 'authorised' && engagement.state !== 'running') {
    throw new EngagementStateError('stop', engagement, 'a stopped, partial, complete or failed engagement cannot be stopped again');
  }
  const why = reason.trim() === '' ? 'stopped' : reason;
  return {
    ...engagement,
    state: 'stopped',
    unfinished: unfinishedFor(engagement, () => why),
  };
}

/**
 * `stopped | running -> running`, continuing from the last completed step.
 *
 * `running` is accepted because that is the state a killed process leaves on
 * disk: the engagement was running when the process died, possibly mid-step.
 * The step in flight has no outcome, so `nextStep` names it again and nothing
 * completed is re-run. The duration ceiling is whole-engagement, so `startedAt`
 * is kept; if the wall clock has already spent it, the engagement stops with
 * the breach named instead of resuming.
 */
export function resume(engagement: Engagement, options: TransitionOptions = {}): Engagement {
  if (engagement.state !== 'stopped' && engagement.state !== 'running') {
    throw new EngagementStateError('resume', engagement, 'only a stopped or interrupted (running) engagement can resume');
  }
  const at = toTime(options.now);
  const resumed: Engagement = {
    ...engagement,
    state: 'running',
    unfinished: [],
    usage: usageAt(engagement, at),
  };
  const exceeded = budgetBreach(resumed, { now: at });
  return exceeded === null ? resumed : stoppedForBreach(resumed, exceeded);
}

/**
 * Ends the engagement. `complete` only when every planned step has an outcome;
 * otherwise `partial`, with `unfinished` naming each step that has none and why.
 *
 * Reasons already carried - from a stop or a budget breach - are kept verbatim;
 * a step nobody has explained yet gets `no outcome recorded`. Finishing an
 * already-terminal engagement is refused: `complete` and `partial` are verdicts,
 * and a verdict is not rewritten by calling finish again.
 */
export function finish(engagement: Engagement, options: TransitionOptions = {}): Engagement {
  if (engagement.state === 'complete' || engagement.state === 'partial' || engagement.state === 'failed') {
    throw new EngagementStateError('finish', engagement, 'the engagement has already been finished');
  }
  const at = toTime(options.now);
  const usage = usageAt(engagement, at);
  if (nextStep(engagement) === undefined && engagement.steps.length > 0) {
    return { ...engagement, state: 'complete', unfinished: [], usage };
  }
  return {
    ...engagement,
    state: 'partial',
    usage,
    unfinished: unfinishedFor(
      engagement,
      (step) => `step ${step.id} (${step.class}) has no outcome recorded`,
    ),
  };
}

/**
 * The CLI exit code for a finished engagement. Exactly the four `ENGAGE_EXIT`
 * values, by precedence:
 *
 * 1. `stopped` (cancelled) -> 130, whatever was proved before the stop.
 * 2. A finding meeting the fail-on severity -> 2, on a complete or a partial
 *    engagement alike: the policy gate failed, and that is the signal a caller
 *    acts on, distinct from "the run did not finish".
 * 3. `complete` -> 0.
 * 4. Everything else (`partial`, `failed`, and an engagement that never ran) -> 1.
 */
export function exitCodeFor(
  engagement: Engagement,
  failOnSeverityHit: boolean,
): (typeof ENGAGE_EXIT)[keyof typeof ENGAGE_EXIT] {
  if (engagement.state === 'stopped') return ENGAGE_EXIT.cancelled;
  if (failOnSeverityHit) return ENGAGE_EXIT.findingMeetsFailOn;
  if (engagement.state === 'complete') return ENGAGE_EXIT.complete;
  return ENGAGE_EXIT.failedOrPartial;
}
