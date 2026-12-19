/**
 * The engagement runner: plan -> lifecycle -> scope -> oracle -> evidence.
 *
 * A plan is data and the runner is the deterministic runtime that executes it:
 * it creates an engagement only under a mandate that verifies, drives the
 * lifecycle through authorise/start, runs each plan step's probe through the
 * oracle runner (which enforces scope before any collector is touched), records
 * the step outcome on the engagement after the step finishes, persists the
 * engagement atomically, and finishes it `complete` only when every planned
 * step has an outcome.
 *
 * Budgets stop, they do not warn. The lifecycle's `recordStep` stops an
 * engagement when a step's usage crosses a ceiling; the runner also checks the
 * duration budget before starting a step and never continues a stopped
 * engagement. A stopped or interrupted engagement finishes `partial`, never
 * `complete`, and `unfinished` names the steps and reasons.
 *
 * There is no model call anywhere in this module. The same plan and the same
 * stubbed oracle answers produce the same records and evidence digests.
 */

import {
  authorise,
  budgetBreach,
  createEngagement,
  finish,
  nextStep,
  recordStep,
  resume as resumeLifecycle,
  start,
  stop,
} from './lifecycle.js';
import type {
  EngagementPlan,
  EngagementRunResult,
  EngagementRunner,
  PlanStep,
  RunEngagementOptions,
  StepRecord,
} from './plan.js';
import { readEngagement, writeEngagement } from './store.js';
import type { Budget, Engagement, StepOutcome } from './types.js';
import type {
  DifferentialCollector,
  HttpCollector,
  OracleRunResult,
  OracleRunnerOptions,
  TimingSampler,
} from '../oracle/observation.js';
import { runProbe } from '../oracle/runner.js';
import type { AttackProbe, DynamicEvidence, OracleResult } from '../oracle/types.js';
import { verifyMandate, type PublicKeyResolver } from '../scope/mandate.js';
import type { MandateVerification } from '../scope/types.js';

/**
 * Optional key lookup for mandate verification.
 *
 * The frozen `RunEngagementOptions` contract carries no key resolver, so the
 * runner reads an optional `resolveKey` when a caller supplies one and falls
 * back to `verifyMandate`'s fail-closed resolver otherwise. A mandate that does
 * not verify therefore still reaches `createEngagement` as an invalid
 * verification and creation refuses; this is never a bypass.
 */
interface MandateKeyOption {
  readonly resolveKey?: PublicKeyResolver;
}

/** Defaults for ceilings the caller did not name. `maxSteps` covers the plan. */
function resolveBudget(requested: Partial<Budget> | undefined, plan: EngagementPlan): Budget {
  return {
    maxDurationMs: requested?.maxDurationMs ?? 300_000,
    maxSteps: requested?.maxSteps ?? Math.max(1, plan.steps.length),
    maxRequests: requested?.maxRequests ?? 10_000,
    maxSpendMinor: requested?.maxSpendMinor ?? Number.MAX_SAFE_INTEGER,
    currency: requested?.currency ?? 'USD',
  };
}

function verifyForRun(plan: EngagementPlan, options: RunEngagementOptions): MandateVerification {
  const resolveKey = (options as RunEngagementOptions & MandateKeyOption).resolveKey;
  return verifyMandate(plan.mandate, resolveKey ? { resolveKey } : undefined);
}

function nowDate(options: RunEngagementOptions): Date {
  return options.now ? options.now() : new Date();
}

function clockOption(options: RunEngagementOptions): { readonly now?: Date } {
  return options.now ? { now: options.now() } : {};
}

interface CountedCollectors {
  readonly collector: HttpCollector;
  readonly differential?: DifferentialCollector;
  readonly timing?: TimingSampler;
  readonly total: () => number;
}

/**
 * Wrap the injected collectors so every request a step issues is counted for
 * the `maxRequests` budget. Counting happens before the delegate is touched:
 * an attempted request that fails still consumed budget.
 */
function countedCollectors(options: RunEngagementOptions): CountedCollectors {
  let requests = 0;
  const collector: HttpCollector = {
    async send(request, collectorOptions) {
      requests += 1;
      return options.collector.send(request, collectorOptions);
    },
  };

  let differential: DifferentialCollector | undefined;
  if (options.differential) {
    const inner = options.differential;
    differential = {
      async compare(baseline, candidate, collectorOptions) {
        requests += 2;
        return inner.compare(baseline, candidate, collectorOptions);
      },
    };
  }

  let timing: TimingSampler | undefined;
  if (options.timing) {
    const inner = options.timing;
    timing = {
      async sample(request, count, collectorOptions) {
        requests += count;
        return inner.sample(request, count, collectorOptions);
      },
    };
  }

  return {
    collector,
    ...(differential !== undefined ? { differential } : {}),
    ...(timing !== undefined ? { timing } : {}),
    total: () => requests,
  };
}

function oracleOptionsFor(
  plan: EngagementPlan,
  options: RunEngagementOptions,
  counted: CountedCollectors,
): OracleRunnerOptions {
  return {
    mandate: plan.mandate,
    inScope: options.inScope,
    collector: counted.collector,
    ...(counted.differential !== undefined ? { differential: counted.differential } : {}),
    ...(counted.timing !== undefined ? { timing: counted.timing } : {}),
    ...(options.oob !== undefined ? { oob: options.oob } : {}),
    ...(options.sink !== undefined ? { sink: options.sink } : {}),
    ...(options.canaryValues !== undefined ? { canaryValues: options.canaryValues } : {}),
    ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
    ...(options.maxBodyBytes !== undefined ? { maxBodyBytes: options.maxBodyBytes } : {}),
    ...(options.now !== undefined ? { now: options.now } : {}),
    ...(options.fetchImpl !== undefined ? { fetchImpl: options.fetchImpl } : {}),
  };
}

/** Map an oracle's answer onto the lifecycle's step outcome vocabulary. */
function stepOutcomeFor(probe: AttackProbe, result: OracleResult): StepOutcome {
  if (result.outcome === 'proved') {
    return { kind: 'proved', findingId: probe.id };
  }
  if (result.outcome === 'not-proved') {
    return { kind: 'not-proved', findingId: probe.id };
  }
  switch (result.reason) {
    case 'request-blocked-by-scope':
      return { kind: 'blocked', reason: result.detail };
    case 'step-errored':
    case 'step-timed-out':
      return { kind: 'errored', reason: result.detail };
    default:
      return { kind: 'inconclusive', reason: `${result.reason}: ${result.detail}` };
  }
}

function stepById(plan: EngagementPlan, id: string): PlanStep {
  const step = plan.steps.find((candidate) => candidate.id === id);
  if (!step) {
    throw new Error(`plan ${plan.id} has no step ${JSON.stringify(id)} for the stored engagement`);
  }
  return step;
}

async function executeSteps(
  plan: EngagementPlan,
  initial: Engagement,
  options: RunEngagementOptions,
): Promise<EngagementRunResult> {
  let engagement = initial;
  const records: StepRecord[] = [];
  const counted = countedCollectors(options);
  const oracleOptions = oracleOptionsFor(plan, options, counted);

  while (engagement.state === 'running') {
    const next = nextStep(engagement);
    if (!next) break;

    // Duration and request ceilings are checked before a step starts; a step
    // never begins once the engagement is over budget.
    const breach = budgetBreach(engagement, { now: nowDate(options) });
    if (breach) {
      engagement = stop(engagement, breach.reason);
      writeEngagement(options.storeDir, engagement);
      break;
    }

    const planStep = stepById(plan, next.id);
    const requestsBefore = counted.total();
    const startedAt = nowDate(options).toISOString();

    let result: OracleResult;
    let evidence: DynamicEvidence | null;
    let outcome: StepOutcome;
    try {
      const probe = planStep.probe;
      const run: OracleRunResult = await runProbe(probe, oracleOptions);
      result = run.result;
      evidence = run.evidence;
      outcome = stepOutcomeFor(probe, result);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      result = { outcome: 'inconclusive', reason: 'step-errored', detail: message };
      evidence = null;
      outcome = { kind: 'errored', reason: message };
    }

    const requests = counted.total() - requestsBefore;
    engagement = recordStep(engagement, {
      stepId: planStep.id,
      outcome,
      requests,
      startedAt,
      ...(options.now !== undefined ? { now: options.now() } : {}),
    });
    records.push({ stepId: planStep.id, class: planStep.class, result, evidence });
    writeEngagement(options.storeDir, engagement);
  }

  const finished = finish(engagement, clockOption(options));
  writeEngagement(options.storeDir, finished);
  return { engagement: finished, records, unfinished: finished.unfinished };
}

/**
 * Run a plan from the start: verify the mandate, create the engagement through
 * the lifecycle, run every step in order, and finish.
 */
async function run(
  plan: EngagementPlan,
  options: RunEngagementOptions,
): Promise<EngagementRunResult> {
  const verification = verifyForRun(plan, options);
  const budget = resolveBudget(options.budget, plan);

  let engagement = createEngagement({
    mandate: plan.mandate,
    verification,
    budget,
    plan: plan.steps.map((step) => ({ id: step.id, class: step.class })),
    ...clockOption(options),
  });
  engagement = authorise(engagement);
  engagement = start(engagement, clockOption(options));
  writeEngagement(options.storeDir, engagement);

  return executeSteps(plan, engagement, options);
}

/**
 * Continue a stored engagement from the last completed step. Completed steps
 * already carry an outcome and are never re-run; only the steps executed by
 * this call appear in `records`, because the stored engagement keeps outcomes
 * and checkpoints, not evidence bytes.
 */
async function resume(
  plan: EngagementPlan,
  engagementId: string,
  options: RunEngagementOptions,
): Promise<EngagementRunResult> {
  const stored = readEngagement(options.storeDir, engagementId);
  if (!stored) {
    throw new Error(`no engagement ${JSON.stringify(engagementId)} stored in ${options.storeDir}`);
  }
  const resumed = resumeLifecycle(stored, clockOption(options));
  writeEngagement(options.storeDir, resumed);
  return executeSteps(plan, resumed, options);
}

/** The runner facade: run a plan, or resume a stored engagement. */
export function createEngagementRunner(): EngagementRunner {
  return { run, resume };
}

/** Run one plan through the default runner facade. */
export async function runEngagement(
  plan: EngagementPlan,
  options: RunEngagementOptions,
): Promise<EngagementRunResult> {
  return createEngagementRunner().run(plan, options);
}

/** Resume one stored engagement through the default runner facade. */
export async function resumeEngagement(
  plan: EngagementPlan,
  engagementId: string,
  options: RunEngagementOptions,
): Promise<EngagementRunResult> {
  return createEngagementRunner().resume(plan, engagementId, options);
}
