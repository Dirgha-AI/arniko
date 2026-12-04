/**
 * Running a checked workflow.
 *
 * The runner is deliberately small and synchronous in shape: walk the planned
 * order, call the one handler registered for a step's type, record what it
 * answered. It does not spawn a process, read an environment variable, expand a
 * string or look up a command. A workflow file can ask for `scan` or `verify`
 * and nothing else.
 *
 * Every way a step can end is recorded with a named cause. A missing handler is
 * `handler_not_registered`; a dependency that did not complete is
 * `dependency_not_completed`; a handler that throws is `handler_threw`; a
 * handler that returns something other than an outcome is
 * `handler_contract_violation`. A skipped step is never counted as a completed
 * one, and the run report has no "clean" value.
 *
 * Determinism: the report is a function of the document and of what the
 * handlers answered. It carries no timestamps and no durations, and its steps
 * are in plan order, so the same inputs serialise byte for byte.
 */

import { planWorkflow } from './plan.js';
import {
  type StepHandlers,
  type StepOutcome,
  type StepRequest,
  type StepResult,
  type WorkflowDocument,
  type WorkflowRunReport,
} from './types.js';

export interface RunOptions {
  handlers: StepHandlers;
  /** A stricter cap than the document's own. A lower value is never raised. */
  maxSteps?: number;
}

/** A one-line reason, because a report line is not a stack trace. */
function oneLine(text: string, max = 200): string {
  const flat = text.replace(/\s+/g, ' ').trim();
  return flat.length <= max ? flat : `${flat.slice(0, max - 3)}...`;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Why a handler's answer is not an outcome, or null when it is one. */
function contractViolation(value: unknown): string | null {
  if (!isRecord(value)) return 'the handler returned no outcome object';
  const status = value.status;
  if (status !== 'completed' && status !== 'failed' && status !== 'skipped') {
    return `status ${JSON.stringify(status)} is not completed, failed or skipped`;
  }
  if (status !== 'completed' && (typeof value.reason !== 'string' || value.reason.trim() === '')) {
    return `a ${status} step needs a non-empty reason`;
  }
  return null;
}

function resultFor(id: string, type: StepResult['type'], outcome: StepOutcome): StepResult {
  const base = { id, type, status: outcome.status } as StepResult;
  if (outcome.status !== 'completed' && outcome.reason !== undefined) {
    base.reason = outcome.reason;
  }
  if ('output' in outcome) base.output = outcome.output;
  return base;
}

/**
 * Runs every step that can run, and records the rest.
 *
 * A step is only invoked when every dependency completed. A failed or skipped
 * dependency skips its dependants with the cause named, rather than letting a
 * verification run against a scan that did not produce anything.
 */
export async function runWorkflow(document: WorkflowDocument, options: RunOptions): Promise<WorkflowRunReport> {
  const plan = planWorkflow(document);
  const requested = options.maxSteps ?? document.maxSteps;
  if (!Number.isInteger(requested) || requested < 1) {
    throw new Error(`maxSteps must be a positive integer, received ${String(options.maxSteps)}`);
  }
  const limit = Math.min(requested, document.maxSteps);

  const results: StepResult[] = [];
  const byId = new Map<string, StepResult>();
  let executed = 0;

  for (const planned of plan.steps) {
    const step = document.steps[planned.index];
    if (step === undefined) throw new Error(`plan names steps.${planned.index}, which the document does not have`);

    if (executed >= limit) {
      const result = resultFor(step.id, step.type, {
        status: 'skipped',
        reason: 'max_steps_exceeded',
      });
      results.push(result);
      byId.set(step.id, result);
      continue;
    }

    const blocking = step.needs.find((dependency) => byId.get(dependency)?.status !== 'completed');
    if (blocking !== undefined) {
      const result = resultFor(step.id, step.type, {
        status: 'skipped',
        reason: `dependency_not_completed: ${blocking}`,
      });
      results.push(result);
      byId.set(step.id, result);
      continue;
    }

    const handler = options.handlers[step.type];
    if (handler === undefined) {
      const result = resultFor(step.id, step.type, {
        status: 'skipped',
        reason: 'handler_not_registered',
      });
      results.push(result);
      byId.set(step.id, result);
      continue;
    }

    const dependencies: Record<string, StepOutcome> = {};
    for (const dependency of step.needs) {
      const completed = byId.get(dependency);
      if (completed?.status === 'completed') {
        dependencies[dependency] = {
          status: 'completed',
          ...(completed.output === undefined ? {} : { output: completed.output }),
        };
      }
    }

    const request: StepRequest = { workflowId: plan.workflowId, step, dependencies };
    let outcome: unknown;
    executed += 1;
    try {
      outcome = await handler(request);
    } catch (error) {
      const result = resultFor(step.id, step.type, {
        status: 'failed',
        reason: `handler_threw: ${oneLine(error instanceof Error ? error.message : String(error))}`,
      });
      results.push(result);
      byId.set(step.id, result);
      continue;
    }

    const violation = contractViolation(outcome);
    if (violation !== null) {
      const result = resultFor(step.id, step.type, {
        status: 'failed',
        reason: `handler_contract_violation: ${violation}`,
      });
      results.push(result);
      byId.set(step.id, result);
      continue;
    }

    const outcomeRecord = outcome as Record<string, unknown>;
    const valid: StepOutcome = {
      status: outcomeRecord.status as StepOutcome['status'],
      ...(typeof outcomeRecord.reason === 'string' ? { reason: outcomeRecord.reason } : {}),
      ...(outcomeRecord.output === undefined ? {} : { output: outcomeRecord.output }),
    };
    const result = resultFor(step.id, step.type, valid);
    results.push(result);
    byId.set(step.id, result);
  }

  const counts = { completed: 0, failed: 0, skipped: 0 };
  for (const result of results) counts[result.status] += 1;
  const status = counts.failed > 0 ? 'failed' : counts.skipped > 0 ? 'partial' : 'completed';

  return {
    workflowId: plan.workflowId,
    version: plan.version,
    status,
    steps: results,
    counts,
  };
}
