/**
 * Turning a checked workflow into the order a run would take.
 *
 * The order is a topological sort with one tie-break: when several steps are
 * ready at once, the one declared first goes first. That makes the plan a
 * function of the document alone - no map iteration order, no locale compare,
 * no completion timing - so two readers of one file plan the same run.
 *
 * A cycle cannot reach this module through `checkWorkflow`, which refuses one.
 * The guard here is for a caller that built a document some other way: the
 * planner refuses rather than looping, and says which cycle it found.
 */

import { STEP_TYPES, type PlannedStep, type WorkflowDocument, type WorkflowPlan, type WorkflowStep } from './types.js';

export class WorkflowPlanError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'WorkflowPlanError';
  }
}

/** Ready steps in declaration order, or a refusal naming the cycle. */
export function plannedOrder(steps: WorkflowStep[]): WorkflowStep[] {
  const satisfied = new Set<string>();
  const pending = steps.slice();
  const ordered: WorkflowStep[] = [];

  while (pending.length > 0) {
    const at = pending.findIndex((step) => step.needs.every((dependency) => satisfied.has(dependency)));
    if (at === -1) {
      const blocked = pending.map((step) => step.id).join(', ');
      throw new WorkflowPlanError(`the steps ${blocked} cannot be ordered: their needs form a cycle`);
    }
    const step = pending[at];
    if (step === undefined) throw new WorkflowPlanError('a ready step disappeared from the plan');
    pending.splice(at, 1);
    ordered.push(step);
    satisfied.add(step.id);
  }

  return ordered;
}

/**
 * The run order, the allowlist and the limits, as one document.
 *
 * Nothing here executes. `runWorkflow` calls this and then hands each step to
 * its handler; `dryRunWorkflow` calls this and stops.
 */
export function planWorkflow(document: WorkflowDocument): WorkflowPlan {
  const indexOf = new Map<string, number>();
  for (let i = 0; i < document.steps.length; i += 1) {
    const step = document.steps[i];
    if (step !== undefined) indexOf.set(step.id, i);
  }

  const steps: PlannedStep[] = plannedOrder(document.steps).map((step) => ({
    index: indexOf.get(step.id) ?? -1,
    id: step.id,
    type: step.type,
    needs: [...step.needs],
    with: step.with,
  }));

  return {
    workflowId: document.id,
    version: document.version,
    allowlist: [...STEP_TYPES],
    limits: { maxSteps: document.maxSteps, steps: document.steps.length },
    steps,
  };
}
