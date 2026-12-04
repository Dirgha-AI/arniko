/**
 * The dry run: what would happen, and proof that nothing did.
 *
 * A dry run is the answer an operator can paste into a change review before a
 * workflow touches a repository. It prints the resolved order, each step's
 * arguments, the limits, and whether a handler is registered for each type. It
 * never calls a handler: registration is read from the object's keys.
 *
 * `executed` is always 0. The report says so in a field rather than by omission,
 * so a caller that renders the document cannot mistake a plan for a result.
 */

import { canonicalJsonPretty } from '../contract/canonical.js';
import { planWorkflow } from './plan.js';
import {
  STEP_TYPES,
  type DryRunReport,
  type DryRunStep,
  type StepHandlers,
  type WorkflowDocument,
} from './types.js';

export interface DryRunOptions {
  /**
   * When given, each step is marked `registered` or `missing`. When omitted the
   * registration is `not_checked`, because a dry run must not claim to know
   * something the caller did not tell it.
   */
  handlers?: StepHandlers;
}

/** The plan, with nothing executed. */
export function dryRunWorkflow(document: WorkflowDocument, options: DryRunOptions = {}): DryRunReport {
  const plan = planWorkflow(document);
  const handlers = options.handlers;

  const steps: DryRunStep[] = plan.steps.map((step) => ({
    ...step,
    handler:
      handlers === undefined
        ? 'not_checked'
        : handlers[step.type] === undefined
          ? 'missing'
          : 'registered',
  }));

  return {
    kind: 'dry_run',
    workflowId: plan.workflowId,
    version: plan.version,
    description: document.description ?? null,
    allowlist: [...STEP_TYPES],
    limits: plan.limits,
    steps,
    executed: 0,
  };
}

/**
 * The canonical text of a dry run.
 *
 * Canonical, not `JSON.stringify`, because a dry run is compared between two
 * revisions of a workflow file: key order must not change because a writer
 * inserted a line.
 */
export function renderDryRun(report: DryRunReport): string {
  return canonicalJsonPretty(report);
}
