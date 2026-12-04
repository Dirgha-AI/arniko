/**
 * Public surface of the declarative workflow runner.
 *
 * A workflow is a checked document, a deterministic plan, and a run whose every
 * step carries a named outcome. `parseWorkflow` and `loadWorkflow` produce the
 * document; `planWorkflow` and `dryRunWorkflow` say what would run;
 * `runWorkflow` runs it through the handlers the caller registers.
 *
 * No function here starts a process, reads a shell, or accepts a command from
 * the document. The allowlist is `STEP_TYPES`, and a step type outside it never
 * reaches a handler.
 */

export {
  DEFAULT_MAX_STEPS,
  MAX_STEPS,
  RESERVED_FIELDS,
  STEP_TYPES,
  WORKFLOW_VERSION,
} from './types.js';
export type {
  DryRunReport,
  DryRunStep,
  HandlerRegistration,
  PlannedStep,
  ScanStep,
  ScanStepArguments,
  StepHandler,
  StepHandlers,
  StepOutcome,
  StepRequest,
  StepResult,
  StepType,
  VerifyFinding,
  VerifyStep,
  VerifyStepArguments,
  WorkflowCheck,
  WorkflowDocument,
  WorkflowIssue,
  WorkflowIssueCode,
  WorkflowPlan,
  WorkflowRunReport,
  WorkflowStep,
} from './types.js';
export { MAX_WORKFLOW_BYTES, loadWorkflow, parseWorkflow } from './parse.js';
export { checkWorkflow, unsafePathReason } from './validate.js';
export { WorkflowPlanError, planWorkflow, plannedOrder } from './plan.js';
export { dryRunWorkflow, renderDryRun } from './dryrun.js';
export type { DryRunOptions } from './dryrun.js';
export { runWorkflow } from './run.js';
export type { RunOptions } from './run.js';
