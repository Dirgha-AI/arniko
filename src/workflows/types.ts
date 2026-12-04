/**
 * The vocabulary of a declarative workflow.
 *
 * A workflow is a file: a version, an id, and an ordered list of steps. A step
 * names a focused operation Arniko already knows how to do - a scan, a
 * verification - and the arguments that operation takes. A workflow is data,
 * never code: there is no command string, no shell, no expression language and
 * no plugin loading. The allowlist below is the complete set of operations a
 * file can ask for.
 *
 * The states a step can end in are the same three a scanner has: `completed`,
 * `failed`, `skipped`. `skipped` always carries a named cause, because a step
 * that did not run is not a step that found nothing. There is deliberately no
 * `clean` value and no empty success.
 */

/** The only workflow document version this reader understands. */
export const WORKFLOW_VERSION = 1;

/** The step cap when a document names none, and the ceiling nothing may exceed. */
export const DEFAULT_MAX_STEPS = 24;
export const MAX_STEPS = 32;

/**
 * The complete allowlist of step types.
 *
 * Adding one is a product change: it needs a handler, its own argument schema,
 * its own refusal tests, and a decision record if it can run anything the
 * previous set could not.
 */
export const STEP_TYPES = ['scan', 'verify'] as const;
export type StepType = (typeof STEP_TYPES)[number];

/**
 * Fields that name an operation, which a workflow may never carry.
 *
 * Unknown fields are refused anyway; this list is checked first so the refusal
 * says why. A customer reading `command` in a workflow file should learn that
 * the format does not have that concept, rather than that a key was misspelt.
 */
export const RESERVED_FIELDS = [
  'command',
  'shell',
  'exec',
  'script',
  'env',
  'hooks',
  'sudo',
] as const;

/** Arguments a `scan` step accepts. Mirrors the orchestrator's scan target. */
export interface ScanStepArguments {
  /** Directory or file to scan, relative to the run's working root. */
  target: string;
  /** Scanner ids to run. The scanner registry decides which exist. */
  tools?: string[];
}

/** One finding, in the shape `src/verify` already accepts. */
export interface VerifyFinding {
  file: string;
  line: number;
  cwe?: string;
  rule?: string | null;
  scanner?: string;
  title?: string;
  symbol?: string;
  id?: string;
}

/** Arguments a `verify` step accepts. Mirrors `VerificationRequest`. */
export interface VerifyStepArguments {
  finding: VerifyFinding;
  projectRoot?: string;
  timeoutMs?: number;
  memoryMb?: number;
}

interface StepBase {
  id: string;
  needs: string[];
}

export interface ScanStep extends StepBase {
  type: 'scan';
  with: ScanStepArguments;
}

export interface VerifyStep extends StepBase {
  type: 'verify';
  with: VerifyStepArguments;
}

export type WorkflowStep = ScanStep | VerifyStep;

/** A document that has passed every structural check. Never built by hand. */
export interface WorkflowDocument {
  version: typeof WORKFLOW_VERSION;
  id: string;
  description?: string;
  maxSteps: number;
  steps: WorkflowStep[];
}

/**
 * The finite list of reasons a workflow can be refused.
 *
 * A reader can branch on these, which is why the list is closed rather than a
 * free-text message with a code bolted on.
 */
export type WorkflowIssueCode =
  | 'unreadable'
  | 'unsupported_format'
  | 'invalid_document'
  | 'reserved_field'
  | 'unsupported_step_type'
  | 'duplicate_step_id'
  | 'unknown_dependency'
  | 'cycle'
  | 'unsafe_path'
  | 'too_many_steps';

export interface WorkflowIssue {
  code: WorkflowIssueCode;
  /** Where in the document, such as `steps.2.needs`, or `<document>`. */
  path: string;
  message: string;
}

export type WorkflowCheck =
  | { ok: true; document: WorkflowDocument }
  | { ok: false; issues: WorkflowIssue[] };

/** One step in the order a run would take. */
export interface PlannedStep {
  /** Declaration index in the document, kept so output order is explainable. */
  index: number;
  id: string;
  type: StepType;
  needs: string[];
  with: unknown;
}

export interface WorkflowPlan {
  workflowId: string;
  version: typeof WORKFLOW_VERSION;
  allowlist: StepType[];
  limits: { maxSteps: number; steps: number };
  steps: PlannedStep[];
}

/**
 * What a handler reports. `output` is opaque to the runner: only the handler
 * knows what a scan or a proof produced.
 */
export interface StepOutcome {
  status: 'completed' | 'failed' | 'skipped';
  /** Required for `failed` and `skipped`; the named cause. */
  reason?: string;
  output?: unknown;
}

export interface StepRequest {
  workflowId: string;
  step: WorkflowStep;
  /** Outcomes of the completed steps this step declared in `needs`. */
  dependencies: Readonly<Record<string, StepOutcome>>;
}

export type StepHandler = (request: StepRequest) => Promise<StepOutcome>;

/** The registered handlers. A missing key is a skip, never a success. */
export interface StepHandlers {
  scan?: StepHandler;
  verify?: StepHandler;
}

export interface StepResult {
  id: string;
  type: StepType;
  status: StepOutcome['status'];
  /** The named cause for a skip, or the failure reason. Absent on completed. */
  reason?: string;
  output?: unknown;
}

/**
 * The result of a run. `partial` means at least one step did not complete and
 * none failed; `failed` means at least one did. There is no "clean" value.
 */
export interface WorkflowRunReport {
  workflowId: string;
  version: typeof WORKFLOW_VERSION;
  status: 'completed' | 'failed' | 'partial';
  steps: StepResult[];
  counts: { completed: number; failed: number; skipped: number };
}

export type HandlerRegistration = 'registered' | 'missing' | 'not_checked';

export interface DryRunStep extends PlannedStep {
  handler: HandlerRegistration;
}

/** What a dry run says it would do, and that it did nothing. */
export interface DryRunReport {
  kind: 'dry_run';
  workflowId: string;
  version: typeof WORKFLOW_VERSION;
  description: string | null;
  allowlist: StepType[];
  limits: { maxSteps: number; steps: number };
  steps: DryRunStep[];
  /** Always 0. A dry run that executed anything would not be a dry run. */
  executed: 0;
}
