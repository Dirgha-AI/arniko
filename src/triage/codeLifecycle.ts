import type { ContractFinding } from '../contract/types.js';

export const CODE_LIFECYCLES = ['production', 'pre_production', 'unknown'] as const;
export type CodeLifecycle = (typeof CODE_LIFECYCLES)[number];

/** Only known lifecycles can be selected. Unknown always remains an exclusion. */
export const CODE_LIFECYCLE_SELECTIONS = ['production', 'pre_production'] as const;
export type CodeLifecycleSelection = (typeof CODE_LIFECYCLE_SELECTIONS)[number];

export interface CodeLifecycleTargetContext {
  kind: 'branch';
  ref: string;
  primary: boolean;
}

/**
 * Workflow evidence supplied by the caller, not inferred from finding content.
 * Branch production requires `primary: true`; change-request kind takes priority.
 */
export interface CodeLifecycleRefContext {
  kind: 'branch' | 'change_request' | 'tag' | 'commit' | 'other';
  ref: string;
  primary?: boolean;
  target?: CodeLifecycleTargetContext | null;
}

export interface CodeLifecycleRunContext {
  ref: CodeLifecycleRefContext | null;
}

export interface CodeLifecycleAssessment {
  lifecycle: CodeLifecycle;
  reason: string;
}

export interface CodeLifecycleExclusion<T extends ContractFinding = ContractFinding> {
  finding: T;
  lifecycle: CodeLifecycle;
  reason: string;
}

export interface CodeLifecycleFilterResult<T extends ContractFinding = ContractFinding> {
  assessment: CodeLifecycleAssessment;
  findings: T[];
  excluded: Array<CodeLifecycleExclusion<T>>;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function assessment(lifecycle: CodeLifecycle, reason: string): CodeLifecycleAssessment {
  return { lifecycle, reason };
}

function unknown(reason: string): CodeLifecycleAssessment {
  return assessment('unknown', reason);
}

function hasRefName(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0;
}

function changeRequestTargetReason(ref: Record<string, unknown>): string | null {
  if (!('target' in ref) || ref.target === null || ref.target === undefined) return null;
  const target = ref.target;
  if (!isRecord(target)) return 'invalid_change_request_target';
  if (target.kind !== undefined && target.kind !== 'branch') {
    return 'conflicting_change_request_target';
  }
  if (
    target.kind !== 'branch' ||
    !hasRefName(target.ref) ||
    typeof target.primary !== 'boolean'
  ) {
    return 'invalid_change_request_target';
  }
  return null;
}

/**
 * Classify the run's workflow scope without assigning a default to absent data.
 *
 * This deliberately reads no branch-name convention. A non-primary branch is
 * unknown, not pre-production; only a change request earns that lifecycle.
 */
export function classifyCodeLifecycle(
  context: CodeLifecycleRunContext | null | undefined,
): CodeLifecycleAssessment {
  if (context === null || context === undefined) return unknown('missing_run_context');
  if (!isRecord(context)) return unknown('invalid_run_context');
  if (!('ref' in context) || context.ref === null || context.ref === undefined) {
    return unknown('missing_ref');
  }

  const ref: Record<string, unknown> | CodeLifecycleRefContext = context.ref;
  if (!isRecord(ref)) return unknown('invalid_ref_context');
  if (typeof ref.kind !== 'string') return unknown('invalid_ref_context');
  if (!hasRefName(ref.ref)) return unknown('invalid_ref_name');
  if ('primary' in ref && ref.primary !== undefined && typeof ref.primary !== 'boolean') {
    return unknown('invalid_primary_flag');
  }

  if (ref.kind === 'change_request') {
    const targetReason = changeRequestTargetReason(ref);
    if (targetReason !== null) return unknown(targetReason);
    return assessment('pre_production', 'change_request');
  }

  if (ref.kind === 'branch') {
    if (ref.target !== undefined) return unknown('conflicting_ref_scope');
    if (ref.primary === undefined) return unknown('missing_primary_flag');
    return ref.primary === true
      ? assessment('production', 'explicit_primary_branch')
      : unknown('non_primary_branch');
  }

  return unknown('unsupported_ref_kind');
}

/**
 * Project one run's findings into an exact lifecycle selection.
 *
 * Non-array, unsupported and sparse selections throw before context or finding reads.
 * Valid empty findings still return the assessed workflow context.
 *
 * Both accepted and excluded entries retain the original ContractFinding object.
 * In particular, this is not a finding-state transition or a suppression pass.
 */
export function filterCodeLifecycleFindings<T extends ContractFinding>(
  findings: readonly T[],
  context: CodeLifecycleRunContext | null | undefined,
  selected: readonly CodeLifecycleSelection[],
): CodeLifecycleFilterResult<T> {
  if (!Array.isArray(selected)) {
    throw new TypeError('selected must be an array of production and/or pre_production');
  }
  for (const value of selected) {
    if (!CODE_LIFECYCLE_SELECTIONS.includes(value)) {
      throw new TypeError('selected must be an array of production and/or pre_production');
    }
  }
  const assessed = classifyCodeLifecycle(context);
  const requested = new Set<CodeLifecycleSelection>(selected);
  const kept: T[] = [];
  const excluded: Array<CodeLifecycleExclusion<T>> = [];

  for (const finding of findings) {
    const matches = assessed.lifecycle !== 'unknown' && requested.has(assessed.lifecycle);
    if (matches) {
      kept.push(finding);
      continue;
    }
    const reason = assessed.lifecycle === 'unknown'
      ? assessed.reason
      : 'lifecycle_not_selected';
    excluded.push({ finding, lifecycle: assessed.lifecycle, reason });
  }

  return { assessment: assessed, findings: kept, excluded };
}
