/**
 * Checking a workflow document before anything runs.
 *
 * The checks are ordered so a reader learns the earliest useful thing first:
 * the document's own shape, then each step's shape and arguments, then the
 * graph the `needs` edges make. Every problem is collected rather than thrown,
 * so a file with three faults reports three lines instead of the first.
 *
 * Two rules carry the security story. A field that names an operation
 * (`command`, `shell`, `script`, and the rest of `RESERVED_FIELDS`) is refused
 * by name, and an unknown field is refused rather than ignored. A path argument
 * must be relative, POSIX, and confined to the run's root; `..`, a drive letter
 * and an absolute path are all refused before a handler sees them.
 *
 * The checks are pure: no file is read, no process is started and no handler is
 * called. This module decides whether a document may be planned.
 */

import { z } from 'zod';
import {
  DEFAULT_MAX_STEPS,
  MAX_STEPS,
  RESERVED_FIELDS,
  STEP_TYPES,
  WORKFLOW_VERSION,
  type ScanStepArguments,
  type VerifyFinding,
  type VerifyStepArguments,
  type WorkflowCheck,
  type WorkflowDocument,
  type WorkflowIssue,
  type WorkflowIssueCode,
  type WorkflowStep,
} from './types.js';

const ID = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const CWE = /^CWE-[0-9]{1,5}$/;
const TOOL = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const DOCUMENT_FIELDS = ['version', 'id', 'description', 'maxSteps', 'steps'] as const;
const STEP_FIELDS = ['id', 'type', 'needs', 'with'] as const;
const SCAN_FIELDS = ['target', 'tools'] as const;
const VERIFY_FIELDS = ['finding', 'projectRoot', 'timeoutMs', 'memoryMb'] as const;
const FINDING_FIELDS = ['file', 'line', 'cwe', 'rule', 'scanner', 'title', 'symbol', 'id'] as const;
const RESERVED = new Set<string>(RESERVED_FIELDS);
const ALLOWLIST: string[] = STEP_TYPES.map((type) => type as string);

const FindingSchema = z.object({
  file: z.string().min(1),
  line: z.number().int().min(1),
  cwe: z.string().regex(CWE).optional(),
  rule: z.string().nullable().optional(),
  scanner: z.string().min(1).optional(),
  title: z.string().min(1).optional(),
  symbol: z.string().min(1).optional(),
  id: z.string().min(1).optional(),
});

const ScanArgumentsSchema = z.object({
  target: z.string().min(1),
  tools: z.array(z.string().regex(TOOL)).min(1).optional(),
});

const VerifyArgumentsSchema = z.object({
  finding: FindingSchema,
  projectRoot: z.string().min(1).optional(),
  timeoutMs: z.number().int().min(1_000).max(600_000).optional(),
  memoryMb: z.number().int().min(128).max(8_192).optional(),
});

type Push = (code: WorkflowIssueCode, path: string, message: string) => void;

interface StepDraft {
  id: string;
  index: number;
  needs: string[];
  step: WorkflowStep;
}
function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function describe(value: unknown): string {
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'a list';
  return typeof value;
}

/** Every key in `record` that `allowed` does not name, in document order. */
function unexpectedKeys(record: Record<string, unknown>, allowed: readonly string[]): string[] {
  const known = new Set(allowed);
  return Object.keys(record).filter((key) => !known.has(key));
}

/**
 * Why a path argument is refused, or null when it is safe.
 *
 * The test is deliberately stricter than the filesystem: forward slashes only,
 * no empty segment, no `..`, no root, no drive, no home expansion and no
 * interpolation marker. A document then means the same thing on every platform
 * and cannot point a scanner at a file it was not given.
 */
export function unsafePathReason(value: string): string | null {
  if (value === '') return 'is empty';
  if (value.includes('\0')) return 'contains a NUL byte';
  if (value.includes('\\')) return 'uses a backslash; name the path with forward slashes';
  if (value.startsWith('/')) return 'is absolute';
  if (/^[A-Za-z]:/.test(value)) return 'names a drive';
  if (value.startsWith('~')) return 'is a home-relative path';
  if (value.includes('${')) return 'contains an interpolation marker';
  const segments = value.split('/');
  if (segments.some((segment) => segment === '..')) return 'escapes its root with ".."';
  if (segments.some((segment) => segment === '')) return 'has an empty path segment';
  return null;
}

function deepFreeze<T>(value: T): T {
  if (Array.isArray(value)) {
    for (const item of value) deepFreeze(item);
    Object.freeze(value);
  } else if (isRecord(value)) {
    for (const item of Object.values(value)) deepFreeze(item);
    Object.freeze(value);
  }
  return value;
}

/** Canonical rotation of a cycle, so two entry points report one issue. */
function canonicalCycle(cycle: string[], indexOf: Map<string, number>): string[] {
  let start = 0;
  let best = indexOf.get(cycle[0] ?? '') ?? Number.MAX_SAFE_INTEGER;
  for (let i = 1; i < cycle.length; i += 1) {
    const index = indexOf.get(cycle[i] ?? '') ?? Number.MAX_SAFE_INTEGER;
    if (index < best) {
      best = index;
      start = i;
    }
  }
  return [...cycle.slice(start), ...cycle.slice(0, start)];
}

/**
 * Every dependency cycle, each reported once and rotated to its earliest step.
 *
 * A self-dependency is a one-step cycle. The check runs before a plan exists,
 * which is the point: a runner that discovered a cycle mid-run would already
 * have executed steps that can never satisfy their own predecessors.
 */
function findCycles(drafts: StepDraft[]): { cycle: string[]; index: number }[] {
  const byId = new Map<string, StepDraft>();
  const indexOf = new Map<string, number>();
  for (const draft of drafts) {
    byId.set(draft.id, draft);
    indexOf.set(draft.id, draft.index);
  }

  const state = new Map<string, 0 | 1 | 2>();
  const stack: string[] = [];
  const seen = new Set<string>();
  const cycles: { cycle: string[]; index: number }[] = [];

  const visit = (draft: StepDraft): void => {
    state.set(draft.id, 1);
    stack.push(draft.id);
    for (const dependency of draft.needs) {
      const next = byId.get(dependency);
      if (!next) continue;
      const mark = state.get(next.id) ?? 0;
      if (mark === 0) {
        visit(next);
        continue;
      }
      if (mark !== 1) continue;
      const at = stack.lastIndexOf(next.id);
      if (at === -1) continue;
      const cycle = canonicalCycle(stack.slice(at), indexOf);
      const key = cycle.join('\u0000');
      if (seen.has(key)) continue;
      seen.add(key);
      cycles.push({ cycle, index: indexOf.get(cycle[0] ?? '') ?? Number.MAX_SAFE_INTEGER });
    }
    stack.pop();
    state.set(draft.id, 2);
  };

  for (const draft of drafts) {
    if ((state.get(draft.id) ?? 0) === 0) visit(draft);
  }

  return cycles.sort((a, b) => a.index - b.index);
}

/** Reads a `needs` value, or reports why it is not one. */
function readNeeds(raw: Record<string, unknown>, path: string, push: Push): string[] | null {
  if (raw.needs === undefined) return [];
  if (!Array.isArray(raw.needs)) {
    push('invalid_document', `${path}.needs`, 'needs must be a list of step ids');
    return null;
  }
  const needs: string[] = [];
  for (let i = 0; i < raw.needs.length; i += 1) {
    const entry = raw.needs[i];
    if (typeof entry !== 'string' || entry === '') {
      push('invalid_document', `${path}.needs.${i}`, 'a dependency must be a non-empty step id');
      return null;
    }
    if (needs.includes(entry)) {
      push('invalid_document', `${path}.needs`, `'${entry}' is named twice in needs`);
      return null;
    }
    needs.push(entry);
  }
  return needs;
}

/**
 * Checks one value as a workflow document.
 *
 * This is the only constructor of `WorkflowDocument`: success is a document
 * deep-frozen against a handler that would mutate it later in the run.
 */
export function checkWorkflow(value: unknown, label = 'workflow'): WorkflowCheck {
  const issues: WorkflowIssue[] = [];
  const push: Push = (code, path, message) => {
    issues.push({ code, path, message });
  };

  if (!isRecord(value)) {
    push('unsupported_format', '<document>', `${label} is ${describe(value)}, not a mapping of workflow fields`);
    return { ok: false, issues };
  }

  for (const key of unexpectedKeys(value, DOCUMENT_FIELDS)) {
    if (RESERVED.has(key)) {
      push('reserved_field', key, `a workflow is data: no field may name an operation to run (found '${key}')`);
    } else {
      push(
        'invalid_document',
        key,
        `unknown document field '${key}'; the document names version, id, description, maxSteps and steps`,
      );
    }
  }

  if (value.version !== WORKFLOW_VERSION) {
    push(
      'invalid_document',
      'version',
      `version must be ${WORKFLOW_VERSION}; this reader does not understand ${JSON.stringify(value.version)}`,
    );
  }

  let documentId: string | null = null;
  if (typeof value.id !== 'string' || !ID.test(value.id)) {
    push('invalid_document', 'id', 'id must be lowercase letters, digits, dot, underscore or dash, starting with a letter or digit');
  } else {
    documentId = value.id;
  }

  if (value.description !== undefined && typeof value.description !== 'string') {
    push('invalid_document', 'description', 'description must be a string');
  } else if (typeof value.description === 'string' && value.description.length > 500) {
    push('invalid_document', 'description', 'description is longer than 500 characters');
  }

  let maxSteps = DEFAULT_MAX_STEPS;
  if (value.maxSteps !== undefined) {
    if (
      typeof value.maxSteps !== 'number' ||
      !Number.isInteger(value.maxSteps) ||
      value.maxSteps < 1 ||
      value.maxSteps > MAX_STEPS
    ) {
      push('invalid_document', 'maxSteps', `maxSteps must be an integer from 1 to ${MAX_STEPS}`);
    } else {
      maxSteps = value.maxSteps;
    }
  }

  if (!Array.isArray(value.steps)) {
    push('invalid_document', 'steps', 'steps must be a list');
    return { ok: false, issues };
  }
  if (value.steps.length === 0) {
    push('invalid_document', 'steps', 'a workflow needs at least one step');
    return { ok: false, issues };
  }
  if (value.steps.length > maxSteps) {
    push('too_many_steps', 'steps', `the document declares ${value.steps.length} steps, past its limit of ${maxSteps}`);
    // Refuse here rather than walking an unbounded list: the cap is what keeps
    // the per-step checks and the cycle walk bounded on a hostile file.
    return { ok: false, issues };
  }

  const drafts: StepDraft[] = [];
  const seenIds = new Map<string, number>();

  for (let index = 0; index < value.steps.length; index += 1) {
    const raw = value.steps[index];
    const path = `steps.${index}`;
    if (!isRecord(raw)) {
      push('invalid_document', path, 'a step must be a mapping of step fields');
      continue;
    }

    for (const key of unexpectedKeys(raw, STEP_FIELDS)) {
      if (RESERVED.has(key)) {
        push('reserved_field', `${path}.${key}`, `a workflow is data: no field may name an operation to run (found '${key}')`);
      } else {
        push('invalid_document', `${path}.${key}`, `unknown step field '${key}'; a step names id, type, needs and with`);
      }
    }

    let stepId: string | null = null;
    if (typeof raw.id !== 'string' || !ID.test(raw.id)) {
      push('invalid_document', `${path}.id`, 'a step id must be lowercase letters, digits, dot, underscore or dash');
    } else if (seenIds.has(raw.id)) {
      push(
        'duplicate_step_id',
        `${path}.id`,
        `step id '${raw.id}' is already used at steps.${seenIds.get(raw.id)}; a workflow is a set of named steps, so both cannot run`,
      );
    } else {
      seenIds.set(raw.id, index);
      stepId = raw.id;
    }

    const type = raw.type;
    if (typeof type !== 'string') {
      push('invalid_document', `${path}.type`, `a step names no type; the allowlist is ${ALLOWLIST.join(', ')}`);
      continue;
    }
    if (!ALLOWLIST.includes(type)) {
      push(
        'unsupported_step_type',
        `${path}.type`,
        `step type '${type}' is not in the allowlist (${ALLOWLIST.join(', ')}); a workflow file cannot name an arbitrary operation`,
      );
      continue;
    }

    const needs = readNeeds(raw, path, push);
    if (stepId === null || needs === null) continue;

    const argsPath = `${path}.with`;
    if (!isRecord(raw.with)) {
      push('invalid_document', argsPath, `a ${type} step needs a with mapping of its arguments`);
      continue;
    }

    if (type === 'scan') {
      const args = buildScanArguments(raw.with, argsPath, push);
      if (args !== null) {
        drafts.push({ id: stepId, index, needs, step: { id: stepId, type: 'scan', needs, with: args } });
      }
      continue;
    }
    const args = buildVerifyArguments(raw.with, argsPath, push);
    if (args !== null) {
      drafts.push({ id: stepId, index, needs, step: { id: stepId, type: 'verify', needs, with: args } });
    }
  }

  const declared = new Map<string, number>();
  for (const draft of drafts) declared.set(draft.id, draft.index);
  for (const draft of drafts) {
    for (const dependency of draft.needs) {
      if (declared.has(dependency)) continue;
      push(
        'unknown_dependency',
        `steps.${draft.index}.needs`,
        `step '${draft.id}' needs '${dependency}', which no step declares`,
      );
    }
  }

  for (const { cycle, index } of findCycles(drafts)) {
    push('cycle', `steps.${index}.needs`, `steps form a dependency cycle: ${[...cycle, cycle[0]].join(' -> ')}`);
  }

  if (issues.length > 0) return { ok: false, issues };
  if (documentId === null || drafts.length !== value.steps.length) {
    return {
      ok: false,
      issues: [{ code: 'invalid_document', path: 'steps', message: 'a step was dropped without a reported reason' }],
    };
  }

  const document: WorkflowDocument = {
    version: WORKFLOW_VERSION,
    id: documentId,
    ...(typeof value.description === 'string' ? { description: value.description } : {}),
    maxSteps,
    steps: drafts.map((draft) => draft.step),
  };
  return { ok: true, document: deepFreeze(document) };
}

function buildScanArguments(raw: Record<string, unknown>, path: string, push: Push): ScanStepArguments | null {
  if (!refuseUnknown(raw, path, SCAN_FIELDS, push)) return null;
  const parsed = ScanArgumentsSchema.safeParse(raw);
  if (!parsed.success) {
    reportZod(parsed.error, path, push);
    return null;
  }
  const reason = unsafePathReason(parsed.data.target);
  if (reason !== null) {
    push('unsafe_path', `${path}.target`, `target '${parsed.data.target}' ${reason}`);
    return null;
  }
  return parsed.data.tools === undefined
    ? { target: parsed.data.target }
    : { target: parsed.data.target, tools: parsed.data.tools };
}

function buildVerifyArguments(raw: Record<string, unknown>, path: string, push: Push): VerifyStepArguments | null {
  if (!refuseUnknown(raw, path, VERIFY_FIELDS, push)) return null;
  if (isRecord(raw.finding) && !refuseUnknown(raw.finding, `${path}.finding`, FINDING_FIELDS, push)) return null;

  const parsed = VerifyArgumentsSchema.safeParse(raw);
  if (!parsed.success) {
    reportZod(parsed.error, path, push);
    return null;
  }

  const finding: VerifyFinding = parsed.data.finding;
  const reason = unsafePathReason(finding.file);
  if (reason !== null) {
    push('unsafe_path', `${path}.finding.file`, `finding file '${finding.file}' ${reason}`);
    return null;
  }
  if (parsed.data.projectRoot !== undefined) {
    const rootReason = unsafePathReason(parsed.data.projectRoot);
    if (rootReason !== null) {
      push('unsafe_path', `${path}.projectRoot`, `projectRoot '${parsed.data.projectRoot}' ${rootReason}`);
      return null;
    }
  }

  const args: VerifyStepArguments = {
    finding,
    ...(parsed.data.projectRoot === undefined ? {} : { projectRoot: parsed.data.projectRoot }),
    ...(parsed.data.timeoutMs === undefined ? {} : { timeoutMs: parsed.data.timeoutMs }),
    ...(parsed.data.memoryMb === undefined ? {} : { memoryMb: parsed.data.memoryMb }),
  };
  return args;
}

/** False when a reserved or unknown key was found; both are already reported. */
function refuseUnknown(raw: Record<string, unknown>, path: string, allowed: readonly string[], push: Push): boolean {
  let clean = true;
  for (const key of unexpectedKeys(raw, allowed)) {
    clean = false;
    if (RESERVED.has(key)) {
      push('reserved_field', `${path}.${key}`, `a workflow is data: no field may name an operation to run (found '${key}')`);
    } else {
      push('invalid_document', `${path}.${key}`, `unknown field '${key}'`);
    }
  }
  return clean;
}

function reportZod(error: z.ZodError, path: string, push: Push): void {
  for (const issue of error.issues) {
    const where = issue.path.length === 0 ? path : `${path}.${issue.path.join('.')}`;
    push('invalid_document', where, issue.message);
  }
}
