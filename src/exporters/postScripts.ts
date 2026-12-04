/**
 * Post-scripts: declarative verification notes for findings already in a bundle.
 *
 * A post-script is **data**, not code. It has three allowlisted step kinds -
 * `mark`, `report` and `poc` - and no field that names a program, a shell, a
 * command or a package. Nothing here executes anything. `applyPostScripts` reads
 * a validated document and the canonical findings the bundle carries, checks
 * that every step targets a finding that exists, and turns the steps into a
 * machine-readable record plus plain-text entries.
 *
 * Two claims this module must never blur:
 *
 * 1. A post-script verdict (`verified|refuted|inconclusive`) is not the
 *    contract's finding state. `exploitable` still requires an executed check
 *    (`src/verify/state.ts`); a post-script can only annotate, with evidence.
 * 2. A step cannot invent a finding. A target id absent from the canonical
 *    findings fails the step, and a failed step makes the bundle partial.
 *
 * Report and PoC text is attacker-influenced: it can come from a scanner, a
 * model or a person. It is stored as inert UTF-8 with a label, never parsed as a
 * script and never run.
 */

import { z } from 'zod';
import type { CanonicalDocument } from '../contract/canonicalFinding.js';

/** The input document's own version string. */
export const POSTSCRIPT_VERSION = 'arniko.postscripts/1';

/** The result record's version string, written into the bundle. */
export const POSTSCRIPT_RESULT_VERSION = 'arniko.postscripts-result/1';

/**
 * What a verdict in the record rests on. It is declared in the post-script, not
 * observed by an execution, so a reader never mistakes `verified` for `proven`.
 */
export const POSTSCRIPT_BASIS = 'declared-in-post-script' as const;

/** The only step kinds a post-script may name. */
export const POSTSCRIPT_STEP_KINDS = ['mark', 'report', 'poc'] as const;
export type PostScriptStepKind = (typeof POSTSCRIPT_STEP_KINDS)[number];

/** The only verdicts a `mark` step may carry. Not the contract's finding states. */
export const POSTSCRIPT_VERDICTS = ['verified', 'refuted', 'inconclusive'] as const;
export type PostScriptVerdict = (typeof POSTSCRIPT_VERDICTS)[number];

/** The manifest label for content the product did not author. */
export const ATTACKER_INFLUENCED = 'attacker-influenced';

/** Bounds, so one document cannot carry an archive full of uncontrolled text. */
export const POSTSCRIPT_MAX_STEPS = 200;
export const POSTSCRIPT_MAX_EVIDENCE_BYTES = 16 * 1024;
export const POSTSCRIPT_MAX_TEXT_BYTES = 256 * 1024;

/**
 * A step id is also part of a ZIP entry name. The alphabet is deliberately
 * smaller than a path segment: no slash, no dot, no `%`, no separator.
 */
const STEP_ID = /^[a-z0-9][a-z0-9-]{0,63}$/;

function bytesAtMost(limit: number, what: string) {
  return z.string().min(1).refine(
    (value) => Buffer.byteLength(value, 'utf8') <= limit,
    { message: `${what} is longer than ${limit} bytes` },
  );
}

const StepId = z.string().regex(STEP_ID, 'a step id is lowercase letters, digits and hyphen, at most 64 characters');
const FindingId = z.string().min(1);

const MarkStep = z.strictObject({
  kind: z.literal('mark'),
  id: StepId,
  finding: FindingId,
  verdict: z.enum(POSTSCRIPT_VERDICTS),
  evidence: bytesAtMost(POSTSCRIPT_MAX_EVIDENCE_BYTES, 'evidence'),
});

const ReportStep = z.strictObject({
  kind: z.literal('report'),
  id: StepId,
  finding: FindingId,
  title: bytesAtMost(1024, 'title'),
  text: bytesAtMost(POSTSCRIPT_MAX_TEXT_BYTES, 'report text'),
});

const PocStep = z.strictObject({
  kind: z.literal('poc'),
  id: StepId,
  finding: FindingId,
  title: bytesAtMost(1024, 'title'),
  text: bytesAtMost(POSTSCRIPT_MAX_TEXT_BYTES, 'PoC text'),
});

const StepSchema = z.discriminatedUnion('kind', [MarkStep, ReportStep, PocStep]);

const DocumentSchema = z.strictObject({
  schema: z.literal(POSTSCRIPT_VERSION),
  steps: z.array(StepSchema).max(POSTSCRIPT_MAX_STEPS),
});

export type PostScriptMarkStep = z.infer<typeof MarkStep>;
export type PostScriptReportStep = z.infer<typeof ReportStep>;
export type PostScriptPocStep = z.infer<typeof PocStep>;
export type PostScriptStep = PostScriptMarkStep | PostScriptReportStep | PostScriptPocStep;
export type PostScriptDocument = z.infer<typeof DocumentSchema>;

export class PostScriptValidationError extends Error {
  readonly issues: string[];
  constructor(issues: string[]) {
    super(
      `the post-script document does not satisfy ${POSTSCRIPT_VERSION}` +
        (issues.length > 0 ? `: ${issues.slice(0, 5).join('; ')}` : ''),
    );
    this.name = 'PostScriptValidationError';
    this.issues = issues;
  }
}

/** Validation issues that JSON Schema would not express. */
function semanticIssues(document: PostScriptDocument): string[] {
  const issues: string[] = [];
  const ids = new Set<string>();
  const marked = new Set<string>();
  document.steps.forEach((step, index) => {
    if (ids.has(step.id)) issues.push(`/steps/${index}/id: '${step.id}' is recorded twice`);
    ids.add(step.id);
    if (step.kind === 'mark') {
      if (marked.has(step.finding)) {
        issues.push(`/steps/${index}/finding: '${step.finding}' already has a post-script verdict`);
      }
      marked.add(step.finding);
    }
  });
  return issues;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Names a step kind outside the allowlist before the union reports it.
 *
 * The discriminated union refuses it either way. This check exists so the
 * message says what the boundary is, and so `POSTSCRIPT_STEP_KINDS` is the one
 * list the code and the docs hold.
 */
function stepKindIssues(value: unknown): string[] {
  if (!isRecord(value) || !Array.isArray(value.steps)) return [];
  const issues: string[] = [];
  value.steps.forEach((step, index) => {
    if (!isRecord(step) || typeof step.kind !== 'string') return;
    if (!(POSTSCRIPT_STEP_KINDS as readonly string[]).includes(step.kind)) {
      issues.push(
        `/steps/${index}/kind: '${step.kind}' is not an allowed step kind (${POSTSCRIPT_STEP_KINDS.join(', ')})`,
      );
    }
  });
  return issues;
}

/**
 * Parses one post-script document. Throws rather than returning a half-valid
 * document: a step the schema did not accept must not run.
 */
export function parsePostScriptDocument(value: unknown): PostScriptDocument {
  const result = DocumentSchema.safeParse(value);
  const issues = stepKindIssues(value);
  if (!result.success) {
    for (const issue of result.error.issues) {
      const path = issue.path.map(String).join('.') || '(root)';
      issues.push(`${path}: ${issue.message}`);
    }
  }
  if (issues.length > 0) throw new PostScriptValidationError(issues);
  if (!result.success) throw new PostScriptValidationError(['the document did not parse']);
  const semantic = semanticIssues(result.data);
  if (semantic.length > 0) throw new PostScriptValidationError(semantic);
  return result.data;
}

export function assertPostScriptDocument(value: unknown): asserts value is PostScriptDocument {
  parsePostScriptDocument(value);
}

export type PostScriptStepStatus = 'completed' | 'failed';

/** One step after it was applied to the canonical findings. */
export interface AppliedPostScriptStep {
  id: string;
  kind: PostScriptStepKind;
  finding: string;
  status: PostScriptStepStatus;
  /** Finite reason a step failed; null when it completed. */
  reason: string | null;
  /** `mark` only. */
  verdict?: PostScriptVerdict;
  /** `mark` only: the evidence text the verdict rests on. */
  evidence?: string;
  /** `report` and `poc` only. */
  title?: string;
  /** `report` and `poc` only: the archive entry that holds the text. */
  entry?: string;
}

export interface PostScriptCounts {
  steps: number;
  completed: number;
  failed: number;
  verified: number;
  refuted: number;
  inconclusive: number;
  reports: number;
  pocs: number;
}

/** The machine-readable entry stored as `postscripts.json`. */
export interface PostScriptRecord {
  schema: typeof POSTSCRIPT_RESULT_VERSION;
  /** `declared-in-post-script`: a supplied claim, never an executed check. */
  basis: typeof POSTSCRIPT_BASIS;
  steps: AppliedPostScriptStep[];
  counts: PostScriptCounts;
}

/** A plain-text report or PoC, labelled before it is stored. */
export interface PostScriptTextEntry {
  name: string;
  /** The complete UTF-8 body, including the attacker-influenced header. */
  text: string;
  kind: 'report' | 'poc';
  stepId: string;
  finding: string;
  title: string;
}

export interface AppliedPostScripts {
  record: PostScriptRecord;
  counts: PostScriptCounts;
  entries: PostScriptTextEntry[];
}

/** A stable, safe entry name derived from the validated step id, never a path. */
function entryName(kind: 'report' | 'poc', id: string): string {
  return `${kind === 'report' ? 'reports' : 'pocs'}/${id}.txt`;
}

/**
 * The label a reader sees before any attacker-controlled text.
 *
 * It is part of the stored bytes, not only of the manifest, so a text file
 * opened on its own still says what it is. The raw text follows unchanged.
 */
function labelledText(step: PostScriptReportStep | PostScriptPocStep, name: string): string {
  return [
    'arniko post-script text',
    'content-policy: attacker-influenced',
    'executed: no',
    `kind: ${step.kind}`,
    `step: ${step.id}`,
    `finding: ${step.finding}`,
    `title: ${step.title}`,
    `entry: ${name}`,
    '---',
    step.text,
  ].join('\n');
}

function countsOf(steps: AppliedPostScriptStep[], entries: PostScriptTextEntry[]): PostScriptCounts {
  const verdictCount = (verdict: PostScriptVerdict): number =>
    steps.filter((step) => step.status === 'completed' && step.verdict === verdict).length;
  return {
    steps: steps.length,
    completed: steps.filter((step) => step.status === 'completed').length,
    failed: steps.filter((step) => step.status === 'failed').length,
    verified: verdictCount('verified'),
    refuted: verdictCount('refuted'),
    inconclusive: verdictCount('inconclusive'),
    reports: entries.filter((entry) => entry.kind === 'report').length,
    pocs: entries.filter((entry) => entry.kind === 'poc').length,
  };
}

/**
 * Applies the declared steps to the findings the bundle actually carries.
 *
 * This function is pure: it reads, checks and copies. It opens no file, starts
 * no process and evaluates no text. A `mark` for an id that is not in
 * `findings` is `failed` with `finding_not_in_bundle`; the step does not create
 * a finding and the bundle does not gain one.
 */
export function applyPostScripts(
  document: PostScriptDocument,
  findings: CanonicalDocument,
): AppliedPostScripts {
  // Re-validate at the boundary: a caller can hand over a parsed object it has
  // since mutated, and the allowlist must hold at the point the archive is built.
  assertPostScriptDocument(document);
  const present = new Set(findings.findings.map((finding) => finding.id));
  const steps: AppliedPostScriptStep[] = [];
  const entries: PostScriptTextEntry[] = [];

  for (const step of document.steps) {
    const targetExists = present.has(step.finding);
    if (step.kind === 'mark') {
      steps.push({
        id: step.id,
        kind: step.kind,
        finding: step.finding,
        status: targetExists ? 'completed' : 'failed',
        reason: targetExists ? null : 'finding_not_in_bundle',
        verdict: step.verdict,
        evidence: step.evidence,
      });
      continue;
    }

    const name = entryName(step.kind, step.id);
    const entry: PostScriptTextEntry = {
      name,
      text: labelledText(step, name),
      kind: step.kind,
      stepId: step.id,
      finding: step.finding,
      title: step.title,
    };
    if (targetExists) entries.push(entry);
    steps.push({
      id: step.id,
      kind: step.kind,
      finding: step.finding,
      status: targetExists ? 'completed' : 'failed',
      reason: targetExists ? null : 'finding_not_in_bundle',
      title: step.title,
      entry: targetExists ? name : undefined,
    });
  }

  const counts = countsOf(steps, entries);
  return {
    record: { schema: POSTSCRIPT_RESULT_VERSION, basis: POSTSCRIPT_BASIS, steps, counts },
    counts,
    entries,
  };
}

/** The text entries as archive payloads, in declaration order. */
export function postScriptEntryBuffers(applied: AppliedPostScripts): Array<{ name: string; data: Buffer }> {
  return applied.entries.map((entry) => ({ name: entry.name, data: Buffer.from(entry.text, 'utf8') }));
}
