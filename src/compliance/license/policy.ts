/**
 * The licence policy gate: a declarative policy over the licence report.
 *
 * It reads as a gate, not as advice. Three outcomes, the same three codes the
 * `arniko.policy/1` engine uses:
 *
 *   0  pass: every component the policy judges was judged, and none crossed it
 *   1  violation: at least one component is denied, or is in review and the
 *      policy fails on review
 *   2  error: the policy, the SBOM or a required input could not be read, so no
 *      verdict is possible
 *
 * `2` is fail-closed: an unreadable policy or SBOM is never a pass. A component
 * with no licence, an unknown id, or an expression that does not parse is
 * `review` or `deny`, never `allow` by omission.
 *
 * The lists are overrides over the licence family's default, not the whole
 * policy. Permissive ids are allowed, weak copyleft is reviewed, strong
 * copyleft is denied at runtime, and unknown ids are reviewed. A policy that
 * wants a different answer for one id names it in `allow`, `review` or `deny`,
 * and a `deny` wins over everything else.
 */

import type { LicenseComponent, LicenseReport } from './analyze.js';
import { parseSpdxExpression, type LicenseTerm } from './spdx.js';

export const LICENSE_POLICY_SCHEMA = 'arniko.license-policy/1';
export const LICENSE_DECISION_SCHEMA = 'arniko.license-decision/1';

/**
 * The three codes shared with the policy engine's contract. Kept here rather
 * than imported so the two can land in either order without a dependency, and
 * so a change to one is a visible change to a named constant.
 */
export const LICENSE_EXIT = { pass: 0, violation: 1, error: 2 } as const;

export type LicenseExitCode = (typeof LICENSE_EXIT)[keyof typeof LICENSE_EXIT];

export interface LicenseBoundaryException {
  /** Canonical SPDX id of a weak-copyleft licence. */
  license: string;
  scope: 'runtime' | 'dev' | 'any';
  /** Why the boundary is acceptable. Required, and never empty. */
  reason: string;
  approvedBy: string | null;
  /** ISO date after which the exception stops applying. Null for never. */
  expires: string | null;
}

export interface LicensePolicy {
  schema: typeof LICENSE_POLICY_SCHEMA;
  allow: string[];
  deny: string[];
  review: string[];
  boundaryExceptions: LicenseBoundaryException[];
  /** Whether dev-only components are judged. They are reported either way. */
  includeDev: boolean;
  /** Whether a denied dev-only component fails the gate. */
  failOnDev: boolean;
  /** Whether a `review` outcome fails the gate. */
  failOnReview: boolean;
  /** Where the policy was read from, for the decision. Null for the built-in one. */
  path: string | null;
}

/**
 * The licence policy as a section of another policy document.
 *
 * This is the same vocabulary as `LicensePolicy` without the standalone file's
 * `schema` and `path`, so the `arniko.policy/1` document can carry it as one
 * more section. The parser is shared with `parseLicensePolicy`: a section is
 * read by the same code and refused for the same reasons, so a policy cannot
 * mean one thing standalone and another inside the unified document.
 */
export type LicensePolicySection = Omit<LicensePolicy, 'schema' | 'path'>;

/** The section a licence policy file states, for the unified engine. */
export function licensePolicySectionOf(policy: LicensePolicy): LicensePolicySection {
  return {
    allow: policy.allow,
    deny: policy.deny,
    review: policy.review,
    boundaryExceptions: policy.boundaryExceptions,
    includeDev: policy.includeDev,
    failOnDev: policy.failOnDev,
    failOnReview: policy.failOnReview,
  };
}

/** A section, with the defaults and the path the decision records. */
export function licensePolicyFromSection(section: LicensePolicySection, path: string | null): LicensePolicy {
  return { schema: LICENSE_POLICY_SCHEMA, ...section, path };
}

/** A policy file that cannot be used. The exit code is the decision's `2`. */
export class LicensePolicyError extends Error {
  readonly issues: string[];
  readonly exitCode = LICENSE_EXIT.error;

  constructor(path: string, issues: string[]) {
    super(`the licence policy at ${path} cannot be used:\n- ${issues.join('\n- ')}`);
    this.name = 'LicensePolicyError';
    this.issues = issues;
  }
}

/** The policy a run with no `--policy` uses: the family defaults, nothing overridden. */
export function defaultLicensePolicy(): LicensePolicy {
  return {
    schema: LICENSE_POLICY_SCHEMA,
    allow: [],
    deny: [],
    review: [],
    boundaryExceptions: [],
    includeDev: true,
    failOnDev: false,
    failOnReview: false,
    path: null,
  };
}

type JsonRecord = Record<string, unknown>;

function isRecord(value: unknown): value is JsonRecord {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * One id, from a policy list.
 *
 * A list entry is a single licence id, never an expression: `allow: ["MIT OR
 * GPL-3.0-only"]` would have to mean three different things depending on who
 * reads it. The parse also normalizes aliases and deprecated ids, so a policy
 * naming `GPL-3.0` and a component declaring `gpl-3.0-only` meet.
 */
function readId(value: unknown, where: string, issues: string[]): string | null {
  if (typeof value !== 'string' || value.trim() === '') {
    issues.push(`${where}: expected a non-empty licence id`);
    return null;
  }
  const parsed = parseSpdxExpression(value);
  if (!parsed.valid) {
    issues.push(`${where}: "${value}" is not an SPDX expression (${parsed.errors.join('; ')})`);
    return null;
  }
  const alternative = parsed.alternatives[0];
  if (parsed.alternatives.length !== 1 || !alternative || alternative.length !== 1) {
    issues.push(`${where}: "${value}" names more than one licence term; list each id separately`);
    return null;
  }
  const term = alternative[0];
  if (!term) {
    issues.push(`${where}: "${value}" names no licence`);
    return null;
  }
  if (term.exception !== null) {
    issues.push(`${where}: "${value}" carries a WITH exception; put the base id in the policy and keep the exception on the component`);
    return null;
  }
  return term.id;
}

function readIdList(value: unknown, where: string, issues: string[]): string[] {
  if (value === undefined) return [];
  if (!Array.isArray(value)) {
    issues.push(`${where}: expected a list of licence ids`);
    return [];
  }
  const out: string[] = [];
  for (const [index, entry] of value.entries()) {
    const id = readId(entry, `${where}[${index}]`, issues);
    if (id !== null && !out.includes(id)) out.push(id);
  }
  return out;
}

function readBoolean(value: unknown, where: string, issues: string[], fallback: boolean): boolean {
  if (value === undefined) return fallback;
  if (typeof value !== 'boolean') {
    issues.push(`${where}: expected true or false`);
    return fallback;
  }
  return value;
}

const SECTION_KEYS = new Set([
  'allow',
  'deny',
  'review',
  'boundaryExceptions',
  'includeDev',
  'failOnDev',
  'failOnReview',
]);

const EXCEPTION_KEYS = new Set(['license', 'scope', 'reason', 'approvedBy', 'expires']);

/**
 * One issue path. The standalone file starts at the root (`/allow`); a section
 * of another document names its parent (`licenses/allow`), so a reader can
 * find the field in the file they actually wrote.
 */
function at(where: string, path: string): string {
  return where === '' ? `/${path}` : `${where}/${path}`;
}

function readBoundaryExceptions(value: unknown, where: string, issues: string[]): LicenseBoundaryException[] {
  if (value === undefined) return [];
  if (!Array.isArray(value)) {
    issues.push(`${at(where, 'boundaryExceptions')}: expected a list`);
    return [];
  }
  const out: LicenseBoundaryException[] = [];
  for (const [index, entry] of value.entries()) {
    const entryAt = at(where, `boundaryExceptions[${index}]`);
    if (!isRecord(entry)) {
      issues.push(`${entryAt}: expected an object`);
      continue;
    }
    for (const key of Object.keys(entry)) {
      if (!EXCEPTION_KEYS.has(key)) issues.push(`${entryAt}/${key}: unknown field`);
    }
    const license = readId(entry.license, `${entryAt}/license`, issues);
    if (license !== null) {
      const parsed = parseSpdxExpression(license);
      const term = parsed.alternatives[0]?.[0];
      if (term && term.family !== 'weak-copyleft') {
        const what =
          term.family === 'copyleft'
            ? 'strong copyleft'
            : term.family === 'permissive'
              ? 'permissive'
              : 'not a known weak-copyleft licence';
        issues.push(
          `${entryAt}/license: ${license} is ${what}. A boundary exception is only for weak copyleft (LGPL, MPL, EPL and their peers); a strong copyleft component needs a decision, and a permissive one needs no exception.`,
        );
      }
    }
    const scopeValue = entry.scope;
    let scope: LicenseBoundaryException['scope'] = 'runtime';
    if (scopeValue !== undefined) {
      if (scopeValue === 'runtime' || scopeValue === 'dev' || scopeValue === 'any') scope = scopeValue;
      else issues.push(`${entryAt}/scope: expected runtime, dev or any`);
    }
    const reason = typeof entry.reason === 'string' ? entry.reason.trim() : '';
    if (reason === '') {
      issues.push(`${entryAt}/reason: a boundary exception needs a written reason; an unexplained exception is not one`);
    }
    const approvedBy = entry.approvedBy;
    if (approvedBy !== undefined && typeof approvedBy !== 'string') {
      issues.push(`${entryAt}/approvedBy: expected a name`);
    }
    const expiresValue = entry.expires;
    let expires: string | null = null;
    if (expiresValue !== undefined) {
      if (typeof expiresValue !== 'string' || !/^\d{4}-\d{2}-\d{2}/.test(expiresValue) || Number.isNaN(new Date(expiresValue).getTime())) {
        issues.push(`${entryAt}/expires: expected an ISO date such as 2027-01-31`);
      } else {
        expires = expiresValue;
      }
    }
    if (license !== null && reason !== '') {
      out.push({ license, scope, reason, approvedBy: typeof approvedBy === 'string' ? approvedBy : null, expires });
    }
  }
  return out;
}

/**
 * Reads the fields of a licence policy from an object and collects every
 * problem before returning.
 *
 * `where` is `''` when the object is a whole `arniko.license-policy/1` file and
 * the section's key (`licenses`) when it is one section of an
 * `arniko.policy/1` document. The parser is shared, so a list that is refused
 * standalone is refused in the unified document for the same reason and with
 * the same sentence.
 */
export function readLicensePolicySection(value: unknown, where: string, issues: string[]): LicensePolicySection {
  if (!isRecord(value)) {
    issues.push(`${where === '' ? 'the document' : where}: expected an object`);
    return { allow: [], deny: [], review: [], boundaryExceptions: [], includeDev: true, failOnDev: false, failOnReview: false };
  }

  for (const key of Object.keys(value)) {
    if (key === 'schema' && where === '') continue;
    if (!SECTION_KEYS.has(key)) {
      issues.push(`${at(where, key)}: unknown field; a policy states only what this gate reads`);
    }
  }

  const allow = readIdList(value.allow, at(where, 'allow'), issues);
  const deny = readIdList(value.deny, at(where, 'deny'), issues);
  const review = readIdList(value.review, at(where, 'review'), issues);

  const lists: Array<[string, string[]]> = [
    [at(where, 'allow'), allow],
    [at(where, 'deny'), deny],
    [at(where, 'review'), review],
  ];
  const seen = new Map<string, string>();
  for (const [listAt, ids] of lists) {
    for (const id of ids) {
      const previous = seen.get(id);
      if (previous) issues.push(`${listAt}: ${id} also appears in ${previous}; one id has one action`);
      else seen.set(id, listAt);
    }
  }

  const boundaryExceptions = readBoundaryExceptions(value.boundaryExceptions, where, issues);
  const includeDev = readBoolean(value.includeDev, at(where, 'includeDev'), issues, true);
  const failOnDev = readBoolean(value.failOnDev, at(where, 'failOnDev'), issues, false);
  const failOnReview = readBoolean(value.failOnReview, at(where, 'failOnReview'), issues, false);

  const exceptionKeys = new Set<string>();
  for (const exception of boundaryExceptions) {
    const key = `${exception.license}:${exception.scope}`;
    if (exceptionKeys.has(key)) {
      issues.push(`${at(where, 'boundaryExceptions')}: ${exception.license} for ${exception.scope} is recorded twice`);
    }
    exceptionKeys.add(key);
  }

  return { allow, deny, review, boundaryExceptions, includeDev, failOnDev, failOnReview };
}

/**
 * Reads and validates one policy file. Every problem is collected before the
 * throw, so a caller fixes the file once rather than one field per run.
 */
export function parseLicensePolicy(text: string, path: string): LicensePolicy {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch (error) {
    throw new LicensePolicyError(path, [
      `the file is not JSON: ${error instanceof Error ? error.message : String(error)}`,
    ]);
  }
  if (!isRecord(value)) throw new LicensePolicyError(path, ['the document is not a JSON object']);

  const issues: string[] = [];
  if (value.schema !== LICENSE_POLICY_SCHEMA) {
    issues.push(`/schema: expected "${LICENSE_POLICY_SCHEMA}", got ${JSON.stringify(value.schema ?? null)}`);
  }
  const section = readLicensePolicySection(value, '', issues);

  if (issues.length > 0) throw new LicensePolicyError(path, issues);
  return { schema: LICENSE_POLICY_SCHEMA, ...section, path };
}

export type LicenseAction = 'allow' | 'review' | 'deny' | 'not_judged';

export interface LicensePolicyOutcome {
  purl: string;
  component: string;
  version: string;
  scope: 'runtime' | 'dev';
  class: LicenseComponent['class'];
  action: LicenseAction;
  /** The best alternative the action was read from. Null when malformed. */
  alternative: string | null;
  reasons: string[];
  boundaryException: { license: string; reason: string } | null;
}

export interface LicensePolicyCounts {
  components: number;
  allow: number;
  review: number;
  deny: number;
  notJudged: number;
  boundaryExceptionsApplied: number;
}

export interface LicenseProblem {
  code: 'policy' | 'source' | 'input';
  detail: string;
}

export interface LicensePolicyDecision {
  schema: typeof LICENSE_DECISION_SCHEMA;
  exitCode: LicenseExitCode;
  outcome: 'pass' | 'violation' | 'error';
  evaluatedAt: string;
  policyPath: string | null;
  counts: LicensePolicyCounts;
  /** Denied components. Review outcomes are in `outcomes` and the counts. */
  violations: LicensePolicyOutcome[];
  outcomes: LicensePolicyOutcome[];
  errors: LicenseProblem[];
  warnings: string[];
}

interface TermAction {
  action: Exclude<LicenseAction, 'not_judged'>;
  reasons: string[];
  exception: { license: string; reason: string } | null;
  exceptionIndex: number | null;
}

function actionForTerm(
  term: LicenseTerm,
  policy: LicensePolicy,
  scope: 'runtime' | 'dev',
  now: Date,
  warnings: Set<string>,
): TermAction {
  for (const [index, exception] of policy.boundaryExceptions.entries()) {
    if (exception.license !== term.id) continue;
    if (exception.scope !== 'any' && exception.scope !== scope) continue;
    if (exception.expires !== null && new Date(exception.expires).getTime() < now.getTime()) {
      warnings.add(`${exception.license} boundary exception expired on ${exception.expires} and was not applied`);
      continue;
    }
    return {
      action: 'allow',
      reasons: [`${term.id}: boundary exception recorded (${exception.reason})`],
      exception: { license: exception.license, reason: exception.reason },
      exceptionIndex: index,
    };
  }

  if (policy.deny.includes(term.id)) {
    return { action: 'deny', reasons: [`${term.id} is on the deny list`], exception: null, exceptionIndex: null };
  }
  if (policy.review.includes(term.id)) {
    return { action: 'review', reasons: [`${term.id} is on the review list`], exception: null, exceptionIndex: null };
  }
  if (policy.allow.includes(term.id)) {
    return { action: 'allow', reasons: [`${term.id} is on the allow list`], exception: null, exceptionIndex: null };
  }

  switch (term.family) {
    case 'permissive':
      return { action: 'allow', reasons: [`${term.id} is permissive`], exception: null, exceptionIndex: null };
    case 'weak-copyleft':
      return {
        action: 'review',
        reasons: [`${term.id} is weak copyleft: record a boundary exception with its reason, or review the linking`],
        exception: null,
        exceptionIndex: null,
      };
    case 'copyleft':
      return {
        action: scope === 'dev' ? 'review' : 'deny',
        reasons: [
          scope === 'dev'
            ? `${term.id} is strong copyleft; it is dev-only, so it does not ship, but it stays in the build tree`
            : `${term.id} is strong copyleft in a runtime component`,
        ],
        exception: null,
        exceptionIndex: null,
      };
    case 'unknown':
      return {
        action: 'review',
        reasons: [`${term.id} is not a licence this reader knows, so its obligations are unread`],
        exception: null,
        exceptionIndex: null,
      };
  }
}

const ACTION_RANK: Record<'allow' | 'review' | 'deny', number> = { allow: 0, review: 1, deny: 2 };

function worst(a: 'allow' | 'review' | 'deny', b: 'allow' | 'review' | 'deny'): 'allow' | 'review' | 'deny' {
  return ACTION_RANK[a] >= ACTION_RANK[b] ? a : b;
}

function judgeComponent(
  component: LicenseComponent,
  policy: LicensePolicy,
  now: Date,
  warnings: Set<string>,
  applied: Set<number>,
): LicensePolicyOutcome {
  const base = {
    purl: component.purl,
    component: component.name,
    version: component.version,
    scope: component.scope,
    class: component.class,
  };

  if (component.scope === 'dev' && !policy.includeDev) {
    return {
      ...base,
      action: 'not_judged',
      alternative: null,
      reasons: ['dev-only, and the policy does not judge dev dependencies; it is reported, not judged'],
      boundaryException: null,
    };
  }

  if (component.class === 'malformed') {
    return {
      ...base,
      action: 'deny',
      alternative: null,
      reasons: [
        'the declared licence could not be parsed, so no permission can be read from it',
        ...component.errors,
      ],
      boundaryException: null,
    };
  }

  const parsed = parseSpdxExpression(component.normalized);
  if (!parsed.valid || parsed.alternatives.length === 0) {
    return {
      ...base,
      action: 'deny',
      alternative: null,
      reasons: [`the normalized expression "${component.normalized}" could not be read back`, ...parsed.errors],
      boundaryException: null,
    };
  }

  let best: {
    action: 'allow' | 'review' | 'deny';
    alternative: string;
    reasons: string[];
    exception: { license: string; reason: string } | null;
    exceptionIndex: number | null;
  } | null = null;

  for (const alternative of parsed.alternatives) {
    let action: 'allow' | 'review' | 'deny' = 'allow';
    const reasons: string[] = [];
    let exception: { license: string; reason: string } | null = null;
    let exceptionIndex: number | null = null;
    for (const term of alternative) {
      const termAction = actionForTerm(term, policy, component.scope, now, warnings);
      action = worst(action, termAction.action);
      reasons.push(...termAction.reasons);
      if (termAction.exception) exception = termAction.exception;
      if (termAction.exceptionIndex !== null) exceptionIndex = termAction.exceptionIndex;
    }
    const rendered = alternative.map((term) => (term.exception ? `${term.id} WITH ${term.exception}` : term.id)).join(' AND ');
    if (best === null || ACTION_RANK[action] < ACTION_RANK[best.action]) {
      best = { action, alternative: rendered, reasons, exception, exceptionIndex };
    }
  }

  const chosen = best;
  if (!chosen) {
    return {
      ...base,
      action: 'deny',
      alternative: null,
      reasons: ['the expression has no alternative that can be satisfied'],
      boundaryException: null,
    };
  }
  if (chosen.exceptionIndex !== null) applied.add(chosen.exceptionIndex);
  return {
    ...base,
    action: chosen.action,
    alternative: chosen.alternative,
    reasons: [...new Set(chosen.reasons)],
    boundaryException: chosen.exception,
  };
}

export interface EvaluateOptions {
  /** The clock for expiring boundary exceptions. Passed in so a decision can be reproduced. */
  now?: Date;
}

export function evaluateLicensePolicy(
  report: LicenseReport,
  policy: LicensePolicy,
  options: EvaluateOptions = {},
): LicensePolicyDecision {
  const now = options.now ?? new Date();
  const warnings = new Set<string>();
  const applied = new Set<number>();

  const outcomes = report.components.map((component) =>
    judgeComponent(component, policy, now, warnings, applied),
  );

  const counts: LicensePolicyCounts = {
    components: outcomes.length,
    allow: outcomes.filter((outcome) => outcome.action === 'allow').length,
    review: outcomes.filter((outcome) => outcome.action === 'review').length,
    deny: outcomes.filter((outcome) => outcome.action === 'deny').length,
    notJudged: outcomes.filter((outcome) => outcome.action === 'not_judged').length,
    boundaryExceptionsApplied: applied.size,
  };

  for (const [index, exception] of policy.boundaryExceptions.entries()) {
    if (applied.has(index)) continue;
    warnings.add(
      `${exception.license} boundary exception was not applied to any ${exception.scope === 'any' ? '' : `${exception.scope} `}component`,
    );
  }

  const errors: LicenseProblem[] = [];
  for (const source of report.unreadable) {
    errors.push({ code: 'source', detail: `${source.file} could not be read: ${source.detail}` });
  }
  if (report.counts.components === 0 && report.unresolved.length === 0) {
    warnings.add('the document holds no components, so nothing was judged');
  }
  if (report.unresolved.length > 0) {
    warnings.add(
      `${report.unresolved.length} dependenc${report.unresolved.length === 1 ? 'y' : 'ies'} could not be pinned, so no component exists for ${report.unresolved.length === 1 ? 'it' : 'them'} in this report`,
    );
  }

  const gating = outcomes.filter(
    (outcome) => outcome.scope === 'runtime' || (policy.failOnDev && outcome.action !== 'not_judged'),
  );
  const denied = gating.filter((outcome) => outcome.action === 'deny');
  const reviewed = gating.filter((outcome) => outcome.action === 'review');

  let exitCode: LicenseExitCode = LICENSE_EXIT.pass;
  if (denied.length > 0 || (policy.failOnReview && reviewed.length > 0)) exitCode = LICENSE_EXIT.violation;
  else if (errors.length > 0) exitCode = LICENSE_EXIT.error;

  return {
    schema: LICENSE_DECISION_SCHEMA,
    exitCode,
    outcome: exitCode === LICENSE_EXIT.violation ? 'violation' : exitCode === LICENSE_EXIT.error ? 'error' : 'pass',
    evaluatedAt: now.toISOString(),
    policyPath: policy.path,
    counts,
    violations: outcomes.filter((outcome) => outcome.action === 'deny'),
    outcomes,
    errors,
    warnings: [...warnings],
  };
}
