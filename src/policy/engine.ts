/**
 * The policy engine: one findings document in, one decision out.
 *
 * It reads three optional files and one optional snapshot set:
 *
 * - the **policy**, which says what to gate on;
 * - the **baseline**, which says which findings are known;
 * - the **ignore file**, which excludes findings with a reason and an expiry;
 * - the **exploit feeds**, which a policy may require to be fresh.
 *
 * Every one of them can fail to load, and every failure is exit 2 rather than a
 * pass. The engine is given already-parsed values (the CLI reads the files),
 * except for the policy itself, which `parsePolicy` validates here because a
 * policy with a typo is the failure this module exists to refuse.
 *
 * Precedence, and why:
 *
 * 1. A document-level suppression (baseline, inline comment, VEX) is a decision
 *    already recorded on the finding. It is counted and never re-judged.
 * 2. An ignore-file rule or a path exception excludes next, counted apart.
 * 3. What is left is actionable: it is compared against the baseline and
 *    against the policy's gates.
 *
 * A finding can name more than one violated gate (it is both above the ceiling
 * and new); each reason is recorded rather than the first one only, because a
 * report that shows one reason at a time makes a reader re-run to find the rest.
 */

import { SEVERITIES, FINDING_STATES, type ContractDocument, type FindingState, type Severity } from '../contract/types.js';
import type { Baseline } from '../contract/baseline.js';
import { readLicensePolicySection, type LicensePolicySection } from '../compliance/license/policy.js';
import { compileGlob } from '../extensions/glob.js';
import type { FeedCatalog, FeedId } from '../feeds/types.js';
import { GATING_STATES } from '../gates.js';
import { severityRank } from '../scanners/contract.js';
import { compareBaseline } from './baseline.js';
import { matchIgnores, type IgnoreFile } from './ignore.js';
import { prioritizeFindings } from './prioritize.js';
import { checkSnapshots } from './snapshots.js';
import {
  POLICY_EXIT,
  POLICY_SCHEMA,
  POLICY_DECISION_SCHEMA,
  PolicyFileError,
  type IgnoreSummary,
  type Policy,
  type PolicyCounts,
  type PolicyDecision,
  type PolicyProblem,
  type PolicyRule,
  type PolicyViolation,
  type PathException,
} from './types.js';

const POLICY_KEYS = new Set([
  'schema',
  'maxSeverity',
  'failOn',
  'failOnNew',
  'requireFreshSnapshots',
  'snapshotMaxAgeHours',
  'pathExceptions',
  'baseline',
  'ignore',
  'licenses',
]);
const RULE_KEYS = new Set(['state', 'severity', 'path']);
const EXCEPTION_KEYS = new Set(['path', 'maxSeverity', 'failOnNew', 'ignore', 'reason']);
const FEED_IDS: readonly FeedId[] = ['kev', 'epss', 'nvd'];
const SEVERITY_SET = new Set<string>(SEVERITIES);
const STATE_SET = new Set<string>(FINDING_STATES);

function stringOrNull(value: unknown): string | null {
  return typeof value === 'string' && value.trim().length > 0 ? value.trim() : null;
}

/**
 * Reads a policy file.
 *
 * Strict on purpose: an unknown field is an error, not a comment. `maxSeverty`
 * silently doing nothing is how a gate that was meant to fail a build stops
 * failing it.
 */
export function parsePolicy(text: string, path = 'policy.json'): Policy {
  const issues: string[] = [];
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch (error) {
    throw new PolicyFileError(path, [`not JSON: ${(error as Error).message}`]);
  }
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new PolicyFileError(path, ['the document is not an object']);
  }
  const source = raw as Record<string, unknown>;
  if (source.schema !== POLICY_SCHEMA) {
    issues.push(`schema: expected "${POLICY_SCHEMA}", found ${JSON.stringify(source.schema ?? null)}`);
  }
  for (const key of Object.keys(source)) {
    if (!POLICY_KEYS.has(key)) issues.push(`${key}: unknown field`);
  }

  const severityOrNull = (value: unknown, where: string): Severity | null => {
    if (value === undefined || value === null) return null;
    const text = String(value).toLowerCase();
    if (!SEVERITY_SET.has(text)) {
      issues.push(`${where}: ${JSON.stringify(value)} is not one of ${SEVERITIES.join(', ')}`);
      return null;
    }
    return text as Severity;
  };

  const maxSeverity = severityOrNull(source.maxSeverity, 'maxSeverity');

  const failOn: PolicyRule[] = [];
  if (source.failOn !== undefined) {
    if (!Array.isArray(source.failOn)) {
      issues.push('failOn: expected an array');
    } else {
      for (const [index, value] of source.failOn.entries()) {
        if (typeof value !== 'object' || value === null || Array.isArray(value)) {
          issues.push(`failOn/${index}: not an object`);
          continue;
        }
        const entry = value as Record<string, unknown>;
        for (const key of Object.keys(entry)) {
          if (!RULE_KEYS.has(key)) issues.push(`failOn/${index}/${key}: unknown field`);
        }
        if (entry.state === undefined && entry.severity === undefined && entry.path === undefined) {
          issues.push(`failOn/${index}: needs at least one of state, severity or path`);
        }
        const state = stringOrNull(entry.state);
        if (state !== null && !STATE_SET.has(state)) {
          issues.push(`failOn/${index}/state: ${JSON.stringify(entry.state)} is not one of ${FINDING_STATES.join(', ')}`);
        }
        const severity = severityOrNull(entry.severity, `failOn/${index}/severity`);
        const rulePath = stringOrNull(entry.path);
        if (rulePath !== null) {
          try {
            compileGlob(rulePath);
          } catch (error) {
            issues.push(`failOn/${index}/path: ${error instanceof Error ? error.message : String(error)}`);
          }
        }
        failOn.push({
          ...(state !== null ? { state: state as FindingState } : {}),
          ...(severity !== null ? { severity } : {}),
          ...(rulePath !== null ? { path: rulePath } : {}),
        });
      }
    }
  }

  let failOnNew = false;
  if (source.failOnNew !== undefined) {
    if (typeof source.failOnNew !== 'boolean') issues.push('failOnNew: expected a boolean');
    else failOnNew = source.failOnNew;
  }

  const requireFreshSnapshots: FeedId[] = [];
  if (source.requireFreshSnapshots !== undefined) {
    if (!Array.isArray(source.requireFreshSnapshots)) {
      issues.push('requireFreshSnapshots: expected an array');
    } else {
      for (const value of source.requireFreshSnapshots) {
        if (!FEED_IDS.includes(value as FeedId)) {
          issues.push(`requireFreshSnapshots: ${JSON.stringify(value)} is not one of ${FEED_IDS.join(', ')}`);
          continue;
        }
        if (!requireFreshSnapshots.includes(value as FeedId)) requireFreshSnapshots.push(value as FeedId);
      }
    }
  }

  const snapshotMaxAgeHours: Partial<Record<FeedId, number>> = {};
  if (source.snapshotMaxAgeHours !== undefined) {
    if (typeof source.snapshotMaxAgeHours !== 'object' || source.snapshotMaxAgeHours === null || Array.isArray(source.snapshotMaxAgeHours)) {
      issues.push('snapshotMaxAgeHours: expected an object');
    } else {
      for (const [feed, value] of Object.entries(source.snapshotMaxAgeHours)) {
        if (!FEED_IDS.includes(feed as FeedId)) {
          issues.push(`snapshotMaxAgeHours/${feed}: unknown feed`);
          continue;
        }
        if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0) {
          issues.push(`snapshotMaxAgeHours/${feed}: expected a positive number of hours`);
          continue;
        }
        snapshotMaxAgeHours[feed as FeedId] = value;
      }
    }
  }

  const pathExceptions: PathException[] = [];
  if (source.pathExceptions !== undefined) {
    if (!Array.isArray(source.pathExceptions)) {
      issues.push('pathExceptions: expected an array');
    } else {
      for (const [index, value] of source.pathExceptions.entries()) {
        if (typeof value !== 'object' || value === null || Array.isArray(value)) {
          issues.push(`pathExceptions/${index}: not an object`);
          continue;
        }
        const entry = value as Record<string, unknown>;
        for (const key of Object.keys(entry)) {
          if (!EXCEPTION_KEYS.has(key)) issues.push(`pathExceptions/${index}/${key}: unknown field`);
        }
        const exceptionPath = stringOrNull(entry.path);
        if (exceptionPath === null) {
          issues.push(`pathExceptions/${index}/path: required`);
        } else {
          try {
            compileGlob(exceptionPath);
          } catch (error) {
            issues.push(`pathExceptions/${index}/path: ${error instanceof Error ? error.message : String(error)}`);
          }
        }
        const exception: PathException = { path: exceptionPath ?? '' };
        if ('maxSeverity' in entry) {
          exception.maxSeverity = entry.maxSeverity === null ? null : severityOrNull(entry.maxSeverity, `pathExceptions/${index}/maxSeverity`);
        }
        if ('failOnNew' in entry) {
          if (typeof entry.failOnNew !== 'boolean') issues.push(`pathExceptions/${index}/failOnNew: expected a boolean`);
          else exception.failOnNew = entry.failOnNew;
        }
        if ('ignore' in entry) {
          if (typeof entry.ignore !== 'boolean') issues.push(`pathExceptions/${index}/ignore: expected a boolean`);
          else exception.ignore = entry.ignore;
        }
        if (exception.ignore === true) {
          const reason = stringOrNull(entry.reason);
          if (reason === null) issues.push(`pathExceptions/${index}/reason: required when ignore is true, an exclusion has a reason`);
          else exception.reason = reason;
        } else if ('reason' in entry) {
          const reason = stringOrNull(entry.reason);
          if (reason !== null) exception.reason = reason;
        }
        pathExceptions.push(exception);
      }
    }
  }

  const baseline = stringOrNull(source.baseline);
  const ignore = stringOrNull(source.ignore);

  let licenses: LicensePolicySection | null = null;
  if (source.licenses !== undefined && source.licenses !== null) {
    if (typeof source.licenses !== 'object' || Array.isArray(source.licenses)) {
      issues.push('licenses: expected an object');
    } else {
      // The same reader the standalone licence policy uses, so a section cannot
      // mean one thing here and another in `arniko.license-policy/1`.
      licenses = readLicensePolicySection(source.licenses, 'licenses', issues);
    }
  }

  if (issues.length > 0) throw new PolicyFileError(path, issues);
  return {
    schema: POLICY_SCHEMA,
    maxSeverity,
    failOn,
    failOnNew,
    requireFreshSnapshots,
    snapshotMaxAgeHours,
    pathExceptions,
    baseline,
    ignore,
    licenses,
  };
}

export interface EvaluateOptions {
  document: ContractDocument;
  policy?: Policy | null;
  policyPath?: string | null;
  baseline?: { baseline: Baseline; path: string } | null;
  ignore?: { ignore: IgnoreFile; path: string } | null;
  catalog?: FeedCatalog | null;
  now?: Date;
}

interface Effective {
  maxSeverity: Severity | null;
  failOnNew: boolean;
  ignore: { source: string; reason: string } | null;
}

/** The policy as one finding sees it, after its matching path exceptions. */
function effectiveFor(
  file: string | null,
  policy: Policy | null,
  exceptions: Array<{ exception: PathException; index: number; matches: RegExp }>
): Effective {
  const effective: Effective = {
    maxSeverity: policy?.maxSeverity ?? null,
    failOnNew: policy?.failOnNew ?? false,
    ignore: null,
  };
  if (file === null) return effective;
  for (const { exception, index, matches } of exceptions) {
    if (!matches.test(file)) continue;
    if (exception.maxSeverity !== undefined) effective.maxSeverity = exception.maxSeverity;
    if (exception.failOnNew !== undefined) effective.failOnNew = exception.failOnNew;
    if (exception.ignore === true) {
      effective.ignore = {
        source: `policy:pathExceptions#${index}`,
        reason: exception.reason ?? 'excluded by a path exception',
      };
    }
  }
  return effective;
}

function summaryOf(match: { finding: { id: string }; rule: { id: string }; source: string; expires: string | null; reason?: string }, reason: string): IgnoreSummary {
  return {
    findingId: match.finding.id,
    ruleId: match.rule.id,
    source: match.source,
    reason,
    expires: match.expires,
  };
}

const CODE_ORDER: Record<PolicyViolation['code'], number> = { max_severity: 0, fail_on: 1, new_finding: 2 };

/**
 * Evaluates one document against a policy, a baseline, an ignore file and a
 * snapshot set, and returns the decision with its exit code.
 */
export function evaluatePolicy(options: EvaluateOptions): PolicyDecision {
  const now = options.now ?? new Date();
  const policy = options.policy ?? null;
  const errors: PolicyProblem[] = [];
  const warnings: string[] = [];

  // A shared policy may carry a licence section too. This command judges a
  // findings document and has no licence report in hand, so it says the section
  // was not evaluated rather than letting a reader assume it was.
  if (policy?.licenses) {
    warnings.push(
      'the policy declares a licenses section; `arniko policy check` judges findings and does not evaluate it. Run `arniko licenses` with the same file for the licence gate.',
    );
  }

  const snapshotOutcome = checkSnapshots(
    options.catalog ?? null,
    policy?.requireFreshSnapshots ?? [],
    policy?.snapshotMaxAgeHours ?? {},
    now
  );
  errors.push(...snapshotOutcome.problems);
  warnings.push(...snapshotOutcome.warnings);

  const ignoreOutcome = options.ignore
    ? matchIgnores(options.document, options.ignore.ignore, options.ignore.path, now)
    : { applied: [], expired: [], unmatched: [] };

  const ignored: IgnoreSummary[] = ignoreOutcome.applied.map((match) => summaryOf(match, match.rule.reason));
  const expired: IgnoreSummary[] = ignoreOutcome.expired.map((match) => summaryOf(match, `expired on ${match.expires}: ${match.rule.reason}`));
  if (expired.length > 0) {
    warnings.push(`${expired.length} ignore ${expired.length === 1 ? 'match has' : 'matches have'} expired and exclude nothing; the findings are actionable again`);
  }

  const exceptions = (policy?.pathExceptions ?? []).map((exception, index) => ({
    exception,
    index,
    matches: compileGlob(exception.path),
  }));
  const effectiveById = new Map<string, Effective>();
  for (const finding of options.document.findings) {
    effectiveById.set(finding.id, effectiveFor(finding.location?.file ?? null, policy, exceptions));
  }

  // Path-exception ignores are ignores too: they are counted with the file's,
  // never dropped, and reported with the exception that excluded them.
  const ignoredIds = new Set(ignored.map((entry) => entry.findingId));
  for (const finding of options.document.findings) {
    if (finding.suppression !== null || ignoredIds.has(finding.id)) continue;
    const effective = effectiveById.get(finding.id);
    if (!effective?.ignore) continue;
    ignored.push({
      findingId: finding.id,
      ruleId: effective.ignore.source,
      source: effective.ignore.source,
      reason: effective.ignore.reason,
      expires: null,
    });
    ignoredIds.add(finding.id);
  }
  ignored.sort((a, b) => (a.findingId < b.findingId ? -1 : a.findingId > b.findingId ? 1 : a.ruleId < b.ruleId ? -1 : a.ruleId > b.ruleId ? 1 : 0));

  const actionable = options.document.findings.filter(
    (finding) => finding.suppression === null && !ignoredIds.has(finding.id)
  );

  // The baseline is compared against the actionable set. A finding the document
  // or an ignore already excluded needs no acceptance, and an entry covering one
  // is reported as unmatched rather than as a decision that still applies.
  const baselineComparison = options.baseline
    ? compareBaseline({ ...options.document, findings: actionable }, options.baseline.baseline, options.baseline.path, now)
    : null;
  if ((policy?.failOnNew ?? false) && baselineComparison === null) {
    errors.push({
      code: 'baseline',
      detail:
        'the policy gates on new findings and no baseline was given: a new-only gate with nothing to compare against cannot pass or fail honestly',
    });
  }
  const knownIds = new Set((baselineComparison?.known ?? []).map((entry) => entry.findingId));
  if (baselineComparison && baselineComparison.expired.length > 0) {
    warnings.push(`${baselineComparison.expired.length} baseline ${baselineComparison.expired.length === 1 ? 'entry has' : 'entries have'} expired and cover nothing`);
  }
  if (baselineComparison && baselineComparison.refused.length > 0) {
    warnings.push(`${baselineComparison.refused.length} baseline ${baselineComparison.refused.length === 1 ? 'entry was' : 'entries were'} refused; see baseline.refused`);
  }

  const ruleMatchers = (policy?.failOn ?? []).map((rule) => ({
    rule,
    matches: rule.path ? compileGlob(rule.path) : null,
  }));

  const violations: PolicyViolation[] = [];
  for (const finding of actionable) {
    const effective = effectiveById.get(finding.id);
    if (!effective) continue;
    const base = {
      findingId: finding.id,
      severity: finding.severity,
      state: finding.state,
      rule: finding.rule,
      file: finding.location?.file ?? null,
      line: finding.location?.line ?? null,
    };

    if (
      effective.maxSeverity !== null &&
      GATING_STATES.includes(finding.state) &&
      severityRank(finding.severity) > severityRank(effective.maxSeverity)
    ) {
      violations.push({
        ...base,
        code: 'max_severity',
        detail: `${finding.severity} is above the policy's maximum of ${effective.maxSeverity}`,
      });
    }

    for (const { rule, matches } of ruleMatchers) {
      if (matches && !(finding.location?.file && matches.test(finding.location.file))) continue;
      const stateMatches = rule.state ? finding.state === rule.state : GATING_STATES.includes(finding.state);
      const floor = rule.severity ?? 'info';
      if (stateMatches && severityRank(finding.severity) >= severityRank(floor)) {
        violations.push({
          ...base,
          code: 'fail_on',
          detail: `matches failOn ${rule.state ?? 'any gating state'}:${floor}`,
        });
      }
    }

    if (effective.failOnNew && baselineComparison !== null && !knownIds.has(finding.id)) {
      violations.push({
        ...base,
        code: 'new_finding',
        detail: 'the finding is not in the baseline, and the policy fails on new findings',
      });
    }
  }
  violations.sort((a, b) =>
    a.findingId !== b.findingId
      ? a.findingId < b.findingId
        ? -1
        : 1
      : CODE_ORDER[a.code] - CODE_ORDER[b.code]
  );

  const bySeverity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const finding of actionable) bySeverity[finding.severity] += 1;
  const counts: PolicyCounts = {
    findings: options.document.findings.length,
    suppressed: options.document.findings.filter((finding) => finding.suppression !== null).length,
    ignored: ignoredIds.size,
    actionable: actionable.length,
    known: actionable.filter((finding) => knownIds.has(finding.id)).length,
    new: baselineComparison === null ? 0 : actionable.filter((finding) => !knownIds.has(finding.id)).length,
    violations: violations.length,
    bySeverity,
  };

  const outcome = errors.length > 0 ? 'error' : violations.length > 0 ? 'violation' : 'pass';
  const exitCode = outcome === 'error' ? POLICY_EXIT.error : outcome === 'violation' ? POLICY_EXIT.violation : POLICY_EXIT.pass;

  return {
    schema: POLICY_DECISION_SCHEMA,
    exitCode,
    outcome,
    evaluatedAt: now.toISOString(),
    policyPath: options.policyPath ?? null,
    baselinePath: options.baseline?.path ?? null,
    ignorePath: options.ignore?.path ?? null,
    counts,
    violations,
    errors,
    warnings,
    snapshots: snapshotOutcome.reports,
    baseline: baselineComparison,
    ignored,
    expired,
    unmatchedIgnores: ignoreOutcome.unmatched,
    prioritized: prioritizeFindings(options.document.findings, options.catalog ?? null),
  };
}
