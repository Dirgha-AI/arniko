/**
 * The ignore file: rules that exclude findings from the gate, with a reason
 * and an expiry.
 *
 * An ignore is not a mute switch. Every rule carries a reason, and an excluded
 * finding stays in the report with the rule that excluded it and the date the
 * rule stops applying. An expired rule excludes nothing: the finding is
 * actionable again on the next run, and the report says the rule expired rather
 * than leaving a reader to wonder why a count rose.
 *
 * The file is JSON for the same reason the policy rules file is: a hand-written
 * YAML subset silently mangles a pattern, and a rule nobody can read must fail
 * at load with its path named.
 *
 * Schema `arniko.ignore/1`:
 *
 *     {
 *       "schema": "arniko.ignore/1",
 *       "rules": [
 *         {
 *           "id": "fixtures",
 *           "reason": "test fixtures hold deliberately fake credentials",
 *           "expires": "2027-01-31T00:00:00Z",
 *           "path": "tests/fixtures/**",
 *           "rule": "CWE-798*",
 *           "scanner": "arniko-secrets",
 *           "severity": "low"
 *         }
 *       ]
 *     }
 *
 * `path` is a path glob; `scanner`, `rule` and `title` are wildcard patterns;
 * `cve` is an exact identifier and `severity` an exact band. Every condition
 * present must hold, so a rule with three fields is the intersection of them.
 */

import { compileGlob } from '../extensions/glob.js';
import { cveOf } from '../feeds/catalog.js';
import { SEVERITIES, type ContractDocument, type ContractFinding, type Severity } from '../contract/types.js';
import { wildcardMatcher } from './pattern.js';

/** One rule, as the file states it. */
export interface IgnoreRule {
  id: string;
  reason: string;
  /** ISO 8601. After this instant the rule excludes nothing. Null: it never expires. */
  expires: string | null;
  path: string | null;
  scanner: string | null;
  rule: string | null;
  title: string | null;
  cve: string | null;
  severity: Severity | null;
}

export interface IgnoreFile {
  schema: 'arniko.ignore/1';
  rules: IgnoreRule[];
}

/** An ignore file a consumer cannot act on. */
export class IgnoreFileError extends Error {
  readonly issues: string[];

  constructor(path: string, issues: string[]) {
    super(`the ignore file at ${path} cannot be used:\n- ${issues.join('\n- ')}`);
    this.name = 'IgnoreFileError';
    this.issues = issues;
  }
}

/** One rule against one finding. `expired` rules are reported and do not exclude. */
export interface IgnoreMatch {
  finding: ContractFinding;
  rule: IgnoreRule;
  /** `<path>#<rule index>`, the rule's identity in the file. */
  source: string;
  expires: string | null;
}

export interface IgnoreOutcome {
  /** At most one per finding: the first active rule that matches it, in file order. */
  applied: IgnoreMatch[];
  /** Every matching rule whose expiry has passed. The finding is not excluded by these. */
  expired: IgnoreMatch[];
  /** Rules that matched no finding, so they exclude nothing today. */
  unmatched: string[];
}

const KNOWN_RULE_KEYS = new Set(['id', 'reason', 'expires', 'path', 'scanner', 'rule', 'title', 'cve', 'severity']);
const SEVERITY_SET = new Set<string>(SEVERITIES);

function stringOrNull(value: unknown): string | null {
  return typeof value === 'string' && value.trim().length > 0 ? value.trim() : null;
}

/**
 * Reads an ignore file, validating every field.
 *
 * A malformed file throws rather than loading the rules it could read: an
 * ignore that silently dropped one rule would leave a finding actionable with
 * no sign that a person had excluded it.
 */
export function parseIgnore(text: string, path = 'ignore.json'): IgnoreFile {
  const issues: string[] = [];
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch (error) {
    throw new IgnoreFileError(path, [`not JSON: ${(error as Error).message}`]);
  }
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new IgnoreFileError(path, ['the document is not an object']);
  }
  const source = raw as Record<string, unknown>;
  if (source.schema !== 'arniko.ignore/1') {
    issues.push(`schema: expected "arniko.ignore/1", found ${JSON.stringify(source.schema ?? null)}`);
  }
  if (!Array.isArray(source.rules)) issues.push('rules: expected an array');

  const rules: IgnoreRule[] = [];
  for (const [index, value] of (Array.isArray(source.rules) ? source.rules : []).entries()) {
    if (typeof value !== 'object' || value === null || Array.isArray(value)) {
      issues.push(`rules/${index}: not an object`);
      continue;
    }
    const entry = value as Record<string, unknown>;
    for (const key of Object.keys(entry)) {
      if (!KNOWN_RULE_KEYS.has(key)) issues.push(`rules/${index}/${key}: unknown field`);
    }
    const reason = stringOrNull(entry.reason);
    if (reason === null) issues.push(`rules/${index}/reason: required, an exclusion has a reason or it is not one`);

    const expires = stringOrNull(entry.expires);
    if (expires !== null && Number.isNaN(Date.parse(expires))) {
      issues.push(`rules/${index}/expires: ${JSON.stringify(entry.expires)} is not a date`);
    }

    const pathPattern = stringOrNull(entry.path);
    if (pathPattern !== null) {
      try {
        compileGlob(pathPattern);
      } catch (error) {
        issues.push(`rules/${index}/path: ${error instanceof Error ? error.message : String(error)}`);
      }
    }
    for (const field of ['scanner', 'rule', 'title'] as const) {
      const pattern = stringOrNull(entry[field]);
      if (pattern === null) continue;
      try {
        wildcardMatcher(pattern);
      } catch (error) {
        issues.push(`rules/${index}/${field}: ${error instanceof Error ? error.message : String(error)}`);
      }
    }
    const severity = stringOrNull(entry.severity);
    if (severity !== null && !SEVERITY_SET.has(severity.toLowerCase())) {
      issues.push(`rules/${index}/severity: ${JSON.stringify(severity)} is not one of ${SEVERITIES.join(', ')}`);
    }

    rules.push({
      id: stringOrNull(entry.id) ?? `ignore#${index}`,
      reason: reason ?? '',
      expires,
      path: pathPattern,
      scanner: stringOrNull(entry.scanner),
      rule: stringOrNull(entry.rule),
      title: stringOrNull(entry.title),
      cve: stringOrNull(entry.cve)?.toUpperCase() ?? null,
      severity: severity === null ? null : (severity.toLowerCase() as Severity),
    });
  }

  if (issues.length > 0) throw new IgnoreFileError(path, issues);
  return { schema: 'arniko.ignore/1', rules };
}

function ruleMatches(rule: IgnoreRule, finding: ContractFinding): boolean {
  if (rule.path !== null) {
    const file = finding.location?.file;
    if (!file || !compileGlob(rule.path).test(file)) return false;
  }
  if (rule.scanner !== null && !wildcardMatcher(rule.scanner)(finding.scanner)) return false;
  if (rule.rule !== null && !wildcardMatcher(rule.rule)(finding.rule ?? '')) return false;
  if (rule.title !== null && !wildcardMatcher(rule.title)(finding.title)) return false;
  if (rule.severity !== null && finding.severity !== rule.severity) return false;
  if (rule.cve !== null && cveOf({ title: finding.title, ...(finding.rule ? { rule: finding.rule } : {}) })?.toUpperCase() !== rule.cve) return false;
  return true;
}

/**
 * Matches the file's rules against a document's findings.
 *
 * Findings a baseline, an inline comment or a VEX statement already excluded
 * are skipped: that decision was taken, and an ignore that matched one would
 * change nothing while making the ignore count disagree with the exclusions
 * actually applied.
 *
 * An expired rule is reported per finding it would have covered and excludes
 * nothing. When an expired rule and a later live rule both match, the live one
 * applies and both are visible in the report.
 */
export function matchIgnores(
  document: ContractDocument,
  ignore: IgnoreFile,
  path: string,
  now = new Date()
): IgnoreOutcome {
  const applied: IgnoreMatch[] = [];
  const expired: IgnoreMatch[] = [];
  const matchedRules = new Set<number>();

  for (const finding of document.findings) {
    if (finding.suppression !== null) continue;
    let excluded = false;
    for (const [index, rule] of ignore.rules.entries()) {
      if (!ruleMatches(rule, finding)) continue;
      matchedRules.add(index);
      const source = `${path}#${index}`;
      const expiry = rule.expires === null ? Number.POSITIVE_INFINITY : Date.parse(rule.expires);
      const isExpired = expiry <= now.getTime();
      if (isExpired) {
        expired.push({ finding, rule, source, expires: rule.expires });
        continue;
      }
      if (excluded) continue;
      applied.push({ finding, rule, source, expires: rule.expires });
      excluded = true;
    }
  }

  const unmatched = ignore.rules
    .map((rule, index) => ({ rule, index }))
    .filter(({ index }) => !matchedRules.has(index))
    .map(({ rule, index }) => `${path}#${index} (${rule.id}) excludes nothing in this scan`);

  return { applied, expired, unmatched };
}
