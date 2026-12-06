/**
 * The severity ranker: configurable rules over canonical findings.
 *
 * The ranker is deterministic on purpose. Two runs over one document give the
 * same order, and every position carries the arithmetic that produced it:
 * a severity component, a state component, and each configured rule that
 * matched with its delta. A bare number would be a failure, the same way a bare
 * risk score is one in `risk.ts`.
 *
 * A rule can move a finding up or down. It cannot remove it: the ranker returns
 * every finding it was given, in a new order.
 */

import type { CanonicalFinding, FindingKind } from '../contract/canonicalFinding.js';
import { STATE_URGENCY } from '../contract/normalise.js';
import { FINDING_STATES, SEVERITIES, type FindingState, type Severity } from '../contract/types.js';
import { severityRank } from '../scanners/contract.js';

/** The config's version string. A different shape is a different string. */
export const RANKER_SCHEMA = 'arniko.ranker/1';

/** The fixed base each finding starts from. Severity is still the main signal. */
export const SEVERITY_PRIORITY: Record<Severity, number> = {
  critical: 500,
  high: 400,
  medium: 300,
  low: 200,
  info: 100,
};

/**
 * How much more actionable a state is.
 *
 * The order is the contract's own `STATE_URGENCY`, expressed as points. A
 * config cannot reverse it with a small delta by accident, only deliberately.
 */
export const STATE_PRIORITY: Record<FindingState, number> = {
  exploitable: 50,
  reachable: 40,
  present: 30,
  unknown: 20,
  unreachable: 10,
  not_applicable: 0,
};

export interface RankerWhen {
  kind?: FindingKind[];
  severity?: Severity[];
  state?: FindingState[];
  /** A CWE any claim named. */
  cwe?: string[];
  /** The finding's rule id, exactly. */
  rule?: string[];
  /** A repo-relative path prefix, such as `src/payments/`. */
  pathPrefix?: string;
  /** A scanner any claim came from. */
  scanner?: string[];
}

export interface RankerRule {
  id: string;
  when: RankerWhen;
  /** Added to the priority. Integer, so the arithmetic never drifts. */
  delta: number;
}

export interface RankerConfig {
  schema: typeof RANKER_SCHEMA;
  rules: RankerRule[];
}

export interface RankedFinding {
  id: string;
  priority: number;
  /** How the priority was made. The sum of these is `priority`. */
  components: {
    severity: number;
    state: number;
    rules: Array<{ id: string; delta: number }>;
  };
  matchedRules: string[];
  finding: CanonicalFinding;
}

export class RankerConfigError extends Error {
  readonly issues: string[];

  constructor(issues: string[]) {
    super(`the ranker config does not satisfy ${RANKER_SCHEMA}:\n- ${issues.join('\n- ')}`);
    this.name = 'RankerConfigError';
    this.issues = issues;
  }
}

const RULE_KEYS = new Set(['id', 'when', 'delta']);
const WHEN_KEYS = new Set(['kind', 'severity', 'state', 'cwe', 'rule', 'pathPrefix', 'scanner']);
const MAX_DELTA = 1000;

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function nonEmptyStrings(value: unknown): value is string[] {
  return (
    Array.isArray(value) &&
    value.length > 0 &&
    value.every((entry) => typeof entry === 'string' && entry.trim() !== '')
  );
}

function vocabulary<T extends string>(value: unknown, allowed: readonly T[]): value is T[] {
  return nonEmptyStrings(value) && value.every((entry) => (allowed as readonly string[]).includes(entry));
}

/**
 * Validates a config and returns it typed.
 *
 * Unknown keys are errors rather than ignored: a typo in `severty` would
 * otherwise silently match everything or nothing, and the operator would never
 * learn which.
 */
export function parseRankerConfig(value: unknown): RankerConfig {
  const issues: string[] = [];
  if (!isObject(value)) throw new RankerConfigError(['(root): the config must be an object']);
  if (value.schema !== RANKER_SCHEMA) {
    issues.push(`/schema: must be '${RANKER_SCHEMA}'`);
  }
  for (const key of Object.keys(value)) {
    if (key !== 'schema' && key !== 'rules') issues.push(`/${key}: unknown property`);
  }
  if (!Array.isArray(value.rules)) {
    issues.push('/rules: must be an array');
    throw new RankerConfigError(issues);
  }

  const seen = new Set<string>();
  const rules: RankerRule[] = [];
  for (const [index, raw] of value.rules.entries()) {
    const at = `/rules/${index}`;
    if (!isObject(raw)) {
      issues.push(`${at}: must be an object`);
      continue;
    }
    for (const key of Object.keys(raw)) {
      if (!RULE_KEYS.has(key)) issues.push(`${at}/${key}: unknown property`);
    }
    if (typeof raw.id !== 'string' || raw.id.trim() === '') {
      issues.push(`${at}/id: must be a non-empty string`);
    } else if (seen.has(raw.id)) {
      issues.push(`${at}/id: ${raw.id} is recorded twice`);
    } else {
      seen.add(raw.id);
    }
    if (typeof raw.delta !== 'number' || !Number.isInteger(raw.delta) || Math.abs(raw.delta) > MAX_DELTA) {
      issues.push(`${at}/delta: must be an integer between -${MAX_DELTA} and ${MAX_DELTA}`);
    }

    if (!isObject(raw.when)) {
      issues.push(`${at}/when: must be an object`);
      continue;
    }
    const when: RankerWhen = {};
    const keys = Object.keys(raw.when);
    if (keys.length === 0) issues.push(`${at}/when: must name at least one condition`);
    for (const key of keys) {
      if (!WHEN_KEYS.has(key)) issues.push(`${at}/when/${key}: unknown property`);
    }
    if ('kind' in raw.when) {
      if (vocabulary(raw.when.kind, ['code', 'dependency', 'iac', 'secret', 'unclassified'])) {
        when.kind = raw.when.kind as FindingKind[];
      } else {
        issues.push(`${at}/when/kind: must be a non-empty list of finding kinds`);
      }
    }
    if ('severity' in raw.when) {
      if (vocabulary(raw.when.severity, SEVERITIES)) when.severity = raw.when.severity;
      else issues.push(`${at}/when/severity: must be a non-empty list of severities`);
    }
    if ('state' in raw.when) {
      if (vocabulary(raw.when.state, FINDING_STATES)) when.state = raw.when.state;
      else issues.push(`${at}/when/state: must be a non-empty list of finding states`);
    }
    for (const key of ['cwe', 'rule', 'scanner'] as const) {
      if (!(key in raw.when)) continue;
      const entries = raw.when[key];
      if (nonEmptyStrings(entries)) {
        if (key === 'cwe') when.cwe = entries;
        else if (key === 'rule') when.rule = entries;
        else when.scanner = entries;
      } else {
        issues.push(`${at}/when/${key}: must be a non-empty list of strings`);
      }
    }
    if ('pathPrefix' in raw.when) {
      if (typeof raw.when.pathPrefix === 'string' && raw.when.pathPrefix.trim() !== '') {
        when.pathPrefix = raw.when.pathPrefix;
      } else {
        issues.push(`${at}/when/pathPrefix: must be a non-empty string`);
      }
    }
    rules.push({
      id: typeof raw.id === 'string' ? raw.id : '',
      when,
      delta: typeof raw.delta === 'number' ? raw.delta : 0,
    });
  }

  if (issues.length > 0) throw new RankerConfigError(issues);
  return { schema: RANKER_SCHEMA, rules };
}

/** The empty config: severity and state decide the order. */
export const DEFAULT_RANKER: RankerConfig = { schema: RANKER_SCHEMA, rules: [] };

function matches(finding: CanonicalFinding, when: RankerWhen): boolean {
  if (when.kind && !when.kind.includes(finding.kind)) return false;
  if (when.severity && !when.severity.includes(finding.severity)) return false;
  if (when.state && !when.state.includes(finding.state)) return false;
  if (when.rule && !(finding.rule !== null && when.rule.includes(finding.rule))) return false;
  if (when.pathPrefix && !(finding.location?.file.startsWith(when.pathPrefix) ?? false)) return false;
  if (when.cwe) {
    const wanted = when.cwe;
    if (!finding.cwe.some((cwe) => wanted.includes(cwe))) return false;
  }
  if (when.scanner) {
    const wanted = when.scanner;
    if (!finding.sources.some((source) => wanted.includes(source.scanner))) return false;
  }
  return true;
}

/** Ranks findings. Every finding survives; only the order changes. */
export function rankCanonicalFindings(
  findings: readonly CanonicalFinding[],
  config: RankerConfig = DEFAULT_RANKER,
): RankedFinding[] {
  const parsed = parseRankerConfig(config);
  return findings
    .map((finding) => {
      const rules = parsed.rules
        .filter((rule) => matches(finding, rule.when))
        .map((rule) => ({ id: rule.id, delta: rule.delta }));
      const severity = SEVERITY_PRIORITY[finding.severity];
      const state = STATE_PRIORITY[finding.state];
      const priority = severity + state + rules.reduce((total, rule) => total + rule.delta, 0);
      return {
        id: finding.id,
        priority,
        components: { severity, state, rules },
        matchedRules: rules.map((rule) => rule.id),
        finding,
      };
    })
    .sort((a, b) => {
      if (a.priority !== b.priority) return b.priority - a.priority;
      const bySeverity = severityRank(b.finding.severity) - severityRank(a.finding.severity);
      if (bySeverity !== 0) return bySeverity;
      const byState = STATE_URGENCY[a.finding.state] - STATE_URGENCY[b.finding.state];
      if (byState !== 0) return byState;
      return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
    });
}
