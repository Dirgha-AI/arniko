import { FINDING_STATES, SEVERITIES, type ContractFinding, type Severity } from '../contract/types.js';
import { canonicalSeverityRank } from './severity.js';

/** The local presentation keys; no finding identity is derived or changed. */
export type FindingGroupKey = 'rule' | 'none';
export type FindingGroupSort = 'severity' | 'count';

export interface FindingPresentationOptions {
  /** Exact rule grouping by default; `none` returns one flat list. */
  groupBy?: FindingGroupKey;
  /** Highest severity by default; finding count is valid only for groups. */
  sortBy?: FindingGroupSort;
}

export interface FindingGroup<F extends ContractFinding = ContractFinding> {
  rule: string | null;
  /** The highest severity among the original members, not a new assessment. */
  severity: Severity;
  count: number;
  findings: F[];
}

export type FindingPresentation<F extends ContractFinding = ContractFinding> =
  | { groupBy: 'rule'; groups: FindingGroup<F>[] }
  | { groupBy: 'none'; findings: F[] };

function isMember(values: readonly string[], value: unknown): boolean {
  return typeof value === 'string' && values.includes(value);
}

function validateFinding(finding: ContractFinding, index: number): void {
  if (finding === null || typeof finding !== 'object') {
    throw new TypeError(`findings[${index}] must be a contract finding object`);
  }
  if (typeof finding.id !== 'string' || finding.id.length === 0) {
    throw new TypeError(`findings[${index}].id must be a non-empty stable id`);
  }
  if (finding.rule !== null && typeof finding.rule !== 'string') {
    throw new TypeError(`findings[${index}].rule must be a string or null`);
  }
  if (!isMember(SEVERITIES, finding.severity)) {
    throw new TypeError(`findings[${index}].severity must be one of ${SEVERITIES.join(', ')}`);
  }
  if (!isMember(FINDING_STATES, finding.state)) {
    throw new TypeError(`findings[${index}].state must be one of ${FINDING_STATES.join(', ')}`);
  }
}

function compareText(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

/** Group keys are unique; null sorts deterministically before string ids. */
function compareRules(left: string | null, right: string | null): number {
  if (left === null) return -1;
  if (right === null) return 1;
  return compareText(left, right);
}

function compareFindings(left: ContractFinding, right: ContractFinding): number {
  return canonicalSeverityRank(right.severity) - canonicalSeverityRank(left.severity) || compareText(left.id, right.id);
}

/**
 * Groups and sorts existing contract findings without cloning or changing them.
 * Runtime fields needed for presentation are checked rather than defaulted.
 */
export function presentFindings<F extends ContractFinding>(
  findings: readonly F[],
  options: FindingPresentationOptions = {},
): FindingPresentation<F> {
  if (!Array.isArray(findings)) throw new TypeError('findings must be an array');
  const groupBy = options.groupBy ?? 'rule';
  const sortBy = options.sortBy ?? 'severity';
  if (groupBy !== 'rule' && groupBy !== 'none') throw new TypeError('groupBy must be rule or none');
  if (sortBy !== 'severity' && sortBy !== 'count') throw new TypeError('sortBy must be severity or count');
  if (groupBy === 'none' && sortBy === 'count') {
    throw new TypeError('count ordering is unavailable for an ungrouped presentation');
  }

  for (const [index, finding] of findings.entries()) validateFinding(finding, index);

  if (groupBy === 'none') return { groupBy, findings: [...findings].sort(compareFindings) };

  const byRule = new Map<string | null, FindingGroup<F>>();
  for (const finding of findings) {
    const group = byRule.get(finding.rule);
    if (!group) {
      byRule.set(finding.rule, {
        rule: finding.rule,
        severity: finding.severity,
        count: 1,
        findings: [finding],
      });
      continue;
    }
    group.findings.push(finding);
    group.count += 1;
    if (canonicalSeverityRank(finding.severity) > canonicalSeverityRank(group.severity)) {
      group.severity = finding.severity;
    }
  }

  const groups = [...byRule.values()];
  for (const group of groups) group.findings.sort(compareFindings);
  groups.sort((left, right) => {
    const byCount = sortBy === 'count' ? right.count - left.count : 0;
    return byCount ||
      canonicalSeverityRank(right.severity) - canonicalSeverityRank(left.severity) ||
      compareRules(left.rule, right.rule);
  });
  return { groupBy, groups };
}
