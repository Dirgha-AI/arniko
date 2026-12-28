/**
 * Post-scan policy rules.
 *
 * A rules file reclassifies or drops findings after the scanners have run. It
 * cannot invent a finding: rules only see what a scanner reported, so an
 * empty scan stays empty. Two actions exist because two decisions exist —
 * `suppress` drops a finding, `escalate` raises its severity — and nothing else
 * is offered until something needs it.
 *
 * Format (JSON, validated by the schema in this file):
 *
 * ```json
 * {
 *   "version": 1,
 *   "rules": [
 *     {
 *       "id": "fixtures-are-not-secrets",
 *       "description": "Test fixtures contain deliberately fake credentials",
 *       "action": "suppress",
 *       "match": [{ "field": "file", "operator": "contains", "value": "tests/fixtures" }]
 *     },
 *     {
 *       "id": "no-eval-in-src",
 *       "action": "escalate",
 *       "severity": "critical",
 *       "match": [
 *         { "field": "tool", "operator": "equals", "value": "opengrep" },
 *         { "field": "title", "operator": "matches", "value": "\\beval\\b" }
 *       ]
 *     }
 *   ]
 * }
 * ```
 *
 * Every condition in a rule must match. Rules apply in file order, each one
 * seeing the output of the previous, and `escalate` only ever raises severity.
 * A rules file that does not validate fails the scan instead of leaving the
 * operator believing a policy applied when it did not.
 */

import { readFileSync } from 'fs';
import { z } from 'zod';
import { normaliseSeverity, severityRank } from '../scanners/contract.js';
import type { ScanSeverity } from '../types/index.js';

const ConditionSchema = z.object({
  field: z.enum(['tool', 'title', 'description', 'message', 'file', 'rule', 'severity']),
  operator: z.enum([
    'contains',
    'not_contains',
    'matches',
    'equals',
    'gt',
    'lt',
    'starts_with',
    'ends_with',
  ]),
  value: z.union([z.string(), z.number()]),
});

const RuleSchema = z
  .object({
    id: z.string().min(1),
    description: z.string().optional(),
    action: z.enum(['suppress', 'escalate']),
    severity: z.enum(['critical', 'high', 'medium', 'low', 'info']).optional(),
    match: z.array(ConditionSchema).min(1),
  })
  .superRefine((rule, ctx) => {
    if (rule.action === 'escalate' && !rule.severity) {
      ctx.addIssue({
        code: 'custom',
        message: `rule '${rule.id}' escalates but names no severity`,
      });
    }
    rule.match.forEach((condition, index) => {
      if (condition.operator !== 'matches') return;
      try {
        new RegExp(String(condition.value));
      } catch (error) {
        ctx.addIssue({
          code: 'custom',
          message: `rule '${rule.id}' match[${index}] is not a valid regular expression: ${
            error instanceof Error ? error.message : String(error)
          }`,
        });
      }
    });
  });

const RuleSetSchema = z.object({
  version: z.literal(1),
  rules: z.array(RuleSchema),
});

export type PolicyCondition = z.infer<typeof ConditionSchema>;
export type PolicyRule = z.infer<typeof RuleSchema>;

/** The fields a rule can match on. */
export interface PolicyInput {
  tool?: string;
  title?: string;
  description?: string;
  message?: string;
  file?: string;
  rule?: string;
  severity: ScanSeverity | string;
  metadata?: Record<string, unknown>;
}

export interface RuleApplication {
  ruleId: string;
  action: 'suppress' | 'escalate';
  matched: number;
}

/** A finding a `suppress` rule removed, with the rule that removed it. */
export interface Suppressed<T> {
  finding: T;
  ruleId: string;
}

export interface PolicyOutcome<T> {
  findings: T[];
  applied: RuleApplication[];
  /**
   * What the suppressions removed, in the order they were removed. A policy that
   * drops a finding silently is indistinguishable from a scanner that never
   * reported it, so the excluded findings travel with the outcome and a caller
   * can record them as `not_applicable` rather than lose them.
   */
  suppressed: Suppressed<T>[];
}

/** Parses and validates a rules document. Throws with every problem listed. */
export function parseRuleSet(text: string): PolicyRule[] {
  let document: unknown;
  try {
    document = JSON.parse(text);
  } catch (error) {
    throw new Error(
      `policy rules are not valid JSON: ${error instanceof Error ? error.message : String(error)}`
    );
  }

  const parsed = RuleSetSchema.safeParse(document);
  if (!parsed.success) {
    const problems = parsed.error.issues
      .map((issue) => `${issue.path.join('.') || '<root>'}: ${issue.message}`)
      .join('; ');
    throw new Error(`policy rules are invalid: ${problems}`);
  }

  return parsed.data.rules;
}

/** Reads and validates a rules file. */
export function loadRuleSet(filePath: string): PolicyRule[] {
  return parseRuleSet(readFileSync(filePath, 'utf8'));
}

/**
 * Marks a finding a policy rule escalated, preserving unrelated metadata.
 * Shared by the scan engine and the pull-request check so both surfaces agree
 * on what an escalated finding carries.
 */
export function markPolicyEscalated<T extends { metadata?: Record<string, unknown> }>(finding: T): T {
  finding.metadata = { ...(finding.metadata ?? {}), policyEscalated: true };
  return finding;
}

/**
 * Applies rules in order. Findings are returned in their original order;
 * ordering is the risk model's job, not the policy's.
 */
export function applyRules<T extends PolicyInput>(
  findings: T[],
  rules: PolicyRule[]
): PolicyOutcome<T> {
  let kept = [...findings];
  const applied: RuleApplication[] = [];
  const suppressed: Suppressed<T>[] = [];

  for (const rule of rules) {
    const matching = kept.filter((finding) => ruleMatches(finding, rule));
    if (matching.length === 0) continue;

    applied.push({ ruleId: rule.id, action: rule.action, matched: matching.length });

    if (rule.action === 'suppress') {
      const dropped = new Set(matching);
      for (const finding of matching) suppressed.push({ finding, ruleId: rule.id });
      kept = kept.filter((finding) => !dropped.has(finding));
      continue;
    }

    const target = normaliseSeverity(rule.severity);
    for (const finding of matching) {
      if (severityRank(target) > severityRank(normaliseSeverity(finding.severity))) {
        finding.severity = target;
      }
      markPolicyEscalated(finding);
    }
  }

  return { findings: kept, applied, suppressed };
}

/**
 * Whether one finding satisfies every condition in a rule. Exported because the
 * pull-request check applies the same rules while keeping the findings they
 * exclude, which `applyRules` cannot do without dropping them.
 */
export function ruleMatches(finding: PolicyInput, rule: PolicyRule): boolean {
  return rule.match.every((condition) => matches(finding, condition));
}

function matches(finding: PolicyInput, condition: PolicyCondition): boolean {
  const raw = fieldValue(finding, condition.field);
  if (raw === undefined || raw === null) return false;

  const text = String(raw);
  const value = condition.value;

  switch (condition.operator) {
    case 'contains':
      return text.includes(String(value));
    case 'not_contains':
      return !text.includes(String(value));
    case 'matches':
      return new RegExp(String(value)).test(text);
    case 'equals':
      return text.toLowerCase() === String(value).toLowerCase();
    case 'gt':
      return Number(raw) > Number(value);
    case 'lt':
      return Number(raw) < Number(value);
    case 'starts_with':
      return text.startsWith(String(value));
    case 'ends_with':
      return text.endsWith(String(value));
    default:
      return false;
  }
}

function fieldValue(finding: PolicyInput, field: PolicyCondition['field']): string | undefined {
  switch (field) {
    case 'tool':
      return finding.tool;
    case 'title':
      return finding.title;
    case 'description':
      return finding.description;
    case 'message':
      return finding.message;
    case 'file':
      return finding.file;
    case 'rule':
      return finding.rule;
    case 'severity':
      return normaliseSeverity(finding.severity);
    default:
      return undefined;
  }
}
