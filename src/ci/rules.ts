/**
 * Policy rules, applied to a comparison rather than to one scan.
 *
 * `src/detectors/ruleEngine.ts` drops a suppressed finding. That is right for a
 * single scan and wrong for a pull request check: a rule added on the head
 * branch would make every finding it suppresses look like a fix, exactly the
 * conflation this command exists to remove. Here a suppressed finding is kept as
 * `not_applicable` with the rule that excluded it, so the diff reports a state
 * change ("the policy now excludes this") instead of a resolution, and SARIF has
 * a policy rule to point at when code scanning is told to suppress an alert.
 *
 * Escalation matches the engine: rules apply in file order, each seeing the
 * previous one's output, and severity only ever rises.
 */

import { normaliseSeverity, severityRank } from '../scanners/contract.js';
import { markPolicyEscalated, ruleMatches, type PolicyRule } from '../detectors/ruleEngine.js';
import type { Finding } from '../orchestrator.js';
import type { Citation } from '../contract/types.js';
import type { ContractFindingInput } from '../contract/normalise.js';

export interface RuleApplication {
  ruleId: string;
  action: 'suppress' | 'escalate';
  matched: number;
}

export interface AppliedRules {
  findings: ContractFindingInput[];
  applied: RuleApplication[];
}

/**
 * Applies the rules to a scan's findings, keeping suppressed ones with the
 * exclusion citation that makes them `not_applicable`.
 */
export function applyRulesForCi(findings: Finding[], rules: PolicyRule[]): AppliedRules {
  const prepared: ContractFindingInput[] = findings.map((finding) => ({ ...finding }));
  const excluded = new Set<ContractFindingInput>();
  const applied: RuleApplication[] = [];

  for (const rule of rules) {
    const matching = prepared.filter(
      (finding) => !excluded.has(finding) && ruleMatches(finding, rule),
    );
    if (matching.length === 0) continue;
    applied.push({ ruleId: rule.id, action: rule.action, matched: matching.length });

    if (rule.action === 'suppress') {
      const citation: Citation = { kind: 'exclusion_rule', ref: `policy:${rule.id}` };
      for (const finding of matching) {
        excluded.add(finding);
        finding.exclusion = citation;
        // The resolver reads a proof before it reads an exclusion, so an
        // excluded finding that carried one would keep its state and the rule
        // would silently not apply. A proof for a finding the policy has taken
        // out of scope is no longer a claim we make.
        delete finding.proof;
      }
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

  return { findings: prepared, applied };
}
