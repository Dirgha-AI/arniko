/**
 * Policy rules, applied to a comparison.
 *
 * The engine's `applyRules` drops a suppressed finding. That is correct for one
 * scan and wrong for a check: a rule added on the head branch would make every
 * finding it suppresses look like a fix. Here the finding survives as
 * `not_applicable`, so the diff reports a state change with the rule's name on it.
 */

import { describe, expect, it } from 'vitest';
import { applyRulesForCi } from '../../src/ci/rules.js';
import type { PolicyRule } from '../../src/detectors/ruleEngine.js';
import { normaliseScan } from '../../src/contract/normalise.js';
import { JudgementProtocol } from '../../src/judge/protocol.js';
import type { Finding } from '../../src/orchestrator.js';

function finding(overrides: Partial<Finding> = {}): Finding {
  return {
    tool: 'opengrep',
    severity: 'high',
    title: 'SQL injection',
    description: 'user input concatenated into a query',
    message: 'SQL injection: user input concatenated into a query',
    file: 'src/db.ts',
    line: 12,
    ...overrides,
  };
}

const FIXTURES_EXCLUDED: PolicyRule = {
  id: 'fixtures-are-not-secrets',
  action: 'suppress',
  match: [{ field: 'file', operator: 'contains', value: 'tests/fixtures' }],
};

const INJECTION_IS_CRITICAL: PolicyRule = {
  id: 'injection-is-critical',
  action: 'escalate',
  severity: 'critical',
  match: [{ field: 'title', operator: 'matches', value: '\\binjection\\b' }],
};

describe('applying policy rules to a comparison', () => {
  it('keeps a suppressed finding and names the rule, instead of deleting it', async () => {
    const { findings, applied } = applyRulesForCi([finding({ file: 'tests/fixtures/key.env' })], [
      FIXTURES_EXCLUDED,
    ]);

    expect(findings).toHaveLength(1);
    expect(applied).toEqual([{ ruleId: 'fixtures-are-not-secrets', action: 'suppress', matched: 1 }]);

    const document = await normaliseScan(
      { scanId: 'r', status: 'completed', findings, scanners: [] },
      new JudgementProtocol(),
    );
    expect(document.findings[0]?.state).toBe('not_applicable');
    expect(document.findings[0]?.stateSupport).toEqual({
      kind: 'exclusion_rule',
      ref: 'policy:fixtures-are-not-secrets',
    });
  });

  it('escalates severity and only ever upward', () => {
    const { findings } = applyRulesForCi([finding({ severity: 'low' })], [INJECTION_IS_CRITICAL]);
    expect(findings[0]?.severity).toBe('critical');

    const already = applyRulesForCi([finding({ severity: 'critical' })], [
      { ...INJECTION_IS_CRITICAL, severity: 'medium' },
    ]);
    expect(already.findings[0]?.severity).toBe('critical');
  });

  it('leaves a finding no rule matches alone', () => {
    const { findings, applied } = applyRulesForCi([finding()], [FIXTURES_EXCLUDED]);
    expect(applied).toEqual([]);
    expect(findings[0]?.exclusion).toBeUndefined();
  });

  it('does not apply a later rule to a finding an earlier one excluded', () => {
    const { findings, applied } = applyRulesForCi(
      [finding({ file: 'tests/fixtures/x.ts', severity: 'low' })],
      [FIXTURES_EXCLUDED, INJECTION_IS_CRITICAL],
    );
    expect(applied.map((entry) => entry.ruleId)).toEqual(['fixtures-are-not-secrets']);
    expect(findings[0]?.severity).toBe('low');
  });
});
