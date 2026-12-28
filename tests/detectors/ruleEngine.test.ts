/**
 * Post-scan policy rules.
 *
 * The promises under test: a rules document is validated before it is applied,
 * `suppress` removes only what it matched, `escalate` only ever raises, rules
 * run in order, and a broken document is rejected instead of silently ignored.
 */

import { describe, it, expect } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { applyRules, loadRuleSet, parseRuleSet } from '../../src/detectors/ruleEngine.js';

interface TestFinding {
  tool: string;
  title: string;
  description: string;
  message: string;
  file: string;
  rule: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  metadata?: Record<string, unknown>;
}

function finding(overrides: Partial<TestFinding> = {}): TestFinding {
  const base: TestFinding = {
    tool: 'opengrep',
    title: 'SQL injection',
    description: 'user input reaches a query',
    message: 'SQL injection: user input reaches a query',
    file: 'src/app.py',
    rule: 'python.sqlinjection',
    severity: 'high',
  };
  return { ...base, ...overrides };
}

function rules(text: unknown): ReturnType<typeof parseRuleSet> {
  return parseRuleSet(JSON.stringify(text));
}

describe('rule parsing', () => {
  it('accepts a document with conditions on finding fields', () => {
    const parsed = rules({
      version: 1,
      rules: [
        {
          id: 'fixtures',
          action: 'suppress',
          match: [{ field: 'file', operator: 'contains', value: 'tests/fixtures' }],
        },
      ],
    });

    expect(parsed).toHaveLength(1);
    expect(parsed[0]?.id).toBe('fixtures');
  });

  it('rejects a document that is not JSON', () => {
    expect(() => parseRuleSet('rules: yes')).toThrow(/not valid JSON/);
  });

  it('rejects an unknown version, field or operator', () => {
    expect(() => rules({ version: 2, rules: [] })).toThrow(/invalid/);
    expect(() =>
      rules({
        version: 1,
        rules: [{ id: 'x', action: 'suppress', match: [{ field: 'cve', operator: 'contains', value: 'CVE' }] }],
      })
    ).toThrow(/field/);
    expect(() =>
      rules({
        version: 1,
        rules: [{ id: 'x', action: 'suppress', match: [{ field: 'file', operator: 'wildcard', value: '*' }] }],
      })
    ).toThrow(/operator/);
  });

  it('rejects an escalate rule with no target severity', () => {
    expect(() =>
      rules({ version: 1, rules: [{ id: 'x', action: 'escalate', match: [{ field: 'tool', operator: 'equals', value: 'opengrep' }] }] })
    ).toThrow(/names no severity/);
  });

  it('rejects a rule whose regular expression does not compile', () => {
    expect(() =>
      rules({
        version: 1,
        rules: [{ id: 'x', action: 'suppress', match: [{ field: 'title', operator: 'matches', value: '(' }] }],
      })
    ).toThrow(/not a valid regular expression/);
  });

  it('rejects a rule with no conditions, which would match everything', () => {
    expect(() => rules({ version: 1, rules: [{ id: 'x', action: 'suppress', match: [] }] })).toThrow(
      /invalid/
    );
  });

  it('reads a rules file from disk', () => {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-rules-'));
    const path = join(dir, 'rules.json');
    writeFileSync(
      path,
      JSON.stringify({
        version: 1,
        rules: [{ id: 'fixtures', action: 'suppress', match: [{ field: 'file', operator: 'contains', value: 'fixtures' }] }],
      })
    );

    try {
      expect(loadRuleSet(path)).toHaveLength(1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('applyRules', () => {
  it('leaves findings untouched when nothing matches', () => {
    const findings = [finding()];
    const outcome = applyRules(findings, rules({
      version: 1,
      rules: [{ id: 'django', action: 'suppress', match: [{ field: 'file', operator: 'contains', value: 'django' }] }],
    }));

    expect(outcome.findings).toHaveLength(1);
    expect(outcome.applied).toEqual([]);
  });

  it('suppresses only the findings its conditions match', () => {
    const findings = [
      finding({ file: 'tests/fixtures/key.py', rule: 'secret' }),
      finding({ file: 'src/app.py' }),
    ];

    const outcome = applyRules(findings, rules({
      version: 1,
      rules: [{ id: 'fixtures', action: 'suppress', match: [{ field: 'file', operator: 'contains', value: 'tests/fixtures' }] }],
    }));

    expect(outcome.findings.map((f) => f.file)).toEqual(['src/app.py']);
    expect(outcome.applied).toEqual([{ ruleId: 'fixtures', action: 'suppress', matched: 1 }]);
  });

  it('requires every condition in a rule to match', () => {
    const findings = [finding({ tool: 'opengrep' }), finding({ tool: 'bandit' })];

    const outcome = applyRules(findings, rules({
      version: 1,
      rules: [
        {
          id: 'opengrep-sql',
          action: 'suppress',
          match: [
            { field: 'tool', operator: 'equals', value: 'opengrep' },
            { field: 'title', operator: 'contains', value: 'injection' },
          ],
        },
      ],
    }));

    expect(outcome.findings.map((f) => f.tool)).toEqual(['bandit']);
  });

  it('escalates severity and reports how many findings it raised', () => {
    const findings = [finding({ severity: 'medium' }), finding({ severity: 'low', tool: 'bandit' })];

    const outcome = applyRules(findings, rules({
      version: 1,
      rules: [{ id: 'all-high', action: 'escalate', severity: 'critical', match: [{ field: 'rule', operator: 'contains', value: 'injection' }] }],
    }));

    expect(outcome.findings.map((f) => f.severity)).toEqual(['critical', 'critical']);
    expect(outcome.applied).toEqual([{ ruleId: 'all-high', action: 'escalate', matched: 2 }]);
  });

  it('marks an escalated finding with policyEscalated and preserves its metadata', () => {
    const findings = [finding({ severity: 'medium', metadata: { source: 'test' } })];

    const outcome = applyRules(findings, rules({
      version: 1,
      rules: [{ id: 'all-high', action: 'escalate', severity: 'critical', match: [{ field: 'rule', operator: 'contains', value: 'injection' }] }],
    }));

    expect(outcome.findings[0]?.metadata).toEqual({ source: 'test', policyEscalated: true });
  });

  it('never lowers severity when an escalate rule names a lower level', () => {
    const findings = [finding({ severity: 'critical' })];

    const outcome = applyRules(findings, rules({
      version: 1,
      rules: [{ id: 'soften', action: 'escalate', severity: 'low', match: [{ field: 'tool', operator: 'equals', value: 'opengrep' }] }],
    }));

    expect(outcome.findings[0]?.severity).toBe('critical');
  });

  it('applies rules in file order, each seeing the previous result', () => {
    const findings = [
      finding({ file: 'tests/fixtures/a.py', severity: 'low' }),
      finding({ file: 'src/app.py', severity: 'low' }),
    ];

    const outcome = applyRules(findings, rules({
      version: 1,
      rules: [
        { id: 'drop-fixtures', action: 'suppress', match: [{ field: 'file', operator: 'contains', value: 'fixtures' }] },
        { id: 'raise-rest', action: 'escalate', severity: 'high', match: [{ field: 'severity', operator: 'equals', value: 'low' }] },
      ],
    }));

    expect(outcome.findings).toHaveLength(1);
    expect(outcome.findings[0]?.severity).toBe('high');
    expect(outcome.applied.map((a) => a.ruleId)).toEqual(['drop-fixtures', 'raise-rest']);
  });

  it('matches severity through the normalised scale', () => {
    const findings = [finding({ severity: 'high' }), finding({ severity: 'info' })];

    const outcome = applyRules(findings, rules({
      version: 1,
      rules: [{ id: 'drop-info', action: 'suppress', match: [{ field: 'severity', operator: 'equals', value: 'INFO' }] }],
    }));

    expect(outcome.findings).toHaveLength(1);
    expect(outcome.findings[0]?.severity).toBe('high');
  });

  it('cannot invent a finding on a clean scan', () => {
    const outcome = applyRules([], rules({
      version: 1,
      rules: [{ id: 'anything', action: 'escalate', severity: 'critical', match: [{ field: 'tool', operator: 'contains', value: '' }] }],
    }));

    expect(outcome.findings).toEqual([]);
  });
});
