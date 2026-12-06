/**
 * The deterministic severity ranker.
 *
 * Every test states the order and the arithmetic that produced it. A ranker
 * that hides either would be a bare number, which this product does not ship.
 */

import { describe, expect, it } from 'vitest';
import { digest } from '../../src/contract/canonical.js';
import type { CanonicalFinding, CanonicalSource } from '../../src/contract/canonicalFinding.js';
import {
  DEFAULT_RANKER,
  RANKER_SCHEMA,
  RankerConfigError,
  SEVERITY_PRIORITY,
  STATE_PRIORITY,
  parseRankerConfig,
  rankCanonicalFindings,
  type RankerConfig,
} from '../../src/scoring/rank.js';

function claim(overrides: Partial<CanonicalSource> = {}): CanonicalSource {
  return {
    scanner: 'opengrep',
    rule: 'rule-1',
    title: 'A finding',
    message: 'A finding: one description',
    severity: 'medium',
    state: 'present',
    stateSupport: { kind: 'scanner_output', ref: 'scan' },
    path: null,
    location: { file: 'src/app.ts', line: 10, column: null },
    excerpt: null,
    cwe: null,
    owasp: null,
    category: null,
    remediation: null,
    ruleSources: null,
    ...overrides,
  };
}

function finding(id: string, overrides: Partial<CanonicalFinding> = {}, scanner = 'opengrep'): CanonicalFinding {
  const lead = claim({ scanner });
  return {
    id,
    kind: 'code',
    rule: lead.rule,
    title: lead.title,
    message: lead.message,
    severity: lead.severity,
    state: lead.state,
    stateSupport: lead.stateSupport,
    path: lead.path,
    location: lead.location,
    excerpt: lead.excerpt,
    excerptDigest: digest(lead.excerpt),
    cwe: lead.cwe ? [lead.cwe] : [],
    owasp: lead.owasp ? [lead.owasp] : [],
    category: lead.category,
    remediation: lead.remediation,
    sources: [lead],
    ...overrides,
  };
}

function config(rules: RankerConfig['rules'] = []): RankerConfig {
  return { schema: RANKER_SCHEMA, rules };
}

describe('ranking order', () => {
  it('puts the more severe finding first by default', () => {
    const ranked = rankCanonicalFindings([
      finding('cfnd_0000000000000001', { severity: 'low' }),
      finding('cfnd_0000000000000002', { severity: 'critical' }),
      finding('cfnd_0000000000000003', { severity: 'medium' }),
    ]);
    expect(ranked.map((entry) => entry.finding.severity)).toEqual(['critical', 'medium', 'low']);
  });

  it('breaks a severity tie by state urgency', () => {
    const ranked = rankCanonicalFindings([
      finding('cfnd_0000000000000001', { state: 'present' }),
      finding('cfnd_0000000000000002', { state: 'exploitable' }),
      finding('cfnd_0000000000000003', { state: 'unreachable' }),
    ]);
    expect(ranked.map((entry) => entry.finding.state)).toEqual(['exploitable', 'present', 'unreachable']);
  });

  it('survives every finding and keeps one entry per id', () => {
    const findings = [
      finding('cfnd_0000000000000001'),
      finding('cfnd_0000000000000002', { severity: 'info' }),
    ];
    const ranked = rankCanonicalFindings(findings);
    expect(ranked).toHaveLength(findings.length);
    expect(new Set(ranked.map((entry) => entry.id)).size).toBe(findings.length);
  });
});

describe('configured rules', () => {
  it('adds a delta and records the rule that did it', () => {
    const ranked = rankCanonicalFindings(
      [
        finding('cfnd_0000000000000001', { severity: 'medium' }),
        finding('cfnd_0000000000000002', { severity: 'low', location: { file: 'src/payments/charge.ts', line: 4, column: null } }),
      ],
      config([{ id: 'payments-first', when: { pathPrefix: 'src/payments/' }, delta: 500 }]),
    );

    expect(ranked[0]?.finding.id).toBe('cfnd_0000000000000002');
    expect(ranked[0]?.matchedRules).toEqual(['payments-first']);
    expect(ranked[0]?.components.rules).toEqual([{ id: 'payments-first', delta: 500 }]);
    expect(ranked[1]?.matchedRules).toEqual([]);
  });

  it('makes the priority exactly the sum of its recorded components', () => {
    const ranked = rankCanonicalFindings(
      [finding('cfnd_0000000000000001', { severity: 'high', state: 'reachable', cwe: ['CWE-89'] })],
      config([{ id: 'sql', when: { cwe: ['CWE-89'] }, delta: 25 }]),
    );
    const entry = ranked[0];
    expect(entry?.components.severity).toBe(SEVERITY_PRIORITY.high);
    expect(entry?.components.state).toBe(STATE_PRIORITY.reachable);
    expect(entry?.priority).toBe(SEVERITY_PRIORITY.high + STATE_PRIORITY.reachable + 25);
  });

  it('matches each condition it names and only those', () => {
    const target = finding('cfnd_0000000000000001', {
      kind: 'dependency',
      severity: 'high',
      state: 'present',
      rule: 'CVE-2026-1',
      cwe: ['CWE-400'],
    });
    const other = finding(
      'cfnd_0000000000000002',
      {
        kind: 'code',
        state: 'unreachable',
        cwe: ['CWE-89'],
        location: { file: 'app/main.py', line: 1, column: null },
      },
      'bandit',
    );
    const findings = [target, other];
    const matching: Array<[string, RankerConfig['rules'][number]['when']]> = [
      ['kind', { kind: ['dependency'] }],
      ['severity', { severity: ['high'] }],
      ['state', { state: ['present'] }],
      ['cwe', { cwe: ['CWE-400'] }],
      ['rule', { rule: ['CVE-2026-1'] }],
      ['pathPrefix', { pathPrefix: 'src/' }],
      ['scanner', { scanner: ['opengrep'] }],
    ];

    for (const [name, when] of matching) {
      const ranked = rankCanonicalFindings(findings, config([{ id: name, when, delta: 1 }]));
      const matched = ranked.filter((entry) => entry.matchedRules.includes(name)).map((entry) => entry.id);
      expect(matched, name).toEqual(['cfnd_0000000000000001']);
    }
  });

  it('can lower a finding without dropping it', () => {
    const ranked = rankCanonicalFindings(
      [
        finding('cfnd_0000000000000001', { severity: 'critical' }),
        finding('cfnd_0000000000000002', { severity: 'info', location: { file: 'other/app.ts', line: 2, column: null } }),
      ],
      config([{ id: 'test-only', when: { pathPrefix: 'src/' }, delta: -1000 }]),
    );
    expect(ranked.map((entry) => entry.finding.severity)).toEqual(['info', 'critical']);
    expect(ranked).toHaveLength(2);
  });

  it('is deterministic whatever order the findings arrive in', () => {
    const findings = [
      finding('cfnd_0000000000000001', { severity: 'high' }),
      finding('cfnd_0000000000000002', { severity: 'low' }),
      finding('cfnd_0000000000000003', { severity: 'high', state: 'exploitable' }),
    ];
    const rules = config([{ id: 'auth', when: { cwe: ['CWE-89'] }, delta: 10 }]);
    const forward = rankCanonicalFindings(findings, rules).map((entry) => entry.id);
    const reversed = rankCanonicalFindings([...findings].reverse(), rules).map((entry) => entry.id);
    expect(reversed).toEqual(forward);
  });
});

describe('config validation', () => {
  const cases: Array<[string, unknown]> = [
    ['a missing schema', { rules: [] }],
    ['an unknown top-level key', { schema: RANKER_SCHEMA, rules: [], extra: true }],
    ['a duplicate rule id', { schema: RANKER_SCHEMA, rules: [{ id: 'a', when: { kind: ['code'] }, delta: 1 }, { id: 'a', when: { kind: ['iac'] }, delta: 1 }] }],
    ['an unknown rule key', { schema: RANKER_SCHEMA, rules: [{ id: 'a', when: { kind: ['code'] }, delta: 1, score: 2 }] }],
    ['a non-integer delta', { schema: RANKER_SCHEMA, rules: [{ id: 'a', when: { kind: ['code'] }, delta: 1.5 }] }],
    ['a delta past the bound', { schema: RANKER_SCHEMA, rules: [{ id: 'a', when: { kind: ['code'] }, delta: 5000 }] }],
    ['an empty when', { schema: RANKER_SCHEMA, rules: [{ id: 'a', when: {}, delta: 1 }] }],
    ['an unknown kind', { schema: RANKER_SCHEMA, rules: [{ id: 'a', when: { kind: ['binary'] }, delta: 1 }] }],
    ['an unknown condition', { schema: RANKER_SCHEMA, rules: [{ id: 'a', when: { severity: ['high'], colour: ['red'] }, delta: 1 }] }],
    ['an empty condition list', { schema: RANKER_SCHEMA, rules: [{ id: 'a', when: { cwe: [] }, delta: 1 }] }],
    ['a non-object config', []],
    ['a rules value that is not an array', { schema: RANKER_SCHEMA, rules: {} }],
    ['a rule that is not an object', { schema: RANKER_SCHEMA, rules: ['a'] }],
  ];

  for (const [name, value] of cases) {
    it(`rejects ${name}`, () => {
      expect(() => parseRankerConfig(value)).toThrow(RankerConfigError);
    });
  }

  it('accepts the empty config', () => {
    expect(parseRankerConfig(DEFAULT_RANKER)).toEqual(DEFAULT_RANKER);
  });
});

