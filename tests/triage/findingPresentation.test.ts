import { describe, expect, expectTypeOf, it } from 'vitest';
import type {
  ContractFinding,
  PresentFinding,
  Severity,
  UnknownFinding,
} from '../../src/contract/types.js';
import type {
  FindingGroup,
  FindingGroupKey,
  FindingGroupSort,
  FindingPresentation,
  FindingPresentationOptions,
} from '../../src/index.js';
import { presentFindings } from '../../src/triage/findingPresentation.js';

function finding(id: string, rule: string | null, severity: Severity): PresentFinding {
  const support = { kind: 'scanner_output' as const, ref: `evidence:${id}` };
  return {
    id,
    scanner: 'test-scanner',
    rule,
    severity,
    title: `title:${id}`,
    message: `message:${id}`,
    location: null,
    path: null,
    excerpt: `excerpt:${id}`,
    remediation: null,
    cwe: null,
    owasp: null,
    category: null,
    ruleSource: null,
    state: 'present',
    stateSupport: support,
    judgement: {
      verdict: 'present',
      confidence: 'high',
      rule: 'scanner_reported',
      evidence: [support],
      model: { agreement: 'none', verdict: null, dissent: [] },
      disagreement: null,
      judges: [],
    },
    suppression: null,
  };
}

function grouped(findings: readonly ContractFinding[], options: FindingPresentationOptions = {}) {
  const presentation = presentFindings(findings, options);
  if (presentation.groupBy !== 'rule') throw new TypeError('expected rule groups');
  return presentation.groups;
}

describe('finding presentation grouping', () => {
  it('groups exact rule ids by default, keeping near-miss prefixes and null apart', () => {
    const exact = finding('fnd_exact', 'security.sql', 'high');
    const prefix = finding('fnd_prefix', 'security.sql.extra', 'critical');
    const nullRule = finding('fnd_null', null, 'medium');
    const nullText = finding('fnd_null_text', 'null', 'low');

    const input = [prefix, nullText, exact, nullRule];
    const originalOrder = [...input];
    const groups = grouped(input);
    expect(groups.map((group) => group.rule)).toEqual([
      'security.sql.extra',
      'security.sql',
      null,
      'null',
    ]);
    expect(groups.map((group) => group.findings[0])).toEqual([prefix, exact, nullRule, nullText]);
    expect(groups[1]?.findings[0]).toBe(exact);
    expect(groups[2]?.findings[0]).toBe(nullRule);
    expect(input).toEqual(originalOrder);
  });

  it('ranks groups by their most severe member and breaks ties by exact rule', () => {
    const groups = grouped([
      finding('fnd_low', 'low-rule', 'low'),
      finding('fnd_high', 'z-high-rule', 'high'),
      finding('fnd_null', null, 'high'),
      finding('fnd_critical_member', 'mixed-rule', 'critical'),
      finding('fnd_info_member', 'mixed-rule', 'info'),
      finding('fnd_a_high', 'a-high-rule', 'high'),
    ]);

    expect(groups.map((group) => group.rule)).toEqual([
      'mixed-rule',
      null,
      'a-high-rule',
      'z-high-rule',
      'low-rule',
    ]);
    expect(groups.map((group) => group.severity)).toEqual([
      'critical',
      'high',
      'high',
      'high',
      'low',
    ]);
  });

  it('can rank groups by finding count, then severity and exact rule', () => {
    const groups = grouped(
      [
        finding('fnd_solo', 'solo-critical', 'critical'),
        finding('fnd_b1', 'b-pair', 'high'),
        finding('fnd_a1', 'a-pair', 'high'),
        finding('fnd_b2', 'b-pair', 'low'),
        finding('fnd_a2', 'a-pair', 'medium'),
        finding('fnd_c1', 'c-pair', 'low'),
        finding('fnd_c2', 'c-pair', 'info'),
      ],
      { sortBy: 'count' },
    );

    expect(groups.map((group) => [group.rule, group.count])).toEqual([
      ['a-pair', 2],
      ['b-pair', 2],
      ['c-pair', 2],
      ['solo-critical', 1],
    ]);
  });

  it('sorts each group by descending severity and ascending stable finding id', () => {
    const groups = grouped([
      finding('fnd_z_high', 'rule', 'high'),
      finding('fnd_info', 'rule', 'info'),
      finding('fnd_a_high', 'rule', 'high'),
      finding('fnd_critical', 'rule', 'critical'),
    ]);
    expect(groups[0]?.findings.map((entry) => entry.id)).toEqual([
      'fnd_critical',
      'fnd_a_high',
      'fnd_z_high',
      'fnd_info',
    ]);
  });

  it('produces the same presentation when the input order reverses', () => {
    const input = [
      finding('fnd_b', 'b-rule', 'high'),
      finding('fnd_a', 'a-rule', 'high'),
      finding('fnd_c', 'a-rule', 'critical'),
      finding('fnd_null', null, 'high'),
    ];
    expect(grouped([...input].reverse())).toEqual(grouped(input));
    expect(grouped([...input].reverse(), { sortBy: 'count' })).toEqual(
      grouped(input, { sortBy: 'count' }),
    );
  });
});

describe('ungrouped finding presentation', () => {
  it('returns a flat severity-and-id ordered list without changing objects or input', () => {
    const low = finding('fnd_low', 'rule', 'low');
    const high = finding('fnd_high', 'other-rule', 'high');
    const critical = finding('fnd_critical', null, 'critical');
    const input = [low, critical, high];
    const before = structuredClone(input);
    const originalEvidence = high.judgement.evidence;

    const presentation = presentFindings(input, { groupBy: 'none' });
    expect(presentation.groupBy).toBe('none');
    if (presentation.groupBy !== 'none') throw new TypeError('expected no groups');
    expect(presentation.findings.map((entry) => entry.id)).toEqual([
      'fnd_critical',
      'fnd_high',
      'fnd_low',
    ]);
    expect(presentation.findings[0]).toBe(critical);
    expect(presentation.findings[1]).toBe(high);
    expect(presentation.findings[2]).toBe(low);
    expect(high.judgement.evidence).toBe(originalEvidence);
    expect(input).toEqual(before);
    expect(input.map((entry) => entry.id)).toEqual(['fnd_low', 'fnd_critical', 'fnd_high']);
  });

  it('rejects count ordering when there are no groups to count', () => {
    expect(() => presentFindings([], { groupBy: 'none', sortBy: 'count' })).toThrow(TypeError);
    expect(() => presentFindings([], { groupBy: 'none', sortBy: 'count' })).toThrow(
      /count.*ungrouped/i,
    );
  });

  it('distinguishes an empty grouped presentation from an ungrouped one', () => {
    expect(presentFindings([])).toEqual({ groupBy: 'rule', groups: [] });
    expect(presentFindings([], { groupBy: 'none' })).toEqual({ groupBy: 'none', findings: [] });
  });
});

describe('malformed runtime findings', () => {
  function malformed(patch: Record<string, unknown>): ContractFinding {
    return { ...finding('fnd_valid', 'rule', 'high'), ...patch } as ContractFinding;
  }

  it('rejects a missing or invalid state rather than presenting it as zero findings', () => {
    expect(() => presentFindings([malformed({ state: undefined })])).toThrow(/0.*state/i);
    expect(() => presentFindings([malformed({ state: 'failed' })])).toThrow(TypeError);
  });

  it('rejects missing or non-contract severity instead of assuming info or unknown', () => {
    expect(() => presentFindings([malformed({ severity: undefined })])).toThrow(/0.*severity/i);
    expect(() => presentFindings([malformed({ severity: 'unknown' })])).toThrow(TypeError);
  });

  it('rejects an absent rule or id rather than coercing either one', () => {
    expect(() => presentFindings([malformed({ rule: undefined })])).toThrow(/0.*rule/i);
    expect(() => presentFindings([malformed({ id: undefined })])).toThrow(/0.*id/i);
    expect(() => presentFindings([malformed({ id: '' })])).toThrow(TypeError);
  });

  it('rejects null findings and null required fields instead of coercing them', () => {
    const invalid = [
      null,
      malformed({ id: null }),
      malformed({ severity: null }),
      malformed({ state: null }),
    ] as unknown as ContractFinding[];
    for (const entry of invalid) expect(() => presentFindings([entry])).toThrow(TypeError);
  });
});

describe('presentation runtime edge cases', () => {
  it('rejects non-array inputs and unsupported grouping or sorting values', () => {
    for (const input of [null, {}, 'findings']) {
      expect(() =>
        presentFindings(input as unknown as ContractFinding[]),
      ).toThrow(TypeError);
    }
    expect(() =>
      presentFindings([], { groupBy: 'prefix' } as unknown as FindingPresentationOptions),
    ).toThrow(TypeError);
    expect(() =>
      presentFindings([], { sortBy: 'score' } as unknown as FindingPresentationOptions),
    ).toThrow(TypeError);
  });

  it('keeps duplicate ids distinct and stable when all ordering keys tie', () => {
    const first = { ...finding('fnd_same', 'rule', 'high'), excerpt: 'first' };
    const second = { ...finding('fnd_same', 'rule', 'high'), excerpt: 'second' };
    const members = grouped([first, second])[0]?.findings;
    expect(members).toHaveLength(2);
    expect(members?.[0]).toBe(first);
    expect(members?.[1]).toBe(second);
  });

  it('preserves a valid unknown state and its evidence object', () => {
    const support = { kind: 'unanalysed' as const, ref: 'unknown:route-unavailable' };
    const unknown: UnknownFinding = {
      ...finding('fnd_unknown', 'rule', 'high'),
      state: 'unknown',
      stateSupport: support,
    };
    const result = presentFindings([unknown], { groupBy: 'none' });
    expect(result.groupBy).toBe('none');
    if (result.groupBy !== 'none') throw new TypeError('expected no groups');
    expect(result.findings[0]).toBe(unknown);
    expect(result.findings[0]?.state).toBe('unknown');
    expect(result.findings[0]?.stateSupport).toBe(support);
  });
});

describe('package-root finding presentation', () => {
  it('exports the runtime function and all five public presentation types', async () => {
    const root = await import('../../src/index.js');
    const groupBy: FindingGroupKey = 'rule';
    const sortBy: FindingGroupSort = 'count';
    const options: FindingPresentationOptions = { groupBy, sortBy };
    const original = finding('fnd_root', 'rule', 'high');
    const result: FindingPresentation<PresentFinding> = root.presentFindings([original], options);
    expectTypeOf(result).toMatchTypeOf<FindingPresentation<PresentFinding>>();
    expect(result.groupBy).toBe('rule');
    if (result.groupBy !== 'rule') throw new TypeError('expected rule groups');
    const group: FindingGroup<PresentFinding> = result.groups[0]!;
    expect(group.findings[0]).toBe(original);
  });
});
