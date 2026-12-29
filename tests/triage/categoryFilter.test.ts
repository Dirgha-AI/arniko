import { describe, expect, it } from 'vitest';
import type { ContractFinding, PresentFinding, Severity, UnknownFinding } from '../../src/contract/types.js';
import {
  FINDING_CATEGORIES,
  filterFindingsByCategory,
  type FindingCategory,
  type FindingCategoryMetadata,
} from '../../src/triage/categoryFilter.js';

function finding(
  id: string,
  options: { severity?: Severity; category?: string | null } = {},
): PresentFinding {
  return {
    id,
    scanner: 'test-scanner',
    rule: 'test.rule',
    severity: options.severity ?? 'high',
    title: id,
    message: 'A contract finding used to test category filtering.',
    location: null,
    path: null,
    excerpt: null,
    remediation: null,
    cwe: 'CWE-89',
    owasp: null,
    category: options.category ?? null,
    ruleSource: null,
    judgement: {
      verdict: 'present',
      confidence: 'high',
      rule: 'scanner_reported',
      evidence: [{ kind: 'scanner_output', ref: 'test.rule' }],
      model: { agreement: 'none', verdict: null, dissent: [] },
      disagreement: null,
      judges: [],
    },
    suppression: null,
    state: 'present',
    stateSupport: { kind: 'scanner_output', ref: 'test.rule' },
  };
}

function unknownFinding(id: string): UnknownFinding {
  const base = finding(id);
  return {
    ...base,
    state: 'unknown',
    stateSupport: { kind: 'unanalysed', ref: 'unknown: analysis was not run' },
    judgement: { ...base.judgement, verdict: 'unknown', rule: 'unanalysed' },
  };
}

function metadata(entries: ReadonlyArray<readonly [ContractFinding, FindingCategory]>): FindingCategoryMetadata {
  return new Map<ContractFinding, FindingCategory>(entries);
}

describe('filterFindingsByCategory', () => {
  it('combines multiple exact categories with OR and preserves input order', () => {
    const security = finding('fnd_0000000000000001');
    const correctness = finding('fnd_0000000000000002');
    const maintainability = finding('fnd_0000000000000003');
    const uncategorized = finding('fnd_0000000000000004');
    const input = Object.freeze([security, correctness, maintainability, uncategorized]);
    const before = structuredClone(input);
    const selected = Object.freeze(['maintainability', 'security', 'security']);

    const result = filterFindingsByCategory(
      input,
      metadata([
        [security, 'security'],
        [correctness, 'correctness'],
        [maintainability, 'maintainability'],
      ]),
      selected,
    );

    expect(FINDING_CATEGORIES).toEqual(['security', 'correctness', 'maintainability']);
    expect(result.findings).toHaveLength(2);
    expect(result.findings[0]).toBe(security);
    expect(result.findings[1]).toBe(maintainability);
    expect(result.excluded.map((entry) => [entry.finding, entry.reason, entry.category])).toEqual([
      [correctness, 'not_selected', 'correctness'],
      [uncategorized, 'missing_metadata', null],
    ]);
    expect(input).toEqual(before);
    expect(selected).toEqual(['maintainability', 'security', 'security']);
  });

  it('distinguishes missing metadata from an explicit category that did not match', () => {
    const security = finding('fnd_0000000000000001');
    const correctness = finding('fnd_0000000000000002');
    const uncategorized = finding('fnd_0000000000000003');

    const result = filterFindingsByCategory(
      [security, correctness, uncategorized],
      metadata([
        [security, 'security'],
        [correctness, 'correctness'],
      ]),
      ['security'],
    );

    expect(result.findings).toEqual([security]);
    expect(result.excluded).toEqual([
      {
        finding: correctness,
        reason: 'not_selected',
        category: 'correctness',
        explanation: "explicit category 'correctness' is not selected",
      },
      {
        finding: uncategorized,
        reason: 'missing_metadata',
        category: null,
        explanation: 'no explicit category metadata was supplied for this finding',
      },
    ]);
  });

  it('uses only explicit metadata, not severity, state or the free-form contract category', () => {
    const present = finding('fnd_0000000000000001', { severity: 'critical', category: 'security' });
    const unknown = unknownFinding('fnd_0000000000000002');
    const input = [present, unknown];

    const result = filterFindingsByCategory(
      input,
      metadata([
        [present, 'correctness'],
        [unknown, 'maintainability'],
      ]),
      ['security'],
    );

    expect(result.findings).toEqual([]);
    expect(result.excluded.map((entry) => entry.category)).toEqual(['correctness', 'maintainability']);
    expect(input[0]?.state).toBe('present');
    expect(input[1]?.state).toBe('unknown');
    expect(input[1]?.stateSupport).toEqual({ kind: 'unanalysed', ref: 'unknown: analysis was not run' });
  });

  it('keys metadata by object identity rather than joining on finding id', () => {
    const first = finding('fnd_0000000000000001');
    const second = finding('fnd_0000000000000001');

    const result = filterFindingsByCategory(
      [first, second],
      metadata([
        [first, 'security'],
        [second, 'maintainability'],
      ]),
      ['security'],
    );

    expect(result.findings).toEqual([first]);
    expect(result.findings[0]).toBe(first);
    expect(result.excluded[0]?.finding).toBe(second);
    expect(result.excluded[0]?.category).toBe('maintainability');
  });

  it('retains the original finding, evidence and failure objects', () => {
    const base = finding('fnd_0000000000000001');
    const evidence = base.judgement.evidence;
    const failures = Object.freeze([{ kind: 'timeout', reason: 'scanner timed out' }]);
    const original = Object.assign(base, { failures });
    const input = Object.freeze([original]);

    const result = filterFindingsByCategory(input, metadata([[original, 'security']]), ['security']);

    expect(result.findings[0]).toBe(original);
    expect(result.findings[0]?.stateSupport).toBe(base.stateSupport);
    expect(result.findings[0]?.judgement.evidence).toBe(evidence);
    expect(result.findings[0]?.failures).toBe(failures);
    expect(result.excluded).toEqual([]);
    expect(input).toEqual([original]);
  });

  it('treats an empty selection as selecting no entries, with per-entry reasons', () => {
    const categorized = finding('fnd_0000000000000001');
    const uncategorized = finding('fnd_0000000000000002');

    const result = filterFindingsByCategory(
      [categorized, uncategorized],
      metadata([[categorized, 'security']]),
      [],
    );

    expect(result.findings).toEqual([]);
    expect(result.excluded.map((entry) => entry.reason)).toEqual(['not_selected', 'missing_metadata']);
  });

  it.each(['Security', 'security ', ' security', 'style', '', 'SECURITY'])(
    'rejects unsupported selected category %j with TypeError instead of normalizing it',
    (selected) => {
      const target = finding('fnd_0000000000000001');
      const filter = () => filterFindingsByCategory([target], metadata([[target, 'security']]), [selected]);
      expect(filter).toThrow(TypeError);
      expect(filter).toThrow(
        /unsupported finding category selection.*supported categories: security, correctness, maintainability/,
      );
    },
  );

  it('validates all selections before reading metadata', () => {
    const target = finding('fnd_0000000000000001');
    const labels = metadata([[target, 'security']]);
    const unread = new Map(labels);
    unread.has = () => {
      throw new Error('metadata must not be read');
    };
    unread.get = () => {
      throw new Error('metadata must not be read');
    };

    expect(() => filterFindingsByCategory([target], unread, ['security', 'style'])).toThrow(TypeError);
  });

  it.each([
    { name: 'a leading hole', selected: [, 'security'] as string[] },
    { name: 'an interior hole', selected: ['security', , 'correctness'] as string[] },
    { name: 'an explicit undefined entry', selected: ['security', undefined, 'correctness'] as unknown as string[] },
  ])('rejects $name in the selection before reading metadata', ({ selected }) => {
    const target = finding('fnd_0000000000000001');
    expect(() => filterFindingsByCategory([target], metadata([[target, 'security']]), selected)).toThrow(TypeError);
  });

  it.each<[string, unknown]>([
    ['unsupported string', 'style'],
    ['mixed casing', 'Security'],
    ['leading whitespace', ' security'],
    ['trailing whitespace', 'security '],
    ['null', null],
    ['undefined', undefined],
    ['number', 42],
    ['boolean', false],
    ['object containing a supported name', { category: 'security' }],
    ['array containing a supported name', ['security']],
  ])('excludes %s metadata and continues to later valid matches', (_description, unsupported) => {
    const invalid = finding('fnd_0000000000000001');
    const valid = finding('fnd_0000000000000002');
    const labels = new Map<ContractFinding, unknown>([
      [invalid, unsupported],
      [valid, 'security'],
    ]);

    const result = filterFindingsByCategory(
      [invalid, valid],
      labels as FindingCategoryMetadata,
      ['security'],
    );

    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]).toBe(valid);
    expect(result.excluded).toHaveLength(1);
    expect(result.excluded[0]?.finding).toBe(invalid);
    expect(result.excluded[0]?.finding.state).toBe('present');
    expect(result.excluded[0]).toMatchObject({
      finding: invalid,
      reason: 'unsupported_metadata',
      category: null,
    });
    expect(result.excluded[0]?.explanation).toContain('unsupported');
    expect(result.findings.length + result.excluded.length).toBe(2);
  });

  it('distinguishes an absent map entry from explicitly present undefined metadata', () => {
    const missing = finding('fnd_0000000000000001');
    const explicitUndefined = finding('fnd_0000000000000002');
    const valid = finding('fnd_0000000000000003');
    const labels = new Map<ContractFinding, unknown>([
      [explicitUndefined, undefined],
      [valid, 'security'],
    ]);

    const result = filterFindingsByCategory(
      [missing, explicitUndefined, valid],
      labels as FindingCategoryMetadata,
      ['security'],
    );

    expect(result.findings).toEqual([valid]);
    expect(result.excluded.map((entry) => [entry.finding, entry.reason, entry.category])).toEqual([
      [missing, 'missing_metadata', null],
      [explicitUndefined, 'unsupported_metadata', null],
    ]);
  });

  it('returns an empty result for empty input without inventing an explanation', () => {
    expect(filterFindingsByCategory([], new Map(), ['security'])).toEqual({ findings: [], excluded: [] });
  });
});
