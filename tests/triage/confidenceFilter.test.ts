import { describe, expect, it } from 'vitest';
import type { Confidence, PresentFinding } from '../../src/contract/types.js';
import {
  AUTHOR_CONFIDENCES,
  filterFindingsByAuthorConfidence,
  type AuthorConfidenceContextByFindingId,
} from '../../src/triage/confidenceFilter.js';

const IDS = {
  first: 'fnd_0000000000000001',
  second: 'fnd_0000000000000002',
  third: 'fnd_0000000000000003',
} as const;

function contractFinding(id: string, nativeConfidence: Confidence = 'high'): PresentFinding {
  return {
    id,
    scanner: 'contract-fixture',
    rule: 'rule.local.example',
    severity: 'medium',
    title: 'Existing contract finding',
    message: 'A complete native finding used to verify identity and retention.',
    location: { file: 'src/example.ts', line: 12, column: 4 },
    path: null,
    excerpt: null,
    remediation: null,
    cwe: 'CWE-000',
    owasp: null,
    category: null,
    ruleSource: null,
    fixes: null,
    judgement: {
      verdict: 'present',
      confidence: nativeConfidence,
      rule: 'scanner_reported',
      evidence: [{ kind: 'scanner_output', ref: `${id}:scanner-output` }],
      model: { agreement: 'none', verdict: null, dissent: [] },
      disagreement: null,
      judges: [
        {
          id: 'judge-fixture',
          kind: 'model',
          version: '1',
          promptHash: 'sha256:prompt',
          responseHash: 'sha256:response',
          verdict: 'present',
          confidence: nativeConfidence,
          evidence: [{ kind: 'scanner_output', ref: `${id}:judge-output` }],
          discarded: true,
          discardedReason: 'judge_failed',
        },
      ],
    },
    suppression: null,
    state: 'present',
    stateSupport: { kind: 'scanner_output', ref: `${id}:scanner-output` },
  };
}

function deepFreeze<T>(value: T): T {
  if (value !== null && typeof value === 'object') {
    for (const nested of Object.values(value)) deepFreeze(nested);
    Object.freeze(value);
  }
  return value;
}

function authorContext(confidence: Confidence): AuthorConfidenceContextByFindingId {
  return { [IDS.first]: { kind: 'rule_author', confidence } };
}

describe('filterFindingsByAuthorConfidence', () => {
  it.each(AUTHOR_CONFIDENCES)('matches exact %s author confidence and excludes other labels', (selected) => {
    const matching = contractFinding(IDS.first);
    const otherLevel = selected === 'high' ? 'low' : 'high';
    const other = contractFinding(IDS.second);
    const contexts: AuthorConfidenceContextByFindingId = {
      [IDS.first]: { kind: 'rule_author', confidence: selected },
      [IDS.second]: { kind: 'rule_author', confidence: otherLevel },
    };

    const result = filterFindingsByAuthorConfidence([matching, other], contexts, [selected]);

    expect(result.findings).toEqual([matching]);
    expect(result.findings[0]).toBe(matching);
    expect(result.exclusions).toHaveLength(1);
    expect(result.exclusions[0]?.finding).toBe(other);
    expect(result.exclusions[0]?.code).toBe('author_confidence_not_selected');
  });

  it('uses OR across multiple selected labels while preserving input order', () => {
    const low = contractFinding(IDS.first);
    const medium = contractFinding(IDS.second);
    const high = contractFinding(IDS.third);
    const contexts: AuthorConfidenceContextByFindingId = {
      [IDS.first]: { kind: 'rule_author', confidence: 'low' },
      [IDS.second]: { kind: 'rule_author', confidence: 'medium' },
      [IDS.third]: { kind: 'rule_author', confidence: 'high' },
    };

    const result = filterFindingsByAuthorConfidence([high, medium, low], contexts, ['low', 'high']);

    expect(result.findings).toEqual([high, low]);
    expect(result.findings[0]).toBe(high);
    expect(result.findings[1]).toBe(low);
    expect(result.exclusions.map((entry) => entry.code)).toEqual(['author_confidence_not_selected']);
    expect(result.exclusions[0]?.finding).toBe(medium);
  });

  it('gives missing author confidence an explained exclusion and never falls back to native confidence', () => {
    const nativeHigh = contractFinding(IDS.first, 'high');

    const result = filterFindingsByAuthorConfidence([nativeHigh], {}, ['high']);

    expect(result.findings).toEqual([]);
    expect(result.exclusions).toHaveLength(1);
    expect(result.exclusions[0]?.finding).toBe(nativeHigh);
    expect(result.exclusions[0]?.code).toBe('missing_author_confidence');
    expect(result.exclusions[0]?.explanation).toContain('Native judgement confidence is not a substitute');
  });

  it.each([
    { context: { kind: 'rule_author', confidence: 'HIGH' }, name: 'an unsupported label' },
    { context: { kind: 'evidence', confidence: 'high' }, name: 'evidence confidence metadata' },
    { context: { kind: 'rule_author' }, name: 'a missing label' },
  ])('keeps $name unmatched with an explained exclusion', ({ context }) => {
    const finding = contractFinding(IDS.first, 'high');
    const contexts = { [IDS.first]: context } as unknown as AuthorConfidenceContextByFindingId;

    const result = filterFindingsByAuthorConfidence([finding], contexts, ['high']);

    expect(result.findings).toEqual([]);
    expect(result.exclusions).toHaveLength(1);
    expect(result.exclusions[0]?.finding).toBe(finding);
    expect(result.exclusions[0]?.code).toBe('unsupported_author_confidence');
    expect(result.exclusions[0]?.explanation).toBeTruthy();
  });

  it('rejects an unsupported selection instead of returning a misleading empty result', () => {
    const finding = contractFinding(IDS.first);

    expect(() =>
      filterFindingsByAuthorConfidence([finding], authorContext('high'), ['certain' as Confidence]),
    ).toThrowError(new TypeError('Unsupported confidence selection: certain; expected low, medium or high'));
  });

  it.each([
    { name: 'a leading hole', selected: [, 'high'] as Confidence[] },
    { name: 'an interior hole', selected: ['low', , 'high'] as Confidence[] },
    { name: 'an explicit undefined entry', selected: ['low', undefined, 'high'] as unknown as Confidence[] },
  ])('rejects $name with an explicit undefined validation error', ({ selected }) => {
    const finding = contractFinding(IDS.first);

    expect(() => filterFindingsByAuthorConfidence([finding], authorContext('high'), selected)).toThrowError(
      new TypeError('Unsupported confidence selection: undefined; expected low, medium or high'),
    );
  });

  it('treats an inherited property id as missing author-confidence metadata', () => {
    const finding = contractFinding('toString');

    const result = filterFindingsByAuthorConfidence([finding], {}, ['high']);

    expect(result.findings).toEqual([]);
    expect(result.exclusions[0]?.finding).toBe(finding);
    expect(result.exclusions[0]?.code).toBe('missing_author_confidence');
  });

  it('matches nothing on an empty selection and explains every exclusion', () => {
    const finding = contractFinding(IDS.first);

    const result = filterFindingsByAuthorConfidence([finding], authorContext('high'), []);

    expect(result.findings).toEqual([]);
    expect(result.exclusions[0]?.finding).toBe(finding);
    expect(result.exclusions[0]?.code).toBe('author_confidence_not_selected');
    expect(result.exclusions[0]?.explanation).toContain('no confidence labels were selected');
  });

  it('preserves actual frozen ContractFinding objects, identity, state, evidence and failures', () => {
    const selectedFinding = deepFreeze(contractFinding(IDS.first, 'low'));
    const omittedFinding = deepFreeze(contractFinding(IDS.second, 'high'));
    const findings = Object.freeze([selectedFinding, omittedFinding]);
    const contexts = Object.freeze({
      [IDS.first]: Object.freeze({ kind: 'rule_author' as const, confidence: 'high' as const }),
      [IDS.second]: Object.freeze({ kind: 'rule_author' as const, confidence: 'low' as const }),
    });
    const before = structuredClone({ findings, contexts });

    const result = filterFindingsByAuthorConfidence(findings, contexts, Object.freeze(['high']));

    expect(result.findings[0]).toBe(selectedFinding);
    expect(result.exclusions[0]?.finding).toBe(omittedFinding);
    expect(result.findings[0]?.stateSupport).toBe(selectedFinding.stateSupport);
    expect(result.findings[0]?.judgement).toBe(selectedFinding.judgement);
    expect(result.findings[0]?.judgement.evidence).toBe(selectedFinding.judgement.evidence);
    expect(result.findings[0]?.judgement.judges).toBe(selectedFinding.judgement.judges);
    expect(result.findings[0]?.judgement.judges[0]?.discardedReason).toBe('judge_failed');
    expect({ findings, contexts }).toEqual(before);
    expect(Object.isFrozen(findings)).toBe(true);
    expect(Object.isFrozen(selectedFinding.judgement.evidence)).toBe(true);
  });
});
