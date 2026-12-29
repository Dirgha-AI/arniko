import { describe, expect, it } from 'vitest';
import {
  AUTHOR_CONFIDENCES,
  filterFindingsByAuthorConfidence,
  type AuthorConfidenceContext,
  type AuthorConfidenceContextByFindingId,
  type ConfidenceFilterExclusion,
  type ConfidenceFilterExclusionCode,
  type ConfidenceFilterResult,
  type ContractFinding,
} from '../../src/index.js';

function packageConsumerFinding(id: string, nativeConfidence: 'low' | 'high'): ContractFinding {
  return {
    id,
    scanner: 'package-consumer-fixture',
    rule: 'rule.local.package-consumer',
    severity: 'medium',
    title: 'Package root consumer finding',
    message: 'An actual contract finding used through the package entry point.',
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
      judges: [],
    },
    suppression: null,
    state: 'present',
    stateSupport: { kind: 'scanner_output', ref: `${id}:scanner-output` },
  };
}

describe('package-root confidence filter consumer', () => {
  it('uses the public runtime and types without weakening missing context handling', () => {
    expect(AUTHOR_CONFIDENCES).toEqual(['low', 'medium', 'high']);
    const selected = packageConsumerFinding('fnd_0000000000000101', 'low');
    const missing = packageConsumerFinding('fnd_0000000000000102', 'high');
    const explicit: AuthorConfidenceContext = { kind: 'rule_author', confidence: 'high' };
    const contexts: AuthorConfidenceContextByFindingId = { [selected.id]: explicit };

    const result: ConfidenceFilterResult<ContractFinding> = filterFindingsByAuthorConfidence(
      [selected, missing],
      contexts,
      AUTHOR_CONFIDENCES.filter((confidence) => confidence === 'high'),
    );
    const exclusions: readonly ConfidenceFilterExclusion<ContractFinding>[] = result.exclusions;
    const missingCode: ConfidenceFilterExclusionCode = 'missing_author_confidence';

    expect(result.findings).toEqual([selected]);
    expect(result.findings[0]).toBe(selected);
    expect(exclusions).toHaveLength(1);
    expect(exclusions[0]?.finding).toBe(missing);
    expect(exclusions[0]?.code).toBe(missingCode);
    expect(exclusions[0]?.explanation).toContain('Native judgement confidence is not a substitute');
    expect(missing.judgement.confidence).toBe('high');
  });
});
