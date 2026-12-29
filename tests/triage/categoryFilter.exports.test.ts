import { describe, expect, it } from 'vitest';
import {
  FINDING_CATEGORIES,
  filterFindingsByCategory,
  type CategoryExclusionReason,
  type CategoryFilterExclusion,
  type CategoryFilterResult,
  type ContractFinding,
  type FindingCategory,
  type FindingCategoryMetadata,
} from '../../src/index.js';

function finding(id: string): ContractFinding {
  return {
    id,
    scanner: 'test-scanner',
    rule: 'test.rule',
    severity: 'high',
    title: id,
    message: 'A contract finding used to test the package-root category API.',
    location: null,
    path: null,
    excerpt: null,
    remediation: null,
    cwe: null,
    owasp: null,
    category: null,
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

describe('package-root finding category API', () => {
  it('supports runtime and type consumers through the public entry', () => {
    const original = finding('fnd_0000000000000001');
    const uncategorized = finding('fnd_0000000000000002');
    const selected: FindingCategory = 'security';
    const metadata: FindingCategoryMetadata = new Map<ContractFinding, FindingCategory>([[original, selected]]);

    const result: CategoryFilterResult = filterFindingsByCategory(
      [original, uncategorized],
      metadata,
      [selected],
    );
    const exclusion: CategoryFilterExclusion | undefined = result.excluded[0];
    const reason: CategoryExclusionReason | undefined = exclusion?.reason;

    expect(FINDING_CATEGORIES).toEqual(['security', 'correctness', 'maintainability']);
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]).toBe(original);
    expect(exclusion?.finding).toBe(uncategorized);
    expect(reason).toBe('missing_metadata');
  });
});
