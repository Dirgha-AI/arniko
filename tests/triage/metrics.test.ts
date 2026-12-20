/**
 * False-merge estimation.
 *
 * The labelled pairs are the corpus's true duplicates and correlations
 * (`same: true`) and its near misses (`same: false`): same package different
 * CVE, same rule different file, same check different resource, different
 * secret. The requirement is a rate below 2% on both the merge relation and
 * the correlation relation.
 *
 * A metric that cannot fail proves nothing, so one case is a known fault: two
 * findings that are identical by fingerprint and labelled different. The
 * estimator must report it and must not meet the requirement.
 */

import { describe, expect, it } from 'vitest';
import { estimateFalseMerge, type LabelledPair } from '../../src/triage/index.js';
import { byMarker, corpus, finding } from './fixtures.js';

function pair(markerA: string, markerB: string, same: boolean, note?: string): LabelledPair {
  const findings = corpus();
  return { a: byMarker(findings, markerA), b: byMarker(findings, markerB), same, note };
}

describe('false merges on labelled pairs', () => {
  const labelled: LabelledPair[] = [
    // True duplicates.
    pair('lodash-trivy', 'lodash-grype', true),
    pair('aws-gitleaks', 'aws-gitleaks-again', true),
    pair('foo-syft', 'foo-cdxgen', true),
    // True correlations.
    pair('sqli-opengrep', 'sqli-bandit', true),
    pair('aws-gitleaks', 'aws-backup', true),
    pair('s3-checkov', 's3-arniko', true),
    pair('lodash-trivy', 'lodash-trivy-web', true),
    // Near misses that must stay apart.
    pair('lodash-trivy', 'lodash-other-cve', false, 'same package, different CVE'),
    pair('sqli-opengrep', 'sqli-elsewhere', false, 'same rule, different file'),
    pair('aws-gitleaks', 'generic-secret', false, 'different secret'),
    pair('s3-checkov', 's3-other-resource', false, 'same check, different resource'),
    pair('assert-bandit', 'sqli-bandit', false, 'different rule and file'),
    pair('foo-syft', 'assert-bandit', false, 'different class'),
  ];

  it('meets the requirement on the labelled corpus', () => {
    const estimate = estimateFalseMerge(labelled);
    expect(estimate.pairs).toBe(13);
    expect(estimate.samePairs).toBe(7);
    expect(estimate.differentPairs).toBe(6);
    expect(estimate.exactMerges).toBe(3);
    expect(estimate.falseMerges).toBe(0);
    expect(estimate.falseMergeRate).toBe(0);
    expect(estimate.correlations).toBe(7);
    expect(estimate.falseCorrelations).toBe(0);
    expect(estimate.falseCorrelationRate).toBe(0);
    expect(estimate.meetsRequirement).toBe(true);
    expect(estimate.failures).toEqual([]);
  });

  it('reports a known false merge instead of passing everything', () => {
    const identical = finding({ tool: 'opengrep', title: 'same', ruleId: 'r', file: 'a.ts', line: 1 });
    const estimate = estimateFalseMerge([{ a: identical, b: { ...identical }, same: false, note: 'planted fault' }]);
    expect(estimate.exactMerges).toBe(1);
    expect(estimate.falseMerges).toBe(1);
    expect(estimate.falseMergeRate).toBe(1);
    expect(estimate.falseCorrelations).toBe(1);
    expect(estimate.meetsRequirement).toBe(false);
    expect(estimate.failures).toEqual([
      { index: 0, relation: 'merge', note: 'planted fault' },
      { index: 0, relation: 'correlation', note: 'planted fault' },
    ]);
  });

  it('holds a rate below the requirement when one fault is diluted by true merges', () => {
    const identical = finding({ tool: 'opengrep', title: 'same', ruleId: 'r', file: 'a.ts', line: 1 });
    const findings = corpus();
    const duplicateA = byMarker(findings, 'lodash-trivy');
    const duplicateB = byMarker(findings, 'lodash-grype');
    const pairs: LabelledPair[] = [
      { a: identical, b: { ...identical }, same: false },
      { a: duplicateA, b: duplicateB, same: true },
      { a: duplicateA, b: duplicateB, same: true },
    ];
    const estimate = estimateFalseMerge(pairs);
    expect(estimate.falseMergeRate).toBeCloseTo(1 / 3, 10);
    expect(estimate.meetsRequirement).toBe(false);
  });

  it('takes the requirement as a parameter', () => {
    const identical = finding({ tool: 'opengrep', title: 'same', ruleId: 'r', file: 'a.ts', line: 1 });
    expect(estimateFalseMerge([{ a: identical, b: { ...identical }, same: false }], { requirement: 2 }).meetsRequirement).toBe(true);
  });
});
