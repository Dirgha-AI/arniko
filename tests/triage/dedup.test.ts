/**
 * Dedup and correlation on the fixture corpus.
 *
 * The numbers are pinned: 32 findings in, 22 out, 10 merged (31.25% reduction),
 * five correlation groups over thirteen findings. A change that moves any of
 * them has to say why in its own test.
 */

import { describe, expect, it } from 'vitest';
import { deduplicate, fingerprintFinding } from '../../src/triage/index.js';
import { byMarker, corpus } from './fixtures.js';

type Result = ReturnType<typeof deduplicate>;

/** The output row a marker's identity produced, merged or not. */
function rowFor(result: Result, marker: string): Result['findings'][number] {
  const key = fingerprintFinding(byMarker(corpus(), marker)).key;
  const row = result.findings.find((entry) => entry.fingerprint === key);
  if (!row) throw new Error(`no row for ${marker}`);
  return row;
}

describe('measuring the pass', () => {
  it('reports the pinned before/after counts', () => {
    const { metrics } = deduplicate(corpus());
    expect(metrics.input).toBe(32);
    expect(metrics.output).toBe(22);
    expect(metrics.merged).toBe(10);
    expect(metrics.reduction).toBeCloseTo(0.3125, 10);
    expect(metrics.correlatedGroups).toBe(5);
    expect(metrics.correlatedFindings).toBe(13);
  });

  it('breaks the reduction down by class', () => {
    const { metrics } = deduplicate(corpus());
    expect(metrics.byClass.secret).toEqual({ input: 6, output: 4, merged: 2 });
    expect(metrics.byClass.vulnerability).toEqual({ input: 8, output: 5, merged: 3 });
    expect(metrics.byClass.sast).toEqual({ input: 10, output: 7, merged: 3 });
    expect(metrics.byClass.iac).toEqual({ input: 5, output: 4, merged: 1 });
    expect(metrics.byClass.sbom).toEqual({ input: 3, output: 2, merged: 1 });
    expect(metrics.byClass.other).toEqual({ input: 0, output: 0, merged: 0 });
  });
});

describe('merging', () => {
  it('merges exact duplicates across tools and keeps every source', () => {
    const result = deduplicate(corpus());
    const row = rowFor(result, 'lodash-trivy');
    expect(row.mergedCount).toBe(3);
    expect(row.sources).toEqual(['grype', 'trivy']);
    expect(row.finding.metadata?.['mergedSources']).toEqual(['grype', 'trivy']);
    expect(row.finding.metadata?.['mergedFindingCount']).toBe(3);
  });

  it('merges one CVE written in two cases', () => {
    const result = deduplicate(corpus());
    expect(rowFor(result, 'lodash-trivy').fingerprint).toBe(rowFor(result, 'lodash-lowercase-rule').fingerprint);
  });

  it('never lowers a merged finding below the most severe member', () => {
    const result = deduplicate(corpus());
    // trivy said high, grype said medium; the merged row is high.
    expect(rowFor(result, 'lodash-trivy').severity).toBe('high');
  });

  it('merges a secret sighting without carrying the value', () => {
    const result = deduplicate(corpus());
    const row = rowFor(result, 'aws-gitleaks');
    expect(row.mergedCount).toBe(2);
    expect(JSON.stringify(result)).not.toMatch(/AKIA|secret-value/);
  });
});

describe('correlating without merging', () => {
  it('relates one SQL injection from two engines, keeping both rows', () => {
    const result = deduplicate(corpus());
    const left = rowFor(result, 'sqli-opengrep');
    const right = rowFor(result, 'sqli-bandit');
    expect(left.id).not.toBe(right.id);
    expect(left.correlationId).not.toBeNull();
    expect(left.correlationId).toBe(right.correlationId);
    expect(left.related).toEqual([right.id]);
    expect(left.mergedCount).toBe(1);
    // The bandit rule was reported twice, so its row stands for both reports.
    expect(right.mergedCount).toBe(2);
  });

  it('relates one secret in two files but keeps both addresses', () => {
    const result = deduplicate(corpus());
    const original = rowFor(result, 'aws-gitleaks');
    const backup = rowFor(result, 'aws-backup');
    const trufflehog = rowFor(result, 'aws-trufflehog');
    expect(new Set([original.id, backup.id, trufflehog.id]).size).toBe(3);
    expect(new Set([original.correlationId, backup.correlationId, trufflehog.correlationId]).size).toBe(1);
    expect(original.related.sort()).toEqual([backup.id, trufflehog.id].sort());
  });

  it('relates one CVE across files and versions', () => {
    const result = deduplicate(corpus());
    const row = rowFor(result, 'lodash-trivy');
    expect(row.related).toHaveLength(2);
    const newer = rowFor(result, 'lodash-newer-version');
    expect(newer.fingerprint).not.toBe(row.fingerprint);
    expect(newer.correlationId).toBe(row.correlationId);
  });

  it('does not relate a different CVE for the same package', () => {
    const result = deduplicate(corpus());
    expect(rowFor(result, 'lodash-other-cve').correlationId).toBeNull();
    expect(rowFor(result, 'lodash-second-cve').correlationId).toBeNull();
  });

  it('does not relate a different secret', () => {
    const result = deduplicate(corpus());
    expect(rowFor(result, 'generic-secret').correlationId).toBeNull();
  });

  it('does not relate another resource with the same check', () => {
    const result = deduplicate(corpus());
    expect(rowFor(result, 's3-other-resource').correlationId).toBeNull();
  });
});

describe('merge modes', () => {
  it('none keeps every finding and merges nothing', () => {
    const result = deduplicate(corpus(), { merge: 'none' });
    expect(result.metrics.input).toBe(32);
    expect(result.metrics.output).toBe(32);
    expect(result.findings.every((row) => row.mergedCount === 1)).toBe(true);
  });

  it('cross-tool merges only groups more than one tool reported', () => {
    const all = deduplicate(corpus());
    const crossTool = deduplicate(corpus(), { merge: 'cross-tool' });
    expect(crossTool.metrics.merged).toBeGreaterThan(0);
    expect(crossTool.metrics.merged).toBeLessThan(all.metrics.merged);
    for (const row of crossTool.findings) {
      if (row.mergedCount > 1) expect(row.sources.length).toBeGreaterThan(1);
    }
  });

  it('can skip correlation', () => {
    const result = deduplicate(corpus(), { correlate: false });
    expect(result.correlations).toEqual([]);
    expect(result.findings.every((row) => row.correlationId === null)).toBe(true);
  });
});

describe('determinism', () => {
  it('returns the same rows and ids for a reversed corpus', () => {
    const forward = deduplicate(corpus());
    const backward = deduplicate([...corpus()].reverse());
    const ids = (result: Result) => result.findings.map((row) => row.id).sort();
    expect(ids(backward)).toEqual(ids(forward));
    expect(backward.metrics).toEqual(forward.metrics);
    expect(backward.correlations.map((group) => group.correlationKey).sort()).toEqual(
      forward.correlations.map((group) => group.correlationKey).sort(),
    );
  });
});
