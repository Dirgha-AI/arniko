/**
 * The canonical projection: kinds, merges, stable ids and its own schema.
 *
 * The fixtures build a real contract document through the normaliser, so the
 * projection is exercised on the same fields a scan produces.
 */

import { describe, expect, it } from 'vitest';
import { canonicalJson } from '../../src/contract/canonical.js';
import {
  CANONICAL_SCHEMA_URI,
  CANONICAL_VERSION,
  assertCanonicalDocument,
  canonicalFindingId,
  canonicalFindings,
  canonicalIssues,
  claimOf,
  findingKind,
  mergeClaims,
  semanticCanonicalIssues,
  type CanonicalFinding,
  type CanonicalSource,
} from '../../src/contract/canonicalFinding.js';
import { buildContractDocument, type ContractFindingInput } from '../../src/contract/normalise.js';
import type { ContractDocument } from '../../src/contract/types.js';
import type { ScannerReport } from '../../src/types/index.js';

const COMPLETED = (tool: string): ScannerReport => ({
  tool,
  status: 'completed',
  durationMs: 10,
  findings: 1,
});

function finding(overrides: Partial<ContractFindingInput> = {}): ContractFindingInput {
  return {
    tool: 'opengrep',
    severity: 'high',
    title: 'SQL injection',
    description: 'User input reaches a query',
    message: 'SQL injection: User input reaches a query',
    file: 'src/db.ts',
    line: 12,
    ruleId: 'sql-injection',
    cwe: 'CWE-89',
    evidence: 'db.query(`SELECT ${id}`)',
    ...overrides,
  };
}

function documentWith(findings: ContractFindingInput[], tools = ['opengrep']): ContractDocument {
  return buildContractDocument({
    scanId: 'scan-canonical-1',
    status: 'completed',
    target: '/repo',
    findings,
    scanners: tools.map(COMPLETED),
    startedAt: new Date('2026-12-04T10:00:00.000Z'),
    completedAt: new Date('2026-12-04T10:00:02.000Z'),
    engineVersion: '0.3.0',
  });
}

function source(overrides: Partial<CanonicalSource> = {}): CanonicalSource {
  return {
    scanner: 'opengrep',
    rule: 'sql-injection',
    title: 'SQL injection',
    message: 'SQL injection: User input reaches a query',
    severity: 'high',
    state: 'present',
    stateSupport: { kind: 'scanner_output', ref: 'scan' },
    path: null,
    location: { file: 'src/db.ts', line: 12, column: null },
    excerpt: null,
    cwe: 'CWE-89',
    owasp: null,
    category: null,
    remediation: null,
    ruleSources: null,
    ...overrides,
  };
}

describe('finding kinds', () => {
  it('reads declared signals, not file extensions', () => {
    expect(findingKind({ scanner: 'dependencies', category: 'whatever' })).toBe('dependency');
    expect(findingKind({ scanner: 'custom-check', category: 'dependency_vulnerability' })).toBe('dependency');
    expect(findingKind({ scanner: 'betterleaks', category: null })).toBe('secret');
    expect(findingKind({ scanner: 'arniko-secrets', category: 'secrets' })).toBe('secret');
    expect(findingKind({ scanner: 'arniko-iac', category: null })).toBe('iac');
    expect(findingKind({ scanner: 'opengrep', category: null })).toBe('code');
    expect(findingKind({ scanner: 'unknown-scanner', category: 'strange' })).toBe('unclassified');
  });

  it('reads a multi-purpose scanner from its category', () => {
    expect(findingKind({ scanner: 'trivy', category: 'secret' })).toBe('secret');
    expect(findingKind({ scanner: 'trivy', category: 'misconfiguration' })).toBe('iac');
    expect(findingKind({ scanner: 'trivy', category: 'vulnerability' })).toBe('dependency');
    expect(findingKind({ scanner: 'unknown-scanner', category: 'vulnerability' })).toBe('unclassified');
    expect(findingKind({ scanner: 'bearer', category: 'sast' })).toBe('code');
  });

  it('lets an explicit dependency category win over the scanner table', () => {
    expect(findingKind({ scanner: 'opengrep', category: 'dependency_vulnerability' })).toBe('dependency');
  });
});

describe('the canonical project', () => {
  it('projects one document and validates its own schema', () => {
    const document = documentWith([finding()]);
    const canonical = canonicalFindings(document);

    expect(canonical.$schema).toBe(CANONICAL_SCHEMA_URI);
    expect(canonical.schema).toBe(CANONICAL_VERSION);
    expect(canonical.source).toEqual({ contract: 'arniko.findings/2', engine: { name: 'arniko', version: '0.3.0' } });
    expect(canonical.findings).toHaveLength(1);
    expect(canonical.summary).toMatchObject({ findings: 1, claims: 1, merged: 0 });
    expect(canonicalIssues(canonical)).toEqual([]);
    expect(() => assertCanonicalDocument(canonical)).not.toThrow();
  });

  it('keeps every claim when scanners report the same finding', () => {
    const document = documentWith(
      [
        finding({ tool: 'opengrep', severity: 'high' }),
        finding({ tool: 'bandit', severity: 'low', cwe: 'CWE-89' }),
      ],
      ['opengrep', 'bandit'],
    );
    const canonical = canonicalFindings(document);

    expect(canonical.findings).toHaveLength(1);
    const merged = canonical.findings[0] as CanonicalFinding;
    expect(merged.sources.map((claim) => claim.scanner)).toEqual(['opengrep', 'bandit']);
    expect(merged.severity).toBe('high');
    expect(merged.cwe).toEqual(['CWE-89']);
    expect(canonical.summary).toMatchObject({ findings: 1, claims: 2, merged: 1 });
  });

  it('does not merge different evidence, rule or location', () => {
    const document = documentWith(
      [
        finding(),
        finding({ tool: 'bandit', evidence: 'a different excerpt' }),
        finding({ ruleId: 'other-rule' }),
        finding({ file: 'src/other.ts' }),
      ],
      ['opengrep', 'bandit'],
    );
    expect(canonicalFindings(document).findings).toHaveLength(4);
  });

  it('takes the representative claim whole, never a mix of two', () => {
    const path = {
      hops: [{ qualifiedName: 'handler', file: 'src/db.ts', line: 12, inference: 'static' as const, bindingId: null }],
      sinkConfirmed: true,
      inferredEdges: 0,
    };
    const [merged] = mergeClaims('code', [
      source({ scanner: 'a', severity: 'critical', state: 'present' }),
      source({
        scanner: 'b',
        severity: 'low',
        state: 'reachable',
        stateSupport: { kind: 'graph_path', ref: 'analysis-1' },
        path,
      }),
    ]);

    expect(merged?.state).toBe('reachable');
    expect(merged?.severity).toBe('low');
    expect(merged?.path).toEqual(path);
    expect(merged?.stateSupport).toEqual({ kind: 'graph_path', ref: 'analysis-1' });
  });

  it('is idempotent: re-merging the claims gives the finding back', () => {
    const document = documentWith([
      finding(),
      finding({ tool: 'bandit' }),
      finding({ tool: 'arniko-secrets', category: 'secrets', evidence: 'AWS key' }),
    ]);
    const canonical = canonicalFindings(document);
    for (const projected of canonical.findings) {
      expect(canonicalJson(mergeClaims(projected.kind, projected.sources))).toBe(canonicalJson([projected]));
    }
  });

  it('orders claims that differ only in provenance deterministically', () => {
    const pack = (id: string): CanonicalSource['ruleSources'] => [
      {
        id,
        origin: 'first-party',
        licence: 'Apache-2.0 OR MPL-2.0',
        redistributable: true,
        commercialUse: true,
        ref: `rules/${id}`,
      },
    ];
    const first = source({ ruleSources: pack('pack-b') });
    const second = source({ ruleSources: pack('pack-a') });
    expect(canonicalJson(mergeClaims('code', [first, second]))).toBe(
      canonicalJson(mergeClaims('code', [second, first])),
    );
  });

  it('gives the same id whatever scanner reported it', () => {
    const a = claimOf(
      documentWith([finding({ tool: 'opengrep' })]).findings[0] as ContractDocument['findings'][number],
    );
    const b = claimOf(
      documentWith([finding({ tool: 'bandit' })], ['bandit']).findings[0] as ContractDocument['findings'][number],
    );
    expect(canonicalFindingId('code', a)).toBe(canonicalFindingId('code', b));
    expect(canonicalFindingId('code', a)).toMatch(/^cfnd_[0-9a-f]{16}$/);
  });

  it('is byte-identical whatever order the findings arrived in', () => {
    const findings = [
      finding(),
      finding({ tool: 'bandit', evidence: 'other', file: 'src/other.ts' }),
      finding({ file: 'src/auth.ts', line: 4, ruleId: 'weak-auth', severity: 'critical' }),
    ];
    const forward = canonicalFindings(documentWith(findings, ['opengrep', 'bandit']));
    const reversed = canonicalFindings(documentWith([...findings].reverse(), ['opengrep', 'bandit']));
    expect(canonicalJson(forward)).toBe(canonicalJson(reversed));
  });
});

describe('canonical validation', () => {
  it('rejects a count that does not match the findings', () => {
    const canonical = canonicalFindings(documentWith([finding()]));
    const issues = semanticCanonicalIssues({
      ...canonical,
      summary: { ...canonical.summary, findings: 9 },
    });
    expect(issues.join('\n')).toContain('/summary/findings');
  });

  it('rejects an id that is not derived from its merge key', () => {
    const canonical = canonicalFindings(documentWith([finding()]));
    const tampered = {
      ...canonical,
      findings: canonical.findings.map((entry) => ({ ...entry, id: 'cfnd_0000000000000000' })),
    };
    expect(canonicalIssues(tampered).join('\n')).toContain('is not derived from its merge key');
  });

  it('rejects an excerpt digest that does not digest the excerpt', () => {
    const canonical = canonicalFindings(documentWith([finding()]));
    const tampered = {
      ...canonical,
      findings: canonical.findings.map((entry) => ({ ...entry, excerptDigest: `sha256:${'0'.repeat(64)}` })),
    };
    expect(canonicalIssues(tampered).join('\n')).toContain('excerptDigest');
  });

  it('rejects a finding whose representative fields disagree with its first claim', () => {
    const canonical = canonicalFindings(documentWith([finding()]));
    const tampered = {
      ...canonical,
      findings: canonical.findings.map((entry) => ({ ...entry, title: 'a different title' })),
    };
    expect(canonicalIssues(tampered).join('\n')).toContain('/title: does not match the representative claim');
  });

  it('rejects a document that is not the shape the schema names', () => {
    expect(() => assertCanonicalDocument({ schema: 'something else' })).toThrow(/canonical-findings\/1/);
    expect(canonicalIssues({ schema: 'something else' }).length).toBeGreaterThan(0);
  });
});
