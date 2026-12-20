/**
 * The SARIF projection: control mappings, the state property, and the coverage
 * a reviewer needs to read a run honestly.
 *
 * SARIF carries location, rule, controls and the state as a property; it does
 * not carry prose. These tests hold the projection to that, and hold the rule
 * set to the findings so every result points at a rule that exists.
 */

import { describe, expect, it } from 'vitest';
import { normaliseScan } from '../../src/contract/normalise.js';
import { sarifFromContract, sarifRuleId } from '../../src/contract/sarif.js';
import type { ContractDocument } from '../../src/contract/types.js';
import { JudgementProtocol } from '../../src/judge/protocol.js';
import { baseInput, documentForState, providerReturning, REACHABLE } from './fixtures.js';

const reachable = (): Promise<ContractDocument> =>
  normaliseScan(baseInput(), new JudgementProtocol({ reachability: providerReturning(REACHABLE) }));

describe('SARIF from the contract', () => {
  it('keeps the document’s rules, locations and control mappings', async () => {
    const document = await reachable();
    const sarif = sarifFromContract(document, { driverName: 'arniko', toolVersion: '0.2.0' });
    const run = sarif.runs[0];

    expect(sarif.version).toBe('2.1.0');
    expect(run?.tool.driver.name).toBe('arniko');
    expect(run?.tool.driver.version).toBe('0.2.0');
    expect(run?.results).toHaveLength(document.findings.length);

    const ruleIds = new Set(run?.tool.driver.rules.map((rule) => rule.id));
    for (const result of run?.results ?? []) expect(ruleIds.has(result.ruleId)).toBe(true);

    const sqlInjection = run?.tool.driver.rules.find((rule) => rule.id === 'CWE-89');
    expect(sqlInjection?.properties?.compliance).toEqual({
      soc2: ['CC7.1', 'CC8.1'],
      iso27001: ['A.8.28', 'A.8.26'],
      'pci-dss': ['6.2.4', '6.4.1'],
      nis2: ['Art.21(2)(e)'],
      iec62443: ['62443-4-2 CR 3.5'],
      'nist800-53': ['SI-10'],    });
    expect(sqlInjection?.helpUri).toBe('https://cwe.mitre.org/data/definitions/89.html');
    expect(sqlInjection?.name).toMatch(/^arniko_[a-z0-9_]+$/);
    expect(sqlInjection?.help?.text.length ?? 0).toBeGreaterThan(0);
    expect(sqlInjection?.properties?.tags).toEqual([...(sqlInjection?.properties?.tags ?? [])].sort());

    const sqlResult = run?.results.find((result) => result.ruleId === 'CWE-89');
    expect(sqlResult?.locations?.[0]?.physicalLocation.region?.startLine).toBe(12);
    expect(sqlResult?.locations?.[0]?.physicalLocation.artifactLocation).toEqual({
      uri: 'src/db.ts',
      uriBaseId: '%SRCROOT%',
    });
    expect(sqlResult?.partialFingerprints?.['arniko/finding/v2']).toBeTruthy();
    expect(sqlResult?.ruleIndex).toBe(run?.tool.driver.rules.findIndex((rule) => rule.id === 'CWE-89'));
    expect(run?.tool.driver.semanticVersion).toBe('0.2.0');
    expect(run?.tool.driver.organization).toBe('Dirgha');
    expect(run?.originalUriBaseIds?.['%SRCROOT%']?.uri).toBe('file:///');
  });

  it('carries the state, the confidence and the provenance on every result', async () => {
    const document = await reachable();
    const run = sarifFromContract(document).runs[0];

    for (const [index, result] of (run?.results ?? []).entries()) {
      const finding = document.findings[index];
      expect(result.properties?.['arniko/state']).toBe(finding?.state);
      expect(result.properties?.['arniko/confidence']).toBe(finding?.judgement.confidence);
      expect(result.properties?.['arniko/rule']).toBe(finding?.judgement.rule);

      const provenance = result.properties?.['arniko/provenance'] as {
        verdict: string;
        judges: Array<{ id: string; responseHash: string }>;
      };
      expect(provenance.verdict).toBe(finding?.state);
      expect(provenance.judges[0]?.id).toBe('J0');
      expect(provenance.judges[0]?.responseHash).toMatch(/^sha256:[0-9a-f]{64}$/);
    }

    expect(result_level(run?.results ?? [])).toEqual(['error', 'error', 'note']);
  });

  it('reports the coverage that makes the run honest', async () => {
    const document = await reachable();
    const run = sarifFromContract(document).runs[0];

    expect(run?.properties?.['contract']).toBe('arniko.findings/2');
    // The four counts the gate reads, plus the capability block the contract
    // now carries: a SARIF reader must see what was not verified without
    // re-reading the contract document.
    expect(run?.properties?.['coverage']).toMatchObject({
      requested: 4,
      completed: 2,
      skipped: ['trivy'],
      failed: ['bandit'],
    });
    const coverage = run?.properties?.['coverage'] as {
      capabilities?: Array<{ id: string; status: string }>;
      complete?: boolean;
    };
    expect(coverage.capabilities?.map((capability) => capability.id).sort()).toEqual([
      'container',
      'sast',
      'sca',
      'secrets',
    ]);
    expect(coverage.complete).toBe(false);
    const judges = (run?.properties?.['judges'] ?? []) as Array<{ id: string }>;
    expect(judges[0]?.id).toBe('J0');
  });

  it('suppresses a finding a policy excluded, with the rule named', async () => {
    const document = await documentForState('not_applicable');
    const result = sarifFromContract(document).runs[0]?.results[0];

    expect(result?.suppressions?.[0]?.justification).toContain('policy:exclude-test-fixtures');
    expect(result?.properties?.['arniko/state']).toBe('not_applicable');
  });

  it('names the scanner rule when a finding has no CWE', async () => {
    const document = await normaliseScan(
      baseInput({
        findings: [
          {
            tool: 'custom',
            severity: 'low',
            title: 'Something else',
            description: 'No mapping exists for this',
            message: 'Something else: No mapping exists for this',
          },
        ],
        scanners: [{ tool: 'custom', status: 'completed', durationMs: 1, findings: 1 }],
      }),
      new JudgementProtocol(),
    );
    const finding = document.findings[0] as NonNullable<ContractDocument['findings'][0]>;

    const ruleId = `custom-${finding.id}`;
    expect(sarifRuleId(finding)).toBe(ruleId);
    const rule = sarifFromContract(document).runs[0]?.tool.driver.rules[0];
    expect(rule?.properties?.compliance).toBeUndefined();
    const slug = ruleId.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '');
    expect(rule?.helpUri).toBe(`https://github.com/Dirgha-AI/arniko/blob/main/docs/rules.md#${slug}`);
    expect(rule?.name).toBe(`arniko_${slug}`);
  });
});

describe('the rule source a merged finding carries', () => {
  it('names every pack that claimed it, not the first one', async () => {
    const provenance = (id: string, ref: string) => ({
      id,
      origin: 'first-party' as const,
      licence: 'Apache-2.0 OR MPL-2.0',
      redistributable: true,
      commercialUse: true,
      ref,
    });

    const document = await normaliseScan(
      {
        scanId: 'scan-claimed',
        status: 'completed',
        target: 'app',
        findings: [
          {
            tool: 'opengrep',
            severity: 'high',
            title: 'arniko.path-traversal.python',
            description: 'request data is used as a filesystem path',
            message: 'arniko.path-traversal.python: request data is used as a filesystem path',
            file: 'app/notes.py',
            line: 14,
            ruleId: 'arniko.path-traversal.python',
            cwe: 'CWE-22',
            ruleSource: provenance('arniko-core', 'rules/first-party'),
            ruleSources: [provenance('arniko-core', 'rules/first-party'), provenance('arniko-python-web', 'rules/python-web')],
          },
        ],
        scanners: [{ tool: 'opengrep', status: 'completed', durationMs: 1, findings: 1 }],
      },
      new JudgementProtocol()
    );

    const properties = sarifFromContract(document).runs[0]?.results[0]?.properties as Record<string, unknown>;
    expect(properties['arniko/rule-source']).toMatchObject({ id: 'arniko-core' });
    expect(properties['arniko/rule-sources']).toEqual([
      { id: 'arniko-core', ref: 'rules/first-party' },
      { id: 'arniko-python-web', ref: 'rules/python-web' },
    ]);
  });

  it('leaves the plural property off a finding one pack reported', async () => {
    const document = await normaliseScan(
      {
        scanId: 'scan-claimed-once',
        status: 'completed',
        target: 'app',
        findings: [
          {
            tool: 'opengrep',
            severity: 'medium',
            title: 'arniko.sql-injection.python',
            description: 'request data reaches a query',
            message: 'arniko.sql-injection.python: request data reaches a query',
            file: 'app/db.py',
            line: 9,
            ruleId: 'arniko.sql-injection.python',
            ruleSource: {
              id: 'arniko-core',
              origin: 'first-party',
              licence: 'Apache-2.0 OR MPL-2.0',
              redistributable: true,
              commercialUse: true,
              ref: 'rules/first-party',
            },
          },
        ],
        scanners: [{ tool: 'opengrep', status: 'completed', durationMs: 1, findings: 1 }],
      },
      new JudgementProtocol()
    );

    const properties = sarifFromContract(document).runs[0]?.results[0]?.properties as Record<string, unknown>;
    expect(properties['arniko/rule-source']).toMatchObject({ id: 'arniko-core' });
    expect(properties).not.toHaveProperty('arniko/rule-sources');
  });
});

function result_level(results: Array<{ level: string }>): string[] {
  return results.map((result) => result.level);
}
