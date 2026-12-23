/**
 * The finding shape an agent harness parses.
 *
 * These assertions run offline: the projection is pure once the document
 * exists, so the alias names are checked without a scanner binary or a scan.
 * The aliases are additive — the contract fields stay exactly as the schema
 * describes them — and each alias is copied from its contract field, so two
 * names for one value cannot disagree.
 */

import { describe, expect, it } from 'vitest';
import { buildScanReport } from '../../src/exporters/findings.js';
import type { Finding } from '../../src/orchestrator.js';
import { baseInput, FINDINGS, SCANNERS } from '../contract/fixtures.js';

describe('agent findings', () => {
  it('carries the contract field names and the aliases consumers parse', async () => {
    const report = await buildScanReport(baseInput());
    const finding = report.findings.find((entry) => entry.title === 'SQL injection');

    expect(finding?.scanner).toBe('opengrep');
    expect(finding?.tool).toBe('opengrep');
    expect(finding?.rule).toBe('python.lang.security.audit.sqli');
    expect(finding?.ruleId).toBe(finding?.rule);
    expect(finding?.rule_id).toBe(finding?.rule);
    expect(finding?.message).toBe('SQL injection: User input concatenated into a query');
    expect(finding?.description).toBe(finding?.message);
    expect(finding?.severity).toBe('high');
    expect(finding?.state).toBe('present');
    expect(finding?.location).toEqual({ file: 'src/db.ts', line: 12, column: null });
    // The flat aliases v1 consumers read, copied from `location`.
    expect(finding?.file).toBe('src/db.ts');
    expect(finding?.line).toBe(12);
  });

  it('keeps an absent rule and file as null rather than dropping the key', async () => {
    const bare: Finding = {
      tool: 'custom',
      severity: 'medium',
      title: 'Excessive agency',
      description: 'The agent called a tool outside its goal.',
      message: 'Excessive agency: The agent called a tool outside its goal.',
    };
    const report = await buildScanReport(
      baseInput({
        findings: [bare],
        scanners: [{ tool: 'custom', status: 'completed', durationMs: 1, findings: 1 }],
      }),
    );
    const finding = report.findings[0];

    expect(finding?.rule).toBeNull();
    expect(finding?.ruleId).toBeNull();
    expect(finding?.rule_id).toBeNull();
    expect(finding?.location).toBeNull();
    expect(finding?.file).toBeNull();
    expect(finding?.line).toBeNull();
  });

  it('counts findings by severity and sorts the worst first', async () => {
    const report = await buildScanReport(baseInput({ findings: FINDINGS, scanners: SCANNERS }));

    expect(report.findings.map((finding) => finding.severity)).toEqual(['critical', 'high', 'low']);
    expect(report.summary).toEqual({ critical: 1, high: 1, medium: 0, low: 1, info: 0, total: 3 });
    expect(report.states).toEqual({
      exploitable: 0,
      reachable: 0,
      present: 3,
      unreachable: 0,
      not_applicable: 0,
      unknown: 0,
    });
    expect(report.schemaVersion).toBe('arniko.findings/2');
    // `digest` is the image identity a container target resolves to; a path
    // scan has none, and says so rather than omitting the field.
    expect(report.target).toEqual({ kind: 'path', value: 'tests/fixtures/scan', digest: null });
    expect(report.tools).toHaveLength(4);
    // The counts are asserted exactly; the capability block beside them is the
    // part that says which capability the run could not speak for.
    const { capabilities, inScope, unverified, complete, ...counts } = report.coverage;
    expect(counts).toEqual({
      requested: 4,
      completed: 2,
      skipped: 1,
      failed: 1,
      skippedScanners: ['trivy'],
      failedScanners: ['bandit'],
      notLocated: 0,
      analysis: null,
    });
    expect(inScope).toContain('sast');
    expect(unverified).toContain('sast');
    expect(complete).toBe(false);
    expect(capabilities).toEqual(
      expect.arrayContaining([expect.objectContaining({ id: 'sast', status: 'error' })]),
    );
  });

  it('never carries a secret value in an excerpt', async () => {
    const secret = 'AKIA' + 'IOSFODNN7EXAMPLE';
    const report = await buildScanReport(
      baseInput({
        findings: [
          {
            tool: 'betterleaks',
            severity: 'critical',
            title: 'AWS access key',
            description: 'A key is committed in plaintext',
            message: 'AWS access key: A key is committed in plaintext',
            file: 'app/billing.env',
            line: 3,
            evidence: `AWS_ACCESS_KEY_ID=${secret}`,
          },
        ],
        scanners: [{ tool: 'betterleaks', status: 'completed', durationMs: 3, findings: 1 }],
      }),
    );
    const excerpt = report.findings[0]?.excerpt ?? '';

    expect(excerpt).not.toContain(secret);
    expect(excerpt).toBe('AWS_ACCESS_KEY_ID=[redacted]');
  });
});
