/**
 * The auditor document: every finding is either placed under a control or
 * listed as unplaced, and a run that could not see a class of finding says so
 * rather than reporting the absence as a result.
 *
 * These tests are written against the failure the product keeps shipping: a
 * check answering "nothing to report" on a value it never read. Each one below
 * fails if the report can be produced from an incomplete or unread input while
 * still reading like an all-clear.
 */

import { describe, expect, it } from 'vitest';
import {
  COMPLIANCE_REPORT_SCHEMA,
  buildComplianceReport,
  renderComplianceMarkdown,
  renderComplianceSummary,
} from '../../src/compliance/audit-report.js';
import {
  CONTROL_MAPPINGS,
  FRAMEWORKS,
  FRAMEWORK_LABELS,
  MAPPING_VERSION,
  clauseFor,
  clauseIdentifiers,
  controlsFor,
  mapFinding,
} from '../../src/compliance/control-mappings.js';
import { CONTROLS } from '../../src/knowledge/controls.js';
import { normaliseScan } from '../../src/contract/normalise.js';
import type { ContractDocument } from '../../src/contract/types.js';
import { JudgementProtocol } from '../../src/judge/protocol.js';
import { ContractValidationError } from '../../src/contract/validate.js';
import { FINDINGS, SCANNERS, baseInput } from '../contract/fixtures.js';

const CONTROL_FORMATS = {
  soc2: /^CC\d\.\d$/,
  iso27001: /^A\.\d+\.\d+$/,
  'pci-dss': /^\d+(\.\d+){1,2}$/,
  nis2: /^Art\.\d+\(\d+\)(\([a-z]\))?$/,
  iec62443: /^62443-4-[12] (CR \d+\.\d+|SVV-\d+)$/,
  'nist800-53': /^[A-Z]{2}-\d+(\s\(\d+\))?$/,
} as const;

const contractDocument = (): Promise<ContractDocument> =>
  normaliseScan(baseInput(), new JudgementProtocol());

describe('the six frameworks', () => {
  it('carries a clause identifier in every framework’s own format', () => {
    for (const framework of FRAMEWORKS) {
      expect(FRAMEWORK_LABELS[framework].length).toBeGreaterThan(5);
      for (const key of ['CWE-89', 'CWE-798', 'CWE-937', 'CWE-327', 'CWE-532', 'misconfiguration']) {
        for (const control of controlsFor(key, framework)) {
          expect(control, `${key} in ${framework}`).toMatch(CONTROL_FORMATS[framework]);
        }
      }
    }
  });

  it('places SQL injection under NIS2 21(2)(e), 62443 CR 3.5 and 800-53 SI-10', () => {
    expect(controlsFor('CWE-89', 'nis2')).toEqual(['Art.21(2)(e)']);
    expect(controlsFor('CWE-89', 'iec62443')).toEqual(['62443-4-2 CR 3.5']);
    expect(controlsFor('CWE-89', 'nist800-53')).toEqual(['SI-10']);
  });

  it('places a hard-coded credential under authenticator management in all three', () => {
    expect(controlsFor('CWE-798', 'nis2')).toEqual(['Art.21(2)(i)']);
    expect(controlsFor('CWE-798', 'iec62443')).toEqual(['62443-4-2 CR 1.5']);
    expect(controlsFor('CWE-798', 'nist800-53')).toEqual(['IA-5', 'AC-2']);
  });

  it('places a vulnerable component under the supply chain and component inventory', () => {
    expect(controlsFor('CWE-937', 'nis2')).toEqual(['Art.21(2)(d)', 'Art.21(3)']);
    expect(controlsFor('CWE-937', 'iec62443')).toEqual(['62443-4-2 CR 7.8']);
    expect(controlsFor('CWE-937', 'nist800-53')).toEqual(['RA-5', 'SI-2']);
  });

  it('keeps the three original frameworks’ contracts unchanged', () => {
    const sql = mapFinding({ cwe: 'CWE-89' }).filter((entry) =>
      ['soc2', 'iso27001', 'pci-dss'].includes(entry.framework),
    );
    expect(sql.find((entry) => entry.framework === 'soc2')?.controls).toEqual(['CC7.1', 'CC8.1']);
    expect(sql.find((entry) => entry.framework === 'iso27001')?.controls).toEqual(['A.8.28', 'A.8.26']);
    expect(sql.find((entry) => entry.framework === 'pci-dss')?.controls).toEqual(['6.2.4', '6.4.1']);
  });

  it('reads the NIS2 and 62443 clause text from the energy layer instead of writing a second copy', () => {
    // Every identifier the table emits for these two must have a clause, and
    // every clause key must be one the table emits. Two lists that disagree mean
    // a reader is told about a clause nothing cites, or cited a clause nobody
    // wrote down.
    for (const framework of ['nis2', 'iec62443'] as const) {
      const emitted = new Set<string>();
      for (const mapping of CONTROL_MAPPINGS) {
        for (const control of mapping.controls[framework]) emitted.add(control);
      }
      expect([...emitted].sort()).toEqual([...clauseIdentifiers(framework)].sort());
    }

    const clause = clauseFor('iec62443', '62443-4-2 CR 3.5');
    expect(clause?.ref).toContain('CR 3.5 (input validation)');
    expect(clause?.ref).toBe(Object.values(CONTROLS).find((entry) => entry.ref === clause?.ref)?.ref);
    expect(clause?.source).toMatch(/^https:\/\//);

    expect(clauseFor('nis2', 'Art.21(2)(e)')?.ref).toContain('Art 21(2)(e)');
    // The four commercial frameworks cite numbers, not prose.
    expect(clauseFor('pci-dss', '6.2.4')).toBeNull();
    expect(clauseFor('nis2', 'Art.21(9)(z)')).toBeNull();
  });

  it('prints the clause text for a framework whose wording the crew holds', async () => {
    const markdown = renderComplianceMarkdown(buildComplianceReport(await contractDocument()));
    expect(markdown).toContain('CR 3.5 (input validation)');
    expect(markdown).toContain('Art 21(2)(i) (human resources security');
    expect(markdown).toContain('[source](https://webstore.iec.ch/en/publication/34421)');
  });

  it('returns nothing, rather than a default control, for a weakness the table does not hold', () => {
    for (const framework of FRAMEWORKS) expect(controlsFor('CWE-9999', framework)).toEqual([]);
    expect(mapFinding({ cwe: 'CWE-9999', tool: 'a-scanner-nobody-mapped' })).toEqual([]);
  });
});

describe('the compliance report', () => {
  it('lists a finding the table has no entry for, with the keys the lookup read', async () => {
    const input = baseInput({
      findings: [
        ...FINDINGS,
        {
          tool: 'custom-scanner',
          severity: 'medium',
          title: 'A rule nobody has mapped',
          description: 'No entry in the table covers this rule',
          message: 'A rule nobody has mapped: No entry in the table covers this rule',
          file: 'src/odd.ts',
          line: 7,
          ruleId: 'custom.rule.without.mapping',
          cwe: 'CWE-9999',
        },
      ],
    });
    const report = buildComplianceReport(await normaliseScan(input, new JudgementProtocol()));

    expect(report.unmappedFindings).toHaveLength(1);
    const [unmapped] = report.unmappedFindings;
    expect(unmapped?.reason).toBe('no_control_mapping');
    expect(unmapped?.keysTried).toEqual(['CWE-9999', 'custom.rule.without.mapping', 'custom-scanner']);
    expect(unmapped?.location).toBe('src/odd.ts:7');

    for (const section of report.frameworks) {
      expect(section.unmapped.map((entry) => entry.id)).toEqual([unmapped?.id]);
      expect(section.unmappedFindings).toBe(1);
    }

    const markdown = renderComplianceMarkdown(report);
    expect(markdown).toContain('Findings with no mapping');
    expect(markdown).toContain('custom.rule.without.mapping');
    expect(markdown).toContain('CWE-9999');
  });

  it('accounts for every finding in every framework, mapped or not', async () => {
    const report = buildComplianceReport(await contractDocument());

    for (const section of report.frameworks) {
      expect(section.mappedFindings + section.notMappedFindings + section.unmappedFindings).toBe(
        report.evidence.findings,
      );
      const placed = new Set(section.controls.flatMap((entry) => entry.findings.map((finding) => finding.id)));
      expect(placed.size).toBe(section.mappedFindings);
      for (const entry of section.notMapped) {
        expect(placed.has(entry.id), `${entry.id} is placed and also reported as unplaced`).toBe(false);
      }
    }

    expect(
      report.evidence.mappedInSomeFramework +
        report.evidence.unmapped +
        report.evidence.notMappedInRequestedFrameworks,
    ).toBe(report.evidence.findings);
    expect(report.evidence.notMappedInRequestedFrameworks).toBe(0);
  });

  it('reports a scanner that never ran as a gap, not as an absence of findings', async () => {
    const report = buildComplianceReport(await contractDocument());

    // The fixture's bandit failed and its trivy was skipped.
    expect(report.evidence.coverageComplete).toBe(false);
    const limits = report.limits.join('\n');
    expect(limits).toContain("Scanner 'bandit' failed");
    expect(limits).toContain("Scanner 'trivy' did not run");
    expect(renderComplianceMarkdown(report)).toContain('1 failed, 1 did not run');
  });

  it('does not call zero requested scanners complete coverage', async () => {
    const report = buildComplianceReport(
      await normaliseScan(baseInput({ findings: [], scanners: [] }), new JudgementProtocol()),
    );

    // Nothing ran, so nothing was covered. A flag that reads true here would
    // suppress the caveat on every empty report.
    expect(report.coverage.requested).toBe(0);
    expect(report.evidence.coverageComplete).toBe(false);
    expect(renderComplianceMarkdown(report)).toContain('0 scanners were requested');
    expect(renderComplianceMarkdown(report)).toContain('No findings were examined, so there is nothing to place');
  });

  it('says a document has no evidence when no scanner was requested', async () => {
    const report = buildComplianceReport(
      await normaliseScan(baseInput({ findings: [], scanners: [] }), new JudgementProtocol()),
    );

    expect(report.evidence.findings).toBe(0);
    expect(report.limits.join('\n')).toContain('No scanner was requested');
    const everyFramework = report.frameworks.map((section) => section.controls.length);
    expect(everyFramework).toEqual([0, 0, 0, 0, 0, 0]);
    expect(renderComplianceMarkdown(report)).toContain('the scan produced no findings, which is not a determination');
  });

  it('agrees with itself about one scanner', async () => {
    const report = buildComplianceReport(
      await normaliseScan(
        baseInput({ findings: FINDINGS.slice(0, 1), scanners: [SCANNERS[0] as (typeof SCANNERS)[number]] }),
        new JudgementProtocol(),
      ),
    );
    expect(renderComplianceMarkdown(report)).toContain('1 scanner was requested. 1 completed');
  });

  it('says a scan that did not finish produced no analysis to read', async () => {
    const report = buildComplianceReport(
      await normaliseScan(
        baseInput({ status: 'failed', error: 'the orchestrator stopped after 30 minutes' }),
        new JudgementProtocol(),
      ),
    );

    expect(report.limits[0]).toContain("ended as 'failed'");
    expect(report.limits[0]).toContain('the orchestrator stopped after 30 minutes');
    expect(renderComplianceMarkdown(report)).toContain('Nothing below describes an analysis that finished');
  });

  it('never states that a control is met', async () => {
    const markdown = renderComplianceMarkdown(buildComplianceReport(await contractDocument()));
    for (const claim of [/\bcompliant\b/i, /\bpassed\b/i, /\bclean\b/i, /\bcertif/i, /\battest/i]) {
      expect(markdown).not.toMatch(claim);
    }
    expect(markdown).toContain('does not assess the control');
  });

  it('collapses a repeated framework name instead of failing its own count check', async () => {
    const report = buildComplianceReport(await contractDocument(), { frameworks: ['nis2', 'nis2'] });
    expect(report.frameworks).toHaveLength(1);
    const [section] = report.frameworks;
    expect(section).toBeDefined();
    const accounted =
      (section?.mappedFindings ?? 0) + (section?.notMappedFindings ?? 0) + (section?.unmappedFindings ?? 0);
    expect(accounted).toBe(report.evidence.findings);
  });

  it('reports only the frameworks it was asked for, and refuses a name it does not know', async () => {
    const report = buildComplianceReport(await contractDocument(), { frameworks: ['nis2', 'iec62443'] });
    expect(report.frameworks.map((section) => section.framework)).toEqual(['nis2', 'iec62443']);
    expect(report.frameworks[0]?.label).toBe(FRAMEWORK_LABELS.nis2);

    await expect(
      (async () => buildComplianceReport(await contractDocument(), { frameworks: ['soc1' as never] }))(),
    ).rejects.toThrow(/unknown framework: soc1/);
  });

  it('fails on an input that is not a contract document instead of reading it as empty', async () => {
    expect(() => buildComplianceReport({ findings: [] } as never)).toThrow(ContractValidationError);
    expect(() => buildComplianceReport({} as never)).toThrow(ContractValidationError);
  });

  it('renders the summary the CLI prints, with the coverage caveat beside the count', async () => {
    const summary = renderComplianceSummary(buildComplianceReport(await contractDocument()));
    expect(summary).toContain('2/4 scanners completed, 1 failed, 1 skipped (coverage incomplete)');
    expect(summary).toContain('findings:');
    expect(summary).toContain('nis2:');
  });

  it('names the schema and the mapping version it was built with', async () => {
    const report = buildComplianceReport(await contractDocument());
    expect(report.schema).toBe(COMPLIANCE_REPORT_SCHEMA);
    expect(report.mappings).toBe(MAPPING_VERSION);
    expect(report.scanners.map((scanner) => scanner.id).sort()).toEqual(
      SCANNERS.map((scanner) => scanner.tool).sort(),
    );
  });
});
