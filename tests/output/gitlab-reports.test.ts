/**
 * The GitLab SAST and Secret Detection reports: what each field says, and what
 * the two reports leave out.
 *
 * The schema tests prove the documents parse. These prove they mean what the
 * contract means: a severity is the same severity, a CWE is the primary
 * identifier, a suppressed finding keeps its row and names the mechanism, and
 * the secret report carries secret findings only.
 */

import { describe, expect, it } from 'vitest';
import { renderReport } from '../../src/exporters/registry.js';
import {
  GITLAB_NO_COMMIT_SHA,
  GITLAB_REPORT_SCHEMA_VERSION,
  GITLAB_SAST_SCHEMA_URL,
  GITLAB_SECRETS_SCHEMA_URL,
} from '../../src/exporters/gitlabReports.js';
import { rawDocument, suppressedDocument } from './fixtures.js';

interface GitLabVulnerability {
  id: string;
  name: string;
  description: string;
  severity: string;
  solution?: string;
  identifiers: Array<{ type: string; name: string; value: string; url?: string }>;
  location: { file?: string; start_line?: number; commit?: { sha: string } };
  raw_source_code_extract?: string;
}

interface GitLabReport {
  version: string;
  schema: string;
  scan: {
    analyzer: { id: string; name: string; version: string; vendor: { name: string } };
    scanner: { id: string; name: string; version: string; vendor: { name: string } };
    start_time: string;
    end_time: string;
    status: string;
    type: string;
  };
  vulnerabilities: GitLabVulnerability[];
}

function parse(body: string): GitLabReport {
  return JSON.parse(body) as GitLabReport;
}

describe('the GitLab SAST report', () => {
  it('names the schema, the tool and the scan window', async () => {
    const report = parse(renderReport(await suppressedDocument(), 'gitlab-sast', { toolVersion: '0.3.0' }).body);
    expect(report.version).toBe(GITLAB_REPORT_SCHEMA_VERSION);
    expect(report.schema).toBe(GITLAB_SAST_SCHEMA_URL);
    expect(report.scan.type).toBe('sast');
    expect(report.scan.status).toBe('success');
    expect(report.scan.analyzer).toMatchObject({
      id: 'arniko',
      name: 'Dirgha Scan (Arniko)',
      version: '0.3.0',
      vendor: { name: 'Dirgha AI' },
    });
    expect(report.scan.scanner.version).toBe('0.3.0');
    expect(report.scan.start_time).toBe('2026-11-24T09:59:58');
    expect(report.scan.end_time).toBe('2026-11-24T10:00:00');
  });

  it('maps every severity onto the GitLab vocabulary', async () => {
    const document = await suppressedDocument();
    const report = parse(renderReport(document, 'gitlab-sast').body);
    const bySeverity = new Map(report.vulnerabilities.map((v) => [v.id, v.severity]));
    for (const finding of document.findings) {
      const expected = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' }[
        finding.severity
      ];
      expect(bySeverity.get(finding.id), finding.title).toBe(expected);
    }
    const info = parse(
      renderReport(
        { ...document, findings: [{ ...document.findings[0]!, severity: 'info' }] },
        'gitlab-sast',
      ).body,
    );
    expect(info.vulnerabilities[0]?.severity).toBe('Info');
  });

  it('puts the CWE first when the finding names one, and the rule otherwise', async () => {
    const document = await suppressedDocument();
    const report = parse(renderReport(document, 'gitlab-sast').body);
    const sqli = report.vulnerabilities.find((v) => v.name === 'SQL injection');
    expect(sqli?.identifiers[0]).toEqual({
      type: 'cwe',
      name: 'CWE-89',
      value: 'CWE-89',
      url: 'https://cwe.mitre.org/data/definitions/89.html',
    });
    expect(sqli?.identifiers[1]).toMatchObject({ type: 'arniko-rule', value: 'python.lang.security.audit.sqli' });

    const dependency = report.vulnerabilities.find((v) => v.name === 'Vulnerable dependency');
    expect(dependency?.identifiers[0]).toMatchObject({ type: 'arniko-rule', value: 'CVE-2021-23337' });
  });

  it('carries the state and the suppression reason in the description', async () => {
    const document = await suppressedDocument();
    const report = parse(renderReport(document, 'gitlab-sast').body);
    const suppressed = report.vulnerabilities.find((v) => v.name === 'Path traversal');
    expect(suppressed?.description).toContain('[state: reachable]');
    expect(suppressed?.description).toContain('Suppressed by baseline: the parameter is validated by the router');
    const open = report.vulnerabilities.find((v) => v.name === 'SQL injection');
    expect(open?.description).toContain('[state: reachable]');
    expect(open?.description).not.toContain('Suppressed by');
  });

  it('keeps every finding, with its location and remediation', async () => {
    const document = await suppressedDocument();
    const report = parse(renderReport(document, 'gitlab-sast').body);
    expect(report.vulnerabilities).toHaveLength(document.findings.length);
    const sqli = report.vulnerabilities.find((v) => v.name === 'SQL injection');
    expect(sqli?.location).toEqual({ file: 'src/db.ts', start_line: 12 });
    expect(sqli?.solution).toBe('Parameterise the query.');
    const secret = report.vulnerabilities.find((v) => v.name === 'AWS access key');
    expect(secret?.raw_source_code_extract).toBe('AWS_ACCESS_KEY_ID=[redacted]');
  });

  it('is deterministic: two renders of one document are byte-identical', async () => {
    const document = await suppressedDocument();
    expect(renderReport(document, 'gitlab-sast').body).toBe(renderReport(document, 'gitlab-sast').body);
  });
});

describe('the GitLab Secret Detection report', () => {
  it('carries secret findings only, with the commit the scan read', async () => {
    const document = await suppressedDocument();
    const report = parse(
      renderReport(document, 'gitlab-secrets', { toolVersion: '0.3.0', commitSha: 'b'.repeat(40) }).body,
    );
    expect(report.schema).toBe(GITLAB_SECRETS_SCHEMA_URL);
    expect(report.scan.type).toBe('secret_detection');
    expect(report.vulnerabilities).toHaveLength(1);
    expect(report.vulnerabilities[0]?.name).toBe('AWS access key');
    expect(report.vulnerabilities[0]?.location).toEqual({
      file: 'app/billing.env',
      start_line: 3,
      commit: { sha: 'b'.repeat(40) },
    });
  });

  it('uses the documented placeholder when the scan read no git checkout', async () => {
    const report = parse(renderReport(await suppressedDocument(), 'gitlab-secrets').body);
    expect(report.vulnerabilities[0]?.location.commit?.sha).toBe(GITLAB_NO_COMMIT_SHA);
  });

  it('leaves out a finding that is not a secret', async () => {
    const document = await rawDocument();
    const report = parse(renderReport(document, 'gitlab-secrets').body);
    const names = report.vulnerabilities.map((v) => v.name);
    expect(names).toEqual(['AWS access key']);
  });
});
