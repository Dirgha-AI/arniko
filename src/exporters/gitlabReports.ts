/**
 * GitLab security report formats: SAST and Secret Detection.
 *
 * GitLab's Security Dashboard reads a JSON document with a published schema
 * (MIT, gitlab-org/security-products/security-report-schemas, tag v15.2.5).
 * Both formats share the scan block and the vulnerability shape; they differ in
 * `scan.type` and in the secret report's required `location.commit`.
 *
 * Two choices decide whether the document is usable:
 *
 * - Every finding carries its state in the description. GitLab has no field for
 *   Arniko's six states, and a report that dropped `unknown` or `unreachable`
 *   would tell a reader that every row was equally proven.
 * - A suppressed finding stays in the report with its suppression named. GitLab
 *   has no suppression field, so dropping the row would hide a finding the
 *   operator accepted; the description says which mechanism excluded it.
 *
 * The secret detection report requires a commit sha on every location. When the
 * scan did not read a git checkout, the sha is forty zeros, which is not a
 * commit and is documented as a placeholder rather than presented as one.
 */

import type { ContractDocument, ContractFinding, Severity } from '../contract/types.js';

export const GITLAB_REPORT_SCHEMA_VERSION = '15.2.5';
export const GITLAB_SAST_SCHEMA_URL =
  'https://gitlab.com/gitlab-org/security-products/security-report-schemas/-/raw/master/dist/sast-report-format.json';
export const GITLAB_SECRETS_SCHEMA_URL =
  'https://gitlab.com/gitlab-org/security-products/security-report-schemas/-/raw/master/dist/secret-detection-report-format.json';
/** The sha the secret report carries when the scan read no git checkout. */
export const GITLAB_NO_COMMIT_SHA = '0000000000000000000000000000000000000000';

/** The scanners whose findings belong in the secret detection report. */
const SECRET_SCANNERS = new Set(['arniko-secrets', 'betterleaks', 'trufflehog', 'gitleaks']);

export interface GitLabReportOptions {
  /** The engine version the report names; defaults to the document's own. */
  toolVersion?: string;
  /** The commit the scan read, for the secret report's required location.commit. */
  commitSha?: string | null;
}

interface GitLabIdentifier {
  type: string;
  name: string;
  value: string;
  url?: string;
}

interface GitLabLocation {
  file?: string;
  start_line?: number;
  end_line?: number;
  commit?: { sha: string };
}

interface GitLabVulnerability {
  id: string;
  name: string;
  description: string;
  severity: 'Info' | 'Unknown' | 'Low' | 'Medium' | 'High' | 'Critical';
  solution?: string;
  identifiers: GitLabIdentifier[];
  location: GitLabLocation;
  raw_source_code_extract?: string;
}

interface GitLabScan {
  analyzer: { id: string; name: string; version: string; vendor: { name: string }; url: string };
  scanner: { id: string; name: string; version: string; vendor: { name: string }; url: string };
  start_time: string;
  end_time: string;
  status: 'success' | 'failure';
  type: 'sast' | 'secret_detection';
}

interface GitLabReport {
  version: string;
  schema: string;
  scan: GitLabScan;
  vulnerabilities: GitLabVulnerability[];
}

const SEVERITY: Record<Severity, GitLabVulnerability['severity']> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  info: 'Info',
};

/** `2026-11-24T09:59:58.000Z` → `2026-11-24T09:59:58`, the format the schema requires. */
function gitlabTime(iso: string | null): string {
  if (iso !== null) {
    const parsed = Date.parse(iso);
    if (!Number.isNaN(parsed)) return new Date(parsed).toISOString().slice(0, 19);
  }
  // A document with no timestamp gets the epoch, never the wall clock: two
  // renders of one document must be byte-identical.
  return '1970-01-01T00:00:00';
}

function cweIdOf(cwe: string | null): string | null {
  const match = /CWE-\d+/i.exec(cwe ?? '');
  return match ? match[0].toUpperCase() : null;
}

function identifiersOf(finding: ContractFinding): GitLabIdentifier[] {
  const identifiers: GitLabIdentifier[] = [];
  const cwe = cweIdOf(finding.cwe);
  if (cwe !== null) {
    identifiers.push({
      type: 'cwe',
      name: cwe,
      value: cwe,
      url: `https://cwe.mitre.org/data/definitions/${cwe.slice(4)}.html`,
    });
  }
  const rule = finding.rule ?? finding.scanner;
  if (rule) identifiers.push({ type: 'arniko-rule', name: rule, value: rule });
  if (identifiers.length === 0) {
    identifiers.push({ type: 'arniko-finding', name: finding.id, value: finding.id });
  }
  return identifiers;
}

function descriptionOf(finding: ContractFinding): string {
  const base = finding.message.trim() !== '' ? finding.message : finding.title;
  const parts = [`${base} [state: ${finding.state}]`];
  if (finding.suppression !== null) {
    const reason = finding.suppression.reason.trim();
    parts.push(`Suppressed by ${finding.suppression.kind}${reason !== '' ? `: ${reason}` : ''}.`);
  }
  return parts.join(' ');
}

function locationOf(finding: ContractFinding, commitSha: string | null): GitLabLocation {
  const location: GitLabLocation = {};
  if (finding.location !== null) {
    location.file = finding.location.file;
    if (typeof finding.location.line === 'number') location.start_line = finding.location.line;
  }
  if (commitSha !== null) location.commit = { sha: commitSha };
  return location;
}

function vulnerabilityOf(finding: ContractFinding, commitSha: string | null): GitLabVulnerability {
  const name = finding.title.length > 255 ? finding.title.slice(0, 255) : finding.title;
  return {
    id: finding.id,
    name: name !== '' ? name : finding.id,
    description: descriptionOf(finding),
    severity: SEVERITY[finding.severity],
    ...(finding.remediation !== null && finding.remediation.trim() !== '' ? { solution: finding.remediation } : {}),
    identifiers: identifiersOf(finding),
    location: locationOf(finding, commitSha),
    ...(finding.excerpt !== null && finding.excerpt !== '' ? { raw_source_code_extract: finding.excerpt } : {}),
  };
}

function scanOf(document: ContractDocument, options: GitLabReportOptions, type: GitLabScan['type']): GitLabScan {
  const version = options.toolVersion ?? document.engine.version;
  const tool = {
    id: 'arniko',
    name: 'Dirgha Scan (Arniko)',
    version: version !== '' ? version : '0.0.0',
    vendor: { name: 'Dirgha AI' },
    url: 'https://github.com/Dirgha-AI/arniko',
  };
  return {
    analyzer: { ...tool },
    scanner: { ...tool },
    start_time: gitlabTime(document.scan.startedAt),
    end_time: gitlabTime(document.scan.completedAt),
    status: document.scan.status === 'failed' ? 'failure' : 'success',
    type,
  };
}

function reportOf(
  document: ContractDocument,
  options: GitLabReportOptions,
  type: GitLabScan['type'],
  schema: string,
  findings: readonly ContractFinding[],
  commitSha: string | null,
): GitLabReport {
  return {
    version: GITLAB_REPORT_SCHEMA_VERSION,
    schema,
    scan: scanOf(document, options, type),
    vulnerabilities: findings.map((finding) => vulnerabilityOf(finding, commitSha)),
  };
}

/** The GitLab SAST report for a contract document, as canonical JSON text. */
export function gitlabSastJson(document: ContractDocument, options: GitLabReportOptions = {}): string {
  const report = reportOf(document, options, 'sast', GITLAB_SAST_SCHEMA_URL, document.findings, null);
  return `${JSON.stringify(report, null, 2)}\n`;
}

/** Whether a finding belongs in the secret detection report. */
export function isSecretFinding(finding: ContractFinding): boolean {
  if (SECRET_SCANNERS.has(finding.scanner)) return true;
  return (finding.category ?? '').toLowerCase().startsWith('secret');
}

/** The GitLab Secret Detection report for a contract document, as canonical JSON text. */
export function gitlabSecretsJson(document: ContractDocument, options: GitLabReportOptions = {}): string {
  const commitSha = options.commitSha ?? GITLAB_NO_COMMIT_SHA;
  const findings = document.findings.filter(isSecretFinding);
  const report = reportOf(document, options, 'secret_detection', GITLAB_SECRETS_SCHEMA_URL, findings, commitSha);
  return `${JSON.stringify(report, null, 2)}\n`;
}
