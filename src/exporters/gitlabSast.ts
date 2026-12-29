/**
 * GitLab SAST report JSON, following GitLab's published SAST report schema:
 * `version`, `vulnerabilities` and a `scan` block. Timestamps are second
 * precision with no zone suffix. `id` is a stable UUID derived from the contract
 * finding id. `scan.status` is `success` only when every scanner completed. A
 * suppressed finding stays with `Info` severity and the suppression in its
 * description.
 */

import { createHash } from 'node:crypto';
import { isSuppressed } from '../contract/present.js';
import type { ContractDocument, ContractFinding, Severity } from '../contract/types.js';

export interface GitLabSastIdentifier {
  type: string;
  name: string;
  value: string;
  url?: string;
}

export interface GitLabSastVulnerability {
  id: string;
  category: 'sast';
  name: string;
  message: string;
  description: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low' | 'Info' | 'Unknown';
  scanner: { id: string; name: string };
  location: { file: string; start_line: number; end_line: number };
  identifiers: GitLabSastIdentifier[];
}

export interface GitLabSastReport {
  version: string;
  vulnerabilities: GitLabSastVulnerability[];
  scan: {
    analyzer: { id: string; name: string; vendor: { name: string }; version: string };
    scanner: { id: string; name: string; vendor: { name: string }; version: string };
    type: 'sast';
    start_time: string;
    end_time: string;
    status: 'success' | 'failure';
  };
}

export interface GitLabSastOptions {
  /** The engine version, when the caller knows it. */
  toolVersion?: string;
}

const SEVERITIES: Record<Severity, GitLabSastVulnerability['severity']> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  info: 'Info',
};

/** GitLab's schema requires `YYYY-MM-DDTHH:MM:SS`: no milliseconds, no zone suffix. */
function secondPrecision(iso: string): string {
  return iso.slice(0, 19);
}

function relative(path: string): string {
  return path.replace(/^\.\//, '').replace(/^\/+/, '');
}

/** A deterministic UUID-shaped identifier derived from the contract finding id. */
function vulnerabilityId(findingId: string): string {
  const hex = createHash('sha256').update(findingId, 'utf8').digest('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

function identifiersFor(finding: ContractFinding): GitLabSastIdentifier[] {
  const cwe = /\bCWE[-_ ]?(\d+)\b/i.exec(finding.cwe ?? '');
  if (cwe) {
    const value = `CWE-${cwe[1]}`;
    return [
      {
        type: 'cwe',
        name: value,
        value,
        url: `https://cwe.mitre.org/data/definitions/${cwe[1]}.html`,
      },
    ];
  }
  const name = finding.rule ?? finding.scanner;
  return [{ type: 'other', name, value: name }];
}

function description(finding: ContractFinding): string {
  const where = finding.location
    ? `${finding.location.file}${finding.location.line === null ? '' : `:${finding.location.line}`}`
    : 'a scan-wide result';
  const verdict = `${finding.state}, ${finding.severity} severity, ${finding.judgement.confidence} confidence`;
  if (!finding.suppression) return `${finding.message} (${verdict}; ${where})`;
  const record = finding.suppression;
  return `${finding.message} (${verdict}; ${where}; suppressed by ${record.kind} ${record.source}: ${record.reason})`;
}

export function gitlabSastFromContract(document: ContractDocument, options: GitLabSastOptions = {}): GitLabSastReport {
  const target = document.scan.target.value ?? '';
  const version = options.toolVersion ?? document.engine.version;
  const analyzer = { id: 'arniko', name: 'Arniko', vendor: { name: 'Dirgha' }, version };
  const startedAt = secondPrecision(document.scan.startedAt ?? document.scan.completedAt ?? new Date(0).toISOString());
  const endedAt = secondPrecision(document.scan.completedAt ?? document.scan.startedAt ?? startedAt);
  const complete = document.scanners.every((entry) => entry.status === 'completed');

  return {
    version: '15.0.0',
    vulnerabilities: document.findings.map((finding) => ({
      id: vulnerabilityId(finding.id),
      category: 'sast',
      name: finding.title,
      message: finding.message,
      description: description(finding),
      severity: isSuppressed(finding) ? 'Info' : SEVERITIES[finding.severity],
      scanner: { id: 'arniko', name: 'Arniko' },
      location: {
        file: relative(finding.location?.file ?? target) || 'arniko-scan',
        start_line: finding.location?.line ?? 1,
        end_line: finding.location?.line ?? 1,
      },
      identifiers: identifiersFor(finding),
    })),
    scan: {
      analyzer,
      scanner: analyzer,
      type: 'sast',
      start_time: startedAt,
      end_time: endedAt,
      status: complete ? 'success' : 'failure',
    },
  };
}

export function gitlabSastJson(document: ContractDocument, options: GitLabSastOptions = {}): string {
  return `${JSON.stringify(gitlabSastFromContract(document, options), null, 2)}\n`;
}
