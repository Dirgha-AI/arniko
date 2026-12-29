/**
 * GitLab SAST report JSON: the document GitLab's vulnerability widget reads.
 *
 * GitLab publishes the field list for its SAST report format rather than a JSON
 * Schema, so the shape here is that list: a `version`, a `vulnerabilities` array
 * and a `scan` block naming the analyzer, the scanner and the run's status.
 *
 * Three details decide whether the report is usable:
 *
 * - `id` must be stable across runs or GitLab opens a new vulnerability on every
 *   pipeline. It is a UUID derived from the contract's content-derived finding
 *   id, so the same finding keeps its identity until the code it points at
 *   changes.
 * - `location.file` must be repository-relative and must not start with `./`.
 *   A finding with no file is reported against the scanned target, and its
 *   description says it is scan-wide.
 * - `scan.status` is `success` only when every requested scanner completed. A
 *   skipped or failed scanner makes the run `failure`, because a report that
 *   says success while a scanner never ran is the false clean this product
 *   refuses to produce.
 *
 * A suppressed finding stays in the report with `Info` severity and the
 * suppression in its description: GitLab's severity vocabulary has no
 * "suppressed", and every other value can block a merge request.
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
  const startedAt = document.scan.startedAt ?? document.scan.completedAt ?? new Date(0).toISOString();
  const endedAt = document.scan.completedAt ?? document.scan.startedAt ?? startedAt;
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
