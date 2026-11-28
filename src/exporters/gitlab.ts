/**
 * GitLab Code Quality: a single JSON array, as GitLab's merge-request widget
 * reads it.
 *
 * GitLab publishes no JSON Schema for this report, only the field list in its
 * documentation, so the shape here is exactly that list: every object carries
 * `description`, `check_name`, `fingerprint` and `location.path`, with `severity`
 * from GitLab's five-value vocabulary and `location.lines.begin` for the line.
 *
 * Two details decide whether the report is usable at all:
 *
 * - `fingerprint` must be stable across runs or GitLab sees a new issue on every
 *   pipeline. It is the sha256 of the contract's content-derived finding id, so
 *   the same finding keeps its identity until the code it points at changes.
 * - `location.path` must be a repository-relative path and must not start with
 *   `./`. A finding with no file is a scan-wide result; it is reported against the
 *   scanned target rather than dropped, and its description says so.
 *
 * A suppressed finding is not dropped either: it becomes an `info` row, because
 * GitLab's severity vocabulary has no "suppressed" and every other value can
 * block a merge request.
 */

import { createHash } from 'node:crypto';
import { isSuppressed } from '../contract/present.js';
import type { ContractDocument, ContractFinding, Severity } from '../contract/types.js';

export interface GitLabCodeQualityEntry {
  description: string;
  check_name: string;
  fingerprint: string;
  severity: 'info' | 'minor' | 'major' | 'critical' | 'blocker';
  location: { path: string; lines: { begin: number } };
}

const SEVERITIES: Record<Severity, GitLabCodeQualityEntry['severity']> = {
  critical: 'critical',
  high: 'major',
  medium: 'minor',
  low: 'info',
  info: 'info',
};

function relative(path: string): string {
  return path.replace(/^\.\//, '').replace(/^\/+/, '');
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

export function gitlabFromContract(document: ContractDocument): GitLabCodeQualityEntry[] {
  const target = document.scan.target.value ?? '';
  return document.findings.map((finding) => ({
    description: description(finding),
    check_name: finding.rule ?? finding.title,
    fingerprint: createHash('sha256').update(finding.id, 'utf8').digest('hex'),
    severity: isSuppressed(finding) ? 'info' : SEVERITIES[finding.severity],
    location: {
      path: relative(finding.location?.file ?? target) || 'arniko-scan',
      lines: { begin: finding.location?.line ?? 1 },
    },
  }));
}

export function gitlabJson(document: ContractDocument): string {
  return `${JSON.stringify(gitlabFromContract(document), null, 2)}\n`;
}
