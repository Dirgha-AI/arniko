import path from 'node:path';

/**
 * Shared scanner contract.
 *
 * Every adapter reports one of three outcomes: `completed`, `skipped` or
 * `failed`. A skipped scanner never ran because its binary is absent; the
 * reason travels with the result so a caller can tell "clean" from "did not
 * look". No adapter fabricates findings.
 */

import type { ScanFinding, ScanResult, ScanSeverity, ScanStatus, ScanTarget, ScanTool } from '../types/index.js';

/** Outcome of one scanner within a scan. */
export type ScannerOutcome = Extract<ScanStatus, 'completed' | 'skipped' | 'failed'>;

const SEVERITY_BY_NAME: Record<string, ScanSeverity> = {
  critical: 'critical',
  crit: 'critical',
  blocker: 'critical',
  high: 'high',
  error: 'high',
  major: 'high',
  severe: 'high',
  medium: 'medium',
  moderate: 'medium',
  warning: 'medium',
  warn: 'medium',
  low: 'low',
  minor: 'low',
  negligible: 'low',
  note: 'low',
  info: 'info',
  informational: 'info',
  unknown: 'info',
  none: 'info',
};

/**
 * Normalises any tool's severity label into Arniko's five-level scale.
 *
 * Adapters emit mixed casing (`CRITICAL` from deepteam) and non-standard
 * labels (`Negligible`, `Unknown` from grype, `informational`). Without one
 * mapping the CLI's critical check, the SARIF levels and the risk score all
 * disagree about what a finding is worth.
 */
/**
 * A finding's file path, in the form the target was given in.
 *
 * opengrep reports absolute paths and bearer prefixes the scanned root; trivy
 * and grype report a path relative to it (`package-lock.json`). A consumer that
 * resolves that against its working directory points at a file that is not
 * there, so the root is prepended here. A container target is an image name
 * rather than a directory, and an absolute path is kept as it is.
 */
export function reportedPath(reported: unknown, root?: string): string | undefined {
  if (typeof reported !== 'string' || reported === '') return undefined;
  const relative = reported.replace(/^\/+/, '');
  if (!root || !path.isAbsolute(root)) return relative;
  if (reported === root || reported.startsWith(`${root}/`)) return reported;
  return path.join(root, relative);
}

export function normaliseSeverity(value: unknown): ScanSeverity {
  if (typeof value === 'number' && Number.isFinite(value)) {
    if (value >= 9) return 'critical';
    if (value >= 7) return 'high';
    if (value >= 4) return 'medium';
    if (value > 0) return 'low';
    return 'info';
  }

  const key = String(value ?? '').trim().toLowerCase();
  return SEVERITY_BY_NAME[key] ?? 'info';
}

/** Orders severities so findings can be sorted most-severe first. */
export function severityRank(severity: ScanSeverity): number {
  switch (severity) {
    case 'critical':
      return 4;
    case 'high':
      return 3;
    case 'medium':
      return 2;
    case 'low':
      return 1;
    default:
      return 0;
  }
}

function baseResult(
  tool: ScanTool | string,
  target: ScanTarget,
  startedAt: number | Date,
  status: ScannerOutcome,
  findings: ScanFinding[],
  reason?: string
): ScanResult {
  const start = startedAt instanceof Date ? startedAt.getTime() : startedAt;
  const completedAt = new Date();
  return {
    scanId: `${String(tool)}-${start}`,
    status,
    tool: tool as ScanTool,
    target,
    findings,
    startedAt: new Date(start),
    completedAt,
    durationMs: completedAt.getTime() - start,
    reason,
  };
}

/**
 * A scanner whose binary is absent. Not an error, not a result.
 *
 * `metadata` carries what the adapter knows even though it produced nothing —
 * the rule sources it was refused are the case that matters, because the reason
 * for a skip has to reach the document and not only the console line.
 */
export function skippedResult(
  tool: ScanTool | string,
  target: ScanTarget,
  startedAt: number | Date,
  reason: string,
  metadata?: Record<string, unknown>
): ScanResult {
  const result = baseResult(tool, target, startedAt, 'skipped', [], reason);
  return metadata ? { ...result, metadata } : result;
}

/**
 * A scanner that started and could not finish.
 *
 * Findings are kept when it finished some of the work: a run that checked four
 * of eight probes and broke on the rest found what it found, and reporting none
 * of it would throw away real results along with the honesty about the rest.
 */
export function failedResult(
  tool: ScanTool | string,
  target: ScanTarget,
  startedAt: number | Date,
  reason: string,
  findings: ScanFinding[] = [],
  failureKind?: 'timeout' | 'exit_nonzero' | 'parse_error' | 'crash' | 'service_unavailable' | 'internal' | 'version_unverified'
): ScanResult {
  return { ...baseResult(tool, target, startedAt, 'failed', findings, reason), failureKind };
}

/**
 * One failure a tool reported about its own work, in the tool's own words.
 */
export interface ToolReportError {
  /** The file the tool was working on, when it names one. */
  file?: string;
  /** The tool's own sentence about what went wrong. */
  message: string;
}

/**
 * A run that names its own failures and produces no findings is a failed run.
 *
 * Not every tool stops when part of its work fails. bandit records an
 * unparseable file in `errors` and carries on; checkov counts `parsing_errors`
 * and exits 0 unless `CHECKOV_PARSE_ERROR_FAIL` says otherwise; a SARIF run can
 * carry `executionSuccessful: false` and error-level notifications beside an
 * empty `results` array; dependency-check lists `scanInfo.analysisExceptions`
 * and reports no dependencies. Each is the tool telling the truth about work it
 * could not do, and a report with no findings beside it is the same false clean
 * as a crashed run that exits quietly.
 *
 * Findings that did arrive are real and are kept: a tool that read nine files of
 * ten found what it found, and the count of what it could not read travels in
 * the metadata.
 */
export function failedForReportedErrors<T extends ScanFinding>(
  tool: ScanTool | string,
  target: ScanTarget,
  startedAt: number | Date,
  errors: ToolReportError[],
  findings: T[]
): ScanResult | undefined {
  if (findings.length > 0 || errors.length === 0) return undefined;
  const first = errors[0]!;
  const more = errors.length - 1;
  const where = first.file ? ` in ${first.file}` : '';
  return failedResult(
    tool,
    target,
    startedAt,
    `${tool} reported no results and ${errors.length} error(s): ${first.message}${where}${
      more > 0 ? `, and ${more} more` : ''
    }`,
    findings,
    'parse_error'
  );
}

/** A scanner that ran to completion. */
export function completedResult(
  tool: ScanTool | string,
  target: ScanTarget,
  startedAt: number | Date,
  findings: ScanFinding[],
  metadata?: Record<string, unknown>
): ScanResult {
  return { ...baseResult(tool, target, startedAt, 'completed', findings), metadata };
}

/** Reads the reason out of a result that did not complete. */
export function resultReason(result: ScanResult): string | undefined {
  return result.error ?? result.reason;
}
