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
import { severityForScanModel } from '../triage/severity.js';

/** Outcome of one scanner within a scan. */
export type ScannerOutcome = Extract<ScanStatus, 'completed' | 'skipped' | 'failed'>;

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

/**
 * Normalises any tool's severity label into Arniko's five-level scale.
 *
 * Adapters emit mixed casing (`CRITICAL` from deepteam) and non-standard
 * labels (`Negligible`, `Unknown` from grype, `informational`), and some emit
 * a CVSS vector. The canonical mapping lives in `src/triage/severity.ts`; this
 * is its projection onto the five-level model the scan types carry, where
 * `unknown` reads `info`.
 */
export function normaliseSeverity(value: unknown): ScanSeverity {
  return severityForScanModel(value);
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

/**
 * The contract's cap on a scanner's own explanation.
 *
 * `schema/findings-2.schema.json` bounds every scanner `reason` at 2,048
 * characters. A tool that quotes the file it could not parse can write far more
 * than that — opengrep's `PartialParsing` error quotes the whole excerpt — and a
 * reason past the cap failed validation and discarded the document the other
 * scanners had populated (D-041). The producer clamps instead, with a marker
 * that says a reader is looking at the front of the text.
 */
export const MAX_REASON = 2048;

const REASON_TRUNCATION_MARKER = ' … [truncated]';

/** Bounds a scanner reason to the contract's limit, marking the cut. */
export function clampReason(reason: string): string {
  if (reason.length <= MAX_REASON) return reason;
  let cut = reason.slice(0, MAX_REASON - REASON_TRUNCATION_MARKER.length);
  // Do not leave half a surrogate pair at the end of the cut.
  const last = cut.charCodeAt(cut.length - 1);
  if (last >= 0xd800 && last <= 0xdbff) cut = cut.slice(0, -1);
  return `${cut}${REASON_TRUNCATION_MARKER}`;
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
    reason: reason === undefined ? undefined : clampReason(reason),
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
