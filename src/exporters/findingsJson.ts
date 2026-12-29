/**
 * The documented JSON findings projection: one object per finding with the
 * field set a pipeline filters on.
 *
 * This is a projection of the contract document, not a second contract. Every
 * value comes from the validated document: `check_id` is the rule or scanner,
 * `start` and `end` are the finding's point location in UTF-16 columns, `extra`
 * carries the message, severity, metadata, fix and redacted excerpt, and the
 * top-level fields repeat the ones a consumer reads without unwrapping.
 *
 * Two fields state what the native contract does not have rather than inventing
 * it. `metavars` is always an empty object: native findings carry no
 * metavariable bindings. `end` mirrors `start`: the contract records a point,
 * not a span. `lines` is the redacted excerpt the contract already holds, or
 * null when it holds none.
 *
 * `is_ignored` is true when a baseline, inline comment or VEX statement
 * excluded the finding, and `fingerprint` is the contract's content-derived
 * finding id. `errors` names every scanner that did not complete, so a run with
 * a failed or skipped scanner cannot read as a clean result.
 */

import { isSuppressed } from '../contract/present.js';
import type { ContractDocument, ContractFinding } from '../contract/types.js';

export interface FindingsJsonPoint {
  line: number | null;
  col: number | null;
}

export interface FindingsJsonResult {
  check_id: string;
  path: string | null;
  start: FindingsJsonPoint;
  end: FindingsJsonPoint;
  extra: {
    message: string;
    severity: string;
    metadata: Record<string, unknown>;
    fix: string | null;
    lines: string | null;
  };
  engine_kind: 'native';
  fix: string | null;
  message: string;
  metadata: Record<string, unknown>;
  severity: string;
  lines: string | null;
  metavars: Record<string, never>;
  is_ignored: boolean;
  fingerprint: string;
  state: string;
}

export interface FindingsJsonError {
  scanner: string;
  status: string;
  reason: string | null;
  failure_kind: string | null;
  skip_reason: string | null;
}

export interface FindingsJsonDocument {
  schema: 'arniko.findings-json/1';
  engine_kind: 'native';
  results: FindingsJsonResult[];
  errors: FindingsJsonError[];
}

function metadataFor(finding: ContractFinding): Record<string, unknown> {
  return {
    scanner: finding.scanner,
    rule: finding.rule,
    cwe: finding.cwe,
    owasp: finding.owasp,
    category: finding.category,
    state: finding.state,
    confidence: finding.judgement.confidence,
    judgement: finding.judgement.rule,
  };
}

function point(finding: ContractFinding): FindingsJsonPoint {
  const line =
    typeof finding.location?.line === 'number' && Number.isFinite(finding.location.line) && finding.location.line >= 1
      ? Math.trunc(finding.location.line)
      : null;
  const col =
    typeof finding.location?.column === 'number' &&
    Number.isFinite(finding.location.column) &&
    finding.location.column >= 1
      ? Math.trunc(finding.location.column)
      : null;
  return { line, col };
}

export function findingsJsonFromContract(document: ContractDocument): FindingsJsonDocument {
  return {
    schema: 'arniko.findings-json/1',
    engine_kind: 'native',
    results: document.findings.map((finding) => {
      const start = point(finding);
      const metadata = metadataFor(finding);
      const fix = finding.remediation ?? null;
      const lines = finding.excerpt ?? null;
      return {
        check_id: finding.rule ?? finding.scanner,
        path: finding.location?.file ?? null,
        start,
        end: { ...start },
        extra: {
          message: finding.message,
          severity: finding.severity,
          metadata,
          fix,
          lines,
        },
        engine_kind: 'native',
        fix,
        message: finding.message,
        metadata,
        severity: finding.severity,
        lines,
        metavars: {},
        is_ignored: isSuppressed(finding),
        fingerprint: finding.id,
        state: finding.state,
      };
    }),
    errors: document.scanners
      .filter((entry) => entry.status !== 'completed')
      .map((entry) => ({
        scanner: entry.id,
        status: entry.status,
        reason: entry.reason,
        failure_kind: entry.failureKind,
        skip_reason: entry.skipReason,
      })),
  };
}

export function findingsJson(document: ContractDocument): string {
  return `${JSON.stringify(findingsJsonFromContract(document), null, 2)}\n`;
}
