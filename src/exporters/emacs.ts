/**
 * Emacs compile-mode output: one line per finding, `path:line:column: text`.
 *
 * The line is the whole record. An editor jumps to the location from the first
 * three fields and shows the rest as the message, so the severity and the state
 * come before the sentence: a reader scanning the buffer sees how serious the
 * finding is and what the analysis decided before reading why.
 *
 * A finding with no location keeps its line. It is reported against the scanned
 * target at line 0, column 0, because dropping it would hide a scan-wide result
 * from the buffer the operator is reading.
 */

import { isSuppressed } from '../contract/present.js';
import type { ContractDocument, ContractFinding } from '../contract/types.js';

export interface EditorLocation {
  path: string;
  line: number;
  column: number;
}

/** The location fields an editor can jump to, with 0 for a finding that has none. */
export function editorLocation(finding: ContractFinding, fallback: string): EditorLocation {
  const path = finding.location?.file ?? fallback;
  const line =
    typeof finding.location?.line === 'number' && Number.isFinite(finding.location.line) && finding.location.line >= 1
      ? Math.trunc(finding.location.line)
      : 0;
  const column =
    typeof finding.location?.column === 'number' && Number.isFinite(finding.location.column) && finding.location.column >= 1
      ? Math.trunc(finding.location.column)
      : 0;
  return { path, line, column };
}

export function emacsFromContract(document: ContractDocument): string {
  const fallback = document.scan.target.value ?? '(scan-wide)';
  return document.findings
    .map((finding) => {
      const { path, line, column } = editorLocation(finding, fallback);
      const rule = finding.rule ? ` [${finding.rule}]` : '';
      const excluded = isSuppressed(finding) ? ' excluded' : '';
      return `${path}:${line}:${column}: ${finding.severity} ${finding.state}${excluded}: ${finding.message}${rule}`;
    })
    .join('\n');
}
