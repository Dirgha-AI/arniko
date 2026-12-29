/**
 * Vim quickfix output: one line per finding, `path:line:column: text`.
 *
 * Vim's errorformat reads the location from the first three fields and the
 * message from the rest. The message comes first and the severity, state and
 * rule follow in parentheses, so the quickfix window shows the sentence a person
 * acts on and the verdict beside it.
 *
 * A finding with no location keeps its line. It is reported against the scanned
 * target at line 0, column 0, because dropping it would hide a scan-wide result
 * from the quickfix list.
 */

import { isSuppressed } from '../contract/present.js';
import type { ContractDocument } from '../contract/types.js';
import { editorLocation } from './emacs.js';

export function vimFromContract(document: ContractDocument): string {
  const fallback = document.scan.target.value ?? '(scan-wide)';
  return document.findings
    .map((finding) => {
      const { path, line, column } = editorLocation(finding, fallback);
      const rule = finding.rule ? ` [${finding.rule}]` : '';
      const excluded = isSuppressed(finding) ? ', excluded' : '';
      return `${path}:${line}:${column}: ${finding.message}${rule} (${finding.severity}, ${finding.state}${excluded})`;
    })
    .join('\n');
}
