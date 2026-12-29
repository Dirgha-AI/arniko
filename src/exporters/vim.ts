/**
 * Vim quickfix output: one line per finding, `path:line:column: message`.
 * The severity, state and rule follow in parentheses. A finding with no location
 * is reported against the scanned target at line 0, column 0.
 */

import { isSuppressed } from '../contract/present.js';
import type { ContractDocument } from '../contract/types.js';
import { editorLocation } from './emacs.js';

/** One line per finding: a newline inside a message would split the record. */
function oneLine(text: string): string {
  return text.replace(/\r?\n/g, ' ');
}

export function vimFromContract(document: ContractDocument): string {
  const fallback = document.scan.target.value ?? '(scan-wide)';
  return document.findings
    .map((finding) => {
      const { path, line, column } = editorLocation(finding, fallback);
      const rule = finding.rule ? ` [${finding.rule}]` : '';
      const excluded = isSuppressed(finding) ? ', excluded' : '';
      return `${path}:${line}:${column}: ${oneLine(finding.message)}${rule} (${finding.severity}, ${finding.state}${excluded})`;
    })
    .join('\n');
}
