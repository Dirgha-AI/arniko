/**
 * Single-line editor formats: Emacs and Vim.
 *
 * Both are one line per finding, shaped for an editor's error list rather than
 * for a report a person reads. The line carries the state and, for a suppressed
 * finding, the suppression, because a format that dropped either would present
 * an `unknown` row and a `reachable` row as the same claim.
 */

import type { ContractDocument, ContractFinding, Severity } from '../contract/types.js';

const EMACS_SEVERITY: Record<Severity, string> = {
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'info',
  info: 'info',
};

const VIM_SEVERITY: Record<Severity, string> = {
  critical: 'E',
  high: 'E',
  medium: 'W',
  low: 'I',
  info: 'I',
};

function messageOf(finding: ContractFinding): string {
  const base = finding.message.trim() !== '' ? finding.message : finding.title;
  const parts = [`${base} [state: ${finding.state}]`];
  if (finding.suppression !== null) {
    const reason = finding.suppression.reason.trim();
    parts.push(`Suppressed by ${finding.suppression.kind}${reason !== '' ? `: ${reason}` : ''}.`);
  }
  return parts.join(' ').replace(/\r?\n/g, ' ');
}

function positionOf(finding: ContractFinding): { file: string; line: number; column: number } {
  const file = finding.location?.file ?? '';
  const line = typeof finding.location?.line === 'number' ? finding.location.line : 1;
  const column = typeof finding.location?.column === 'number' ? finding.location.column : 1;
  return { file, line, column };
}

function excerptLine(finding: ContractFinding): string {
  const first = (finding.excerpt ?? '').split(/\r?\n/)[0] ?? '';
  return first.trim();
}

/** `path:line:col:error(rule):line text:message`, one line per finding. */
export function emacsFromContract(document: ContractDocument): string {
  return document.findings
    .map((finding) => {
      const { file, line, column } = positionOf(finding);
      const rule = finding.rule ?? finding.scanner;
      return `${file}:${line}:${column}:${EMACS_SEVERITY[finding.severity]}(${rule}):${excerptLine(finding)}:${messageOf(finding)}`;
    })
    .join('\n');
}

/** `path:line:col:E:rule:message`, one line per finding. */
export function vimFromContract(document: ContractDocument): string {
  return document.findings
    .map((finding) => {
      const { file, line, column } = positionOf(finding);
      const rule = finding.rule ?? finding.scanner;
      return `${file}:${line}:${column}:${VIM_SEVERITY[finding.severity]}:${rule}:${messageOf(finding)}`;
    })
    .join('\n');
}
