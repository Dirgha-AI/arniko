/**
 * GitHub workflow commands: one annotation line per finding, written to stdout
 * inside a GitHub Actions step, which is how a scan shows up on the pull request
 * that introduced the code without any upload step or token.
 *
 * The grammar is GitHub's, and it is unforgiving: a line starts with `::`, names
 * a command, carries `key=value` properties separated by commas, then `::` and
 * the message. Percent, carriage return and newline must be escaped in the
 * message; the properties escape comma and colon as well, because those are the
 * separators. A message that contains an unescaped newline is silently truncated,
 * which is exactly how a report of twenty findings becomes a report of one.
 *
 * Severity maps to the three commands GitHub renders: `error`, `warning` and
 * `notice`. A suppressed finding is a `notice` with the reason in it, so it
 * appears on the pull request and obstructs nothing.
 */

import { isSuppressed } from '../contract/present.js';
import type { ContractDocument, ContractFinding, Severity } from '../contract/types.js';

const COMMANDS: Record<Severity, 'error' | 'warning' | 'notice'> = {
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'notice',
  info: 'notice',
};

/** GitHub's message escaping: the three characters that break a command line. */
function escapeMessage(text: string): string {
  return text.replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}

/** Property escaping adds the two separators. */
function escapeProperty(text: string): string {
  return escapeMessage(text).replace(/:/g, '%3A').replace(/,/g, '%2C');
}

/** A finding as one workflow command. */
export function annotationLine(finding: ContractFinding): string {
  const command = isSuppressed(finding) ? 'notice' : COMMANDS[finding.severity];
  const title = finding.rule ? `${finding.rule}: ${finding.title}` : finding.title;
  const properties: string[] = [];
  if (finding.location) {
    properties.push(`file=${escapeProperty(finding.location.file)}`);
    if (finding.location.line !== null) {
      properties.push(`line=${finding.location.line}`);
      if (finding.location.column !== null) properties.push(`col=${finding.location.column}`);
    }
  }
  properties.push(`title=${escapeProperty(title)}`);

  const evidence = `${finding.state}, ${finding.severity} severity, ${finding.judgement.confidence} confidence`;
  const where = finding.location
    ? `${finding.location.file}${finding.location.line === null ? '' : `:${finding.location.line}`}`
    : 'the whole scan';
  const suppression = finding.suppression
    ? ` Suppressed by ${finding.suppression.kind} ${finding.suppression.source}: ${finding.suppression.reason}`
    : '';
  const fix = finding.remediation ? ` Fix: ${finding.remediation}` : '';

  return `::${command} ${properties.join(',')}::${escapeMessage(
    `${finding.message} at ${where} (${evidence}).${suppression}${fix}`,
  )}`;
}

/**
 * The whole report: one annotation per finding, then one summary notice that
 * names the coverage and the exclusions so a reader of the pull request sees what
 * the run did not check.
 */
export function githubFromContract(document: ContractDocument, coverage: string): string {
  const lines = document.findings.map(annotationLine);
  lines.push(`::notice title=arniko::${escapeMessage(coverage)}`);
  return `${lines.join('\n')}\n`;
}
