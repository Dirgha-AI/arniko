/**
 * Checkstyle XML: the report format Jenkins, SonarQube and a long list of older
 * CI dashboards know how to parse, because Checkstyle itself has emitted it for
 * twenty years.
 *
 * Checkstyle publishes no schema for its result file — only DTDs for its own
 * configuration and suppressions files — so this projection follows the format
 * documented at https://checkstyle.org/cmdline.html#Output_Format: a `checkstyle`
 * root, one `file` per path, and `error` elements carrying line, column,
 * severity, message and source. `source` is the check's class name in Checkstyle's
 * world, so Arniko writes `arniko.<scanner>.<rule>` and a reader can tell which
 * engine produced a row.
 *
 * A suppressed finding keeps its row with severity `info` and the reason in the
 * message. Checkstyle's severities are `ignore`, `info`, `warning` and `error`,
 * and `info` is the only one a gate ignores, so the row stays visible without
 * failing a build.
 */

import { coverageLine, isSuppressed } from '../contract/present.js';
import { suppressionsOf } from '../contract/types.js';
import type { ContractDocument, ContractFinding, Severity } from '../contract/types.js';
import { escapeXml } from './xml.js';

const SEVERITIES: Record<Severity, 'error' | 'warning' | 'info'> = {
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'info',
  info: 'info',
};

/** XML comments may not contain `--`, and a scanner's reason is free text. */
function commentText(text: string): string {
  return escapeXml(text).replace(/--/g, '- -');
}

function sourceOf(finding: ContractFinding): string {
  if (isSuppressed(finding)) return 'arniko.suppressed';
  const rule = finding.rule ? `.${finding.rule}` : '';
  return `arniko.${finding.scanner}${rule}`;
}

function messageOf(finding: ContractFinding): string {
  const headline = `${finding.message} (${finding.state}, ${finding.judgement.confidence} confidence)`;
  if (!finding.suppression) return headline;
  const record = finding.suppression;
  return `${headline} Suppressed by ${record.kind} ${record.source} on ${record.recordedAt}: ${record.reason}`;
}

export function checkstyleFromContract(document: ContractDocument): string {
  const byFile = new Map<string, string[]>();
  const scanWide = document.scan.target.value ?? '(scan-wide)';

  for (const finding of document.findings) {
    const file = finding.location?.file ?? scanWide;
    const row = `    <error line="${finding.location?.line ?? 1}" column="${
      finding.location?.column ?? 1
    }" severity="${isSuppressed(finding) ? 'info' : SEVERITIES[finding.severity]}" message="${escapeXml(
      messageOf(finding),
    )}" source="${escapeXml(sourceOf(finding))}"/>`;
    const bucket = byFile.get(file);
    if (bucket) bucket.push(row);
    else byFile.set(file, [row]);
  }

  const files = [...byFile.entries()].map(([file, rows]) =>
    [`  <file name="${escapeXml(file)}">`, ...rows, '  </file>'].join('\n'),
  );

  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    `<!-- ${commentText(coverageLine(document))} -->`,
    `<!-- findings: ${document.summary.total}; excluded: ${suppressionsOf(document).total} -->`,
    `<checkstyle version="${escapeXml(document.engine.version)}">`,
    ...files,
    '</checkstyle>',
    '',
  ].join('\n');
}
