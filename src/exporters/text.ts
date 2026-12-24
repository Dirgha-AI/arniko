/**
 * The plain-text report: what a person pastes into a ticket.
 *
 * It is the table's information at reading length rather than column width: the
 * headline, the coverage, one block per finding with its verdict, path and fix,
 * a section for what was excluded with the reason it was excluded, and a section
 * for the exclusions that were refused. Nothing is summarised away, and the
 * output goes through the presentation contract before it is returned, so a
 * regression here fails the same check the table fails.
 *
 * The gate decision is deliberately absent. It is the CLI's sentence about the
 * run, and this file is about the findings.
 */

import {
  coverageLine,
  findingLines,
  headline,
  isSuppressed,
  opaqueValues,
  renderPath,
  riskLine,
  verdictSentence,
  assertPresentable,
} from '../contract/present.js';
import { suppressionsOf } from '../contract/types.js';
import type { ContractDocument, ContractFinding } from '../contract/types.js';

function provenance(finding: ContractFinding): string {
  const parts = [`scanner ${finding.scanner}`, `resolved by ${finding.judgement.rule}`];
  if (finding.rule) parts.unshift(`rule ${finding.rule}`);
  if (finding.cwe) parts.push(finding.cwe);
  if (finding.owasp) parts.push(finding.owasp);
  return parts.join(' · ');
}

function suppressionLine(finding: ContractFinding): string {
  const record = finding.suppression;
  if (!record) return 'Excluded: no record, which is a bug in this report rather than a finding.';
  const by = record.acceptedBy ? ` by ${record.acceptedBy}` : '';
  const expires = record.expires ? ` Expires ${record.expires.slice(0, 10)}.` : '';
  const article = record.kind === 'inline' ? 'an' : 'a';
  return `Excluded by ${article} ${record.kind} rule recorded${by} on ${record.recordedAt.slice(0, 10)}: ${
    record.reason
  }. Source ${record.source}.${expires}`;
}

export interface TextReportOptions {
  /** The engine version, when the caller knows it. */
  toolVersion?: string;
}

export function textFromContract(document: ContractDocument, options: TextReportOptions = {}): string {
  const open = document.findings.filter((finding) => !isSuppressed(finding));
  const excluded = document.findings.filter(isSuppressed);
  const nothingCompleted =
    document.coverage.requested > 0 && document.coverage.completed === 0 && document.findings.length === 0;
  const lines: string[] = [];

  lines.push(`arniko ${options.toolVersion ?? document.engine.version}: scan of ${document.scan.target.value ?? 'an unnamed target'}`);
  const duration = document.scan.durationMs === null ? null : `${(document.scan.durationMs / 1000).toFixed(1)}s`;
  lines.push(
    `Scan ${document.scan.id} ${document.scan.status}${duration ? ` in ${duration}` : ''}. Contract ${document.schema}.`,
  );
  lines.push('');
  lines.push(headline(document));
  lines.push(coverageLine(document));
  const risk = riskLine(document);
  if (risk) lines.push(risk);
  if (document.scan.error) lines.push(`Scan error: ${document.scan.error}`);

  lines.push('');
  if (open.length === 0) {
    lines.push(
      nothingCompleted
        ? 'Findings: not reported — no scanner completed a scan.'
        : 'Findings: none outside the exclusions below.'
    );
  } else {
    lines.push(`Findings (${open.length})`);
    open.forEach((finding, index) => {
      const [verdict, ...rest] = findingLines(finding, { collapsePath: false });
      lines.push('');
      lines.push(`${index + 1}. ${verdict}`);
      for (const line of rest) lines.push(`   ${line}`);
      lines.push(`   ${provenance(finding)}`);
    });
  }

  if (excluded.length > 0) {
    lines.push('');
    lines.push(`Excluded (${excluded.length})`);
    excluded.forEach((finding, index) => {
      lines.push('');
      lines.push(`${index + 1}. ${verdictSentence(finding)}`);
      if (finding.path) lines.push(`   Path: ${renderPath(finding.path, { collapse: true })}.`);
      lines.push(`   ${suppressionLine(finding)}`);
      lines.push(`   ${provenance(finding)}`);
    });
  }

  const suppressions = suppressionsOf(document);
  if (suppressions.ignored.length > 0) {
    lines.push('');
    lines.push(`Exclusions not applied (${suppressions.ignored.length})`);
    for (const ignored of suppressions.ignored) {
      lines.push(`- ${ignored.source} (${ignored.kind}): ${ignored.reason}`);
    }
  }

  lines.push('');
  const opaque = [
    ...opaqueValues(document),
    ...document.findings.map((finding) => finding.suppression?.reason ?? ''),
    ...document.findings.map((finding) => finding.suppression?.source ?? ''),
    ...suppressions.ignored.map((ignored) => ignored.reason),
    ...suppressions.ignored.map((ignored) => ignored.source),
    `Scan ${document.scan.id} ${document.scan.status}`,
  ].filter((value) => value.length > 1);

  return assertPresentable(lines.join('\n'), { opaque });
}
