/**
 * CSV, for the spreadsheet a security team actually works from.
 *
 * RFC 4180: a header row, comma-separated fields, CRLF line endings, and a field
 * quoted only when it contains a comma, a quote, a carriage return or a newline.
 * A quote inside a quoted field is doubled.
 *
 * The columns are the contract's facts in a fixed order, and the last three carry
 * the suppression: whether the finding was excluded, by which rule, and why.
 * Leaving them off would make the spreadsheet a report of what survived a filter
 * rather than of what was found.
 */

import { coverageLine } from '../contract/present.js';
import type { ContractDocument } from '../contract/types.js';

export const CSV_COLUMNS = [
  'state',
  'severity',
  'confidence',
  'scanner',
  'rule',
  'cwe',
  'file',
  'line',
  'title',
  'message',
  'remediation',
  'suppressed',
  'suppression_kind',
  'suppression_source',
  'suppression_reason',
  'suppression_recorded_at',
  'suppression_expires',
] as const;

function field(value: string | number | null | undefined): string {
  const text = value === null || value === undefined ? '' : String(value);
  return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

/**
 * A row of a spreadsheet cannot hold the coverage, so a run that did not check
 * everything writes it as a trailer row with `state` of `coverage`. The state
 * column is a closed vocabulary of finding states, so a reader who filters on it
 * never confuses this row with a finding; a reader who does not sees the sentence
 * that says the file is incomplete. A run with complete coverage writes no
 * trailer: an empty file then means "scanned, found nothing", which is true.
 */
function coverageTrailer(document: ContractDocument): string[] | null {
  const incomplete = document.coverage.completed !== document.coverage.requested;
  if (!incomplete) return null;
  const row = [
    'coverage',
    '',
    '',
    '',
    '',
    '',
    document.scan.target.value ?? '',
    '',
    'Coverage for this run',
    coverageLine(document),
    '',
    '',
    '',
    '',
    '',
    '',
    '',
  ];
  return row.map(field);
}

export function csvFromContract(document: ContractDocument): string {
  const rows: string[] = [CSV_COLUMNS.join(',')];
  for (const finding of document.findings) {
    const suppression = finding.suppression;
    rows.push(
      [
        finding.state,
        finding.severity,
        finding.judgement.confidence,
        finding.scanner,
        finding.rule,
        finding.cwe,
        finding.location?.file ?? null,
        finding.location?.line ?? null,
        finding.title,
        finding.message,
        finding.remediation,
        suppression ? 'true' : 'false',
        suppression?.kind ?? null,
        suppression?.source ?? null,
        suppression?.reason ?? null,
        suppression?.recordedAt ?? null,
        suppression?.expires ?? null,
      ]
        .map(field)
        .join(','),
    );
  }
  const trailer = coverageTrailer(document);
  if (trailer) rows.push(trailer.join(','));
  return `${rows.join('\r\n')}\r\n`;
}
