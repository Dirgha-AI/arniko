/**
 * Rendering a scorecard as Markdown.
 *
 * The page is generated from the scorecard document, never edited by hand, so
 * every number on it is the one the run produced. It leads with the gate, then
 * the per-category table, then which scanner answered which category, and it
 * ends with what the benchmark does not prove: a reader who takes a row as a
 * parity claim should meet the limits in the same page.
 */

import { PARITY_CATEGORY_LABELS, type CoverageCell, type ParityDetection, type ParityScorecard } from './types.js';

function percent(value: number | null): string {
  return value === null ? '—' : `${(value * 100).toFixed(1)}%`;
}

function cell(value: string): string {
  return value.replaceAll('|', '\\|');
}

function detectionRow(label: string, entry: ParityDetection): string {
  return `| ${cell(label)} | ${entry.cases} | ${entry.planted} | ${entry.detected} | ${entry.missed} | ${percent(entry.recall)} | ${entry.clean_cases} | ${entry.false_positives} | ${percent(entry.precision)} |`;
}

function coverageCell(entry: CoverageCell): string {
  if (entry.status === 'not-configured') return 'not configured';
  if (entry.status === 'missing') return 'missing';
  if (entry.status === 'failed') return 'failed';
  return `ran ${entry.detected}/${entry.planted}`;
}

export function renderMarkdown(scorecard: ParityScorecard): string {
  const scanners = [...new Set(scorecard.coverage.map((entry) => entry.scanner))].sort();
  const lines: string[] = [];

  lines.push('# Parity scorecard', '');
  lines.push(
    `Corpus \`${scorecard.corpus.id}\` ${scorecard.corpus.version}: ${scorecard.corpus.cases} cases (${scorecard.corpus.planted_cases} planted, ${scorecard.corpus.clean_cases} clean controls) over ${scorecard.corpus.files} pinned files.`,
    '',
    `Corpus digest \`${scorecard.corpus.digest || 'unavailable'}\`; engine \`${scorecard.engine.name}\` ${scorecard.engine.version}.`,
    '',
  );

  lines.push(`## 0 false-clean gate: ${scorecard.gate.pass ? 'PASS' : 'FAIL'}`, '');
  lines.push(`Requirement: ${scorecard.gate.requirement}.`, '');
  if (scorecard.gate.pass) {
    lines.push(`${scorecard.overall.detected} of ${scorecard.overall.planted} planted issues were detected.`, '');
  } else {
    lines.push('| case | issue | category | why nothing detected it |', '| --- | --- | --- | --- |');
    for (const failure of scorecard.gate.failures) {
      lines.push(`| ${cell(failure.case)} | ${cell(failure.issue)} | ${cell(PARITY_CATEGORY_LABELS[failure.category])} | ${cell(failure.reason)} |`);
    }
    lines.push('');
  }

  lines.push('## By category', '');
  lines.push('| category | cases | planted | detected | missed | recall | clean controls | false positives | precision |');
  lines.push('| --- | --- | --- | --- | --- | --- | --- | --- | --- |');
  for (const entry of scorecard.categories) lines.push(detectionRow(PARITY_CATEGORY_LABELS[entry.category], entry));
  lines.push(detectionRow('**overall**', scorecard.overall), '');
  lines.push(
    'Recall is `detected / planted`; precision is `detected / (detected + false positives)`, where a false positive is any finding on a clean control. A dash is 0 of 0, not 0%. Unmatched findings in planted trees are not counted as false positives: they may be real issues this corpus did not label.',
    '',
  );

  lines.push('## Tool coverage', '');
  lines.push(`| category | ${scanners.map(cell).join(' | ')} |`);
  lines.push(`| --- | ${scanners.map(() => '---').join(' | ')} |`);
  for (const category of scorecard.categories) {
    const row = scanners.map((scanner) => coverageCell(scorecard.coverage.find((entry) => entry.category === category.category && entry.scanner === scanner)!));
    lines.push(`| ${cell(PARITY_CATEGORY_LABELS[category.category])} | ${row.map(cell).join(' | ')} |`);
  }
  lines.push('');

  lines.push('## Scanners', '');
  lines.push('| scanner | transport | status | reason |', '| --- | --- | --- | --- |');
  for (const scanner of scorecard.scanners) {
    lines.push(`| ${cell(scanner.id)} | ${scanner.transport} | ${scanner.status} | ${cell(scanner.reason ?? '')} |`);
  }
  lines.push('');

  lines.push('## Advisory database', '');
  lines.push(
    scorecard.database && scorecard.database.length > 0
      ? scorecard.database.map((entry) => `- \`${entry.ecosystem}\`: ${entry.records} record${entry.records === 1 ? '' : 's'}`).join('\n')
      : 'No case in this corpus names an advisory source, so no database was built.',
  );
  lines.push('');

  lines.push('## What this benchmark does not prove', '');
  for (const item of scorecard.non_coverage) lines.push(`- **${item.statement}** ${item.why}`);
  lines.push('');

  lines.push('## Raw artifacts', '');
  lines.push('One JSON document per case and scanner is written under `raw/<category>/<case>/<scanner>.json` beside this scorecard. They hold no timestamps and no absolute paths.');
  lines.push('');

  return lines.join('\n');
}
