/**
 * Rendering the CoverageBench pass/fail matrix.
 *
 * The report is rendered from the result document, never maintained by hand:
 * every cell is the status of one check on one scenario, and every failure
 * carries the expected and actual sentences so a reader can act on it.
 */

import type { CoverageBenchResult } from './types.js';

const CHECK_COLUMNS: ReadonlyArray<{ id: string; label: string }> = [
  { id: 'exit-code', label: 'Exit' },
  { id: 'scanners-listed', label: 'Listed' },
  { id: 'scanner-status', label: 'Status' },
  { id: 'coverage-line', label: 'Coverage' },
  { id: 'named-reason', label: 'Named reason' },
  { id: 'no-false-clean', label: 'No false clean' },
  { id: 'file-census', label: 'File census' },
  { id: 'headline', label: 'Headline' },
  { id: 'gate-sentence', label: 'Gate' },
  { id: 'human-surface', label: 'Human table' },
];

function cell(status: string): string {
  if (status === 'pass') return 'pass';
  if (status === 'fail') return '**FAIL**';
  return '—';
}

function escapeCell(text: string): string {
  return text.replace(/\|/g, '\\|').replace(/\n/g, ' ');
}

export function renderReport(result: CoverageBenchResult): string {
  const lines: string[] = [];
  lines.push('# CoverageBench v0 — pass/fail matrix');
  lines.push('');
  lines.push(
    `**Generated:** ${result.generatedAt} · **Engine:** ${result.engineVersion} · **Commit:** ${result.commit ?? 'unknown'} · **Corpus digest:** \`${result.corpusDigest}\``
  );
  lines.push('');
  lines.push(
    'CoverageBench runs the built `arniko` CLI against a corpus of scenarios where scanner binaries are missing, broken or partial, and checks that the scanner reports what it did not run.'
  );
  lines.push('');
  lines.push('## Verdict');
  lines.push('');
  lines.push(
    `**${result.summary.verdict.toUpperCase()}** — ${result.summary.scenarios} scenarios, ${result.summary.passed} of ${result.summary.checks} checks passed.`
  );
  lines.push('');
  lines.push('## Pass/fail matrix');
  lines.push('');
  lines.push(`| Scenario | ${CHECK_COLUMNS.map((column) => column.label).join(' | ')} |`);
  lines.push(`|---|${CHECK_COLUMNS.map(() => '---').join('|')}|`);
  for (const scenario of result.scenarios) {
    const byId = new Map(scenario.checks.map((entry) => [entry.id, entry.status]));
    lines.push(`| ${scenario.id} | ${CHECK_COLUMNS.map((column) => cell(byId.get(column.id) ?? 'n/a')).join(' | ')} |`);
  }
  lines.push('');
  lines.push('## Scenario results');
  lines.push('');
  lines.push('| Scenario | Exit | Coverage line |');
  lines.push('|---|---|---|');
  for (const scenario of result.scenarios) {
    lines.push(
      `| ${scenario.id} | ${scenario.actual.exitCode ?? 'none'} | ${escapeCell(scenario.actual.coverageLine ?? '—')} |`
    );
  }
  lines.push('');
  lines.push('## Cross-scenario checks');
  lines.push('');
  lines.push('| Check | Result | Detail |');
  lines.push('|---|---|---|');
  for (const entry of result.crossChecks) {
    const status = entry.status === 'pass' ? 'pass' : entry.status === 'fail' ? '**FAIL**' : '—';
    lines.push(`| ${entry.id} | ${status} | ${escapeCell(entry.detail)} |`);
  }
  lines.push('');
  lines.push('## Scenarios');
  lines.push('');
  for (const scenario of result.scenarios) {
    lines.push(`- **${scenario.id}** — ${scenario.title}. ${scenario.description}`);
  }
  lines.push('');
  const failures = result.scenarios.flatMap((scenario) =>
    scenario.checks
      .filter((entry) => entry.status === 'fail')
      .map((entry) => ({ scenario: scenario.id, ...entry }))
  );
  const crossFailures = result.crossChecks.filter((entry) => entry.status === 'fail');
  lines.push('## Failures');
  lines.push('');
  if (failures.length === 0 && crossFailures.length === 0) {
    lines.push('None.');
  } else {
    for (const failure of failures) lines.push(`- **${failure.scenario} / ${failure.id}** — ${failure.detail}`);
    for (const failure of crossFailures) lines.push(`- **${failure.id}** — ${failure.detail}`);
  }
  lines.push('');
  lines.push('## Reproduce');
  lines.push('');
  lines.push('```sh');
  lines.push('pnpm build');
  lines.push('pnpm coveragebench');
  lines.push('```');
  lines.push('');
  return lines.join('\n');
}
