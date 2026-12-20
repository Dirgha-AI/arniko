/**
 * The dashboard, as one static HTML file.
 *
 * No client JavaScript, no external stylesheet, no font to fetch: a reader in an
 * air-gapped install opens the file and gets the whole report. Every value that
 * came from a scanner is escaped through `esc`, because a finding title or a
 * file path is untrusted text and a page that renders it raw is an injection
 * sink with a table around it.
 *
 * The page leads with what it cannot tell you. A run that did not complete, a
 * history line that would not parse and a diff whose newer run lacks a producer
 * are all more important than the counts, because the counts are only as good
 * as the runs behind them.
 */

import { esc } from '../api/html.js';
import { diffRuns } from './history.js';
import type { AggregateFinding, AggregateRun, RunDiff, SeverityTally } from './types.js';
import { emptySeverityTally } from './types.js';

export interface DashboardOptions {
  title?: string;
  /** Run to diff from. Defaults to the second-newest stored run. */
  from?: string | null;
  /** Run to diff to. Defaults to the newest stored run. */
  to?: string | null;
  /** Fixed for a reproducible file; defaults to now. */
  generatedAt?: string;
  /** Rows shown per table before the rest are counted. */
  limit?: number;
}

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;

function when(value: string): string {
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? value : new Date(parsed).toISOString().replace('T', ' ').slice(0, 19) + 'Z';
}

/** A severity tally as one line, every class named so a zero is visible. */
function tallyLine(tally: SeverityTally): string {
  return SEVERITIES.map((severity) => `${severity} ${tally[severity]}`).join(' · ');
}

function locationOf(finding: AggregateFinding): string {
  if (!finding.location) return 'no location';
  const { file, line, column } = finding.location;
  return `${file}${line === null ? '' : `:${line}`}${column === null ? '' : `:${column}`}`;
}

/** A table body limited to `limit` rows, with the remainder counted rather than dropped. */
function limitedRows(
  findings: readonly AggregateFinding[],
  limit: number,
  cells: (finding: AggregateFinding) => string[],
): string {
  const rows = findings.slice(0, limit).map((finding) => `<tr>${cells(finding).join('')}</tr>`);
  if (findings.length > limit) {
    rows.push(
      `<tr><td colspan="6" class="muted">and ${findings.length - limit} more, not shown on this page</td></tr>`,
    );
  }
  return rows.join('\n');
}

function findingCells(finding: AggregateFinding, withRun?: string): string[] {
  const state = finding.suppressed ? '<span class="badge muted">Suppressed</span>' : '<span class="badge info">Actionable</span>';
  return [
    ...(withRun === undefined ? [] : [`<th scope="row"><code>${esc(withRun)}</code></th>`]),
    `<td><span class="sev ${esc(finding.severity)}">${esc(finding.severity)}</span></td>`,
    `<td><code>${esc(finding.ruleId)}</code></td>`,
    `<td><code>${esc(finding.package ?? '')}</code></td>`,
    `<td><code>${esc(locationOf(finding))}</code></td>`,
    `<td>${esc(finding.message)}</td>`,
    `<td>${state}</td>`,
  ];
}

function runSummary(run: AggregateRun): string {
  const producer = run.producers.map((entry) => entry.name).join(', ') || 'unknown producer';
  return `${run.findings.length} finding(s), ${run.summary.suppressed} suppressed, ${run.summary.actionable} actionable · ${producer}`;
}

function diffSection(runs: readonly AggregateRun[], options: DashboardOptions, limit: number): string {
  const heading = '<h2 id="diff-heading">Diff</h2>';
  const pair = ((): [AggregateRun, AggregateRun] | null => {
    if (runs.length < 2) return null;
    const newest = runs[runs.length - 1] as AggregateRun;
    const previous = runs[runs.length - 2] as AggregateRun;
    const from = options.from ?? previous.id;
    const to = options.to ?? newest.id;
    const fromRun = runs.find((run) => run.id === from);
    const toRun = runs.find((run) => run.id === to);
    return fromRun && toRun ? [fromRun, toRun] : null;
  })();

  if (!pair) {
    const reason = runs.length < 2 ? 'A diff needs two runs, and this history has fewer.' : 'One of the requested runs is not stored, so no diff is shown.';
    return `<section id="diff" aria-labelledby="diff-heading">${heading}<p class="muted">${esc(reason)}</p></section>`;
  }

  const diff: RunDiff = diffRuns(pair[0], pair[1]);
  const notice = diff.comparable ? '' : `<p class="notice"><strong>Not comparable:</strong> ${esc(diff.reason ?? '')} A removal below is not a fix.</p>`;
  const added =
    diff.added.length === 0
      ? '<p class="muted">No finding is new in this pair.</p>'
      : `<table><caption>New in <code>${esc(diff.to.id)}</code>, not in <code>${esc(diff.from.id)}</code>.</caption><thead><tr><th scope="col">Severity</th><th scope="col">Rule</th><th scope="col">Package</th><th scope="col">Location</th><th scope="col">Message</th><th scope="col">State</th></tr></thead><tbody>${limitedRows(diff.added, limit, (finding) => findingCells(finding))}</tbody></table>`;
  const removed =
    diff.removed.length === 0
      ? '<p class="muted">No finding disappeared in this pair.</p>'
      : `<table><caption>${diff.comparable ? 'Fixed' : 'Absent, and not called fixed'} since <code>${esc(diff.from.id)}</code>.</caption><thead><tr><th scope="col">Severity</th><th scope="col">Rule</th><th scope="col">Package</th><th scope="col">Location</th><th scope="col">Message</th><th scope="col">State</th></tr></thead><tbody>${limitedRows(diff.removed, limit, (finding) => findingCells(finding))}</tbody></table>`;

  return `<section id="diff" aria-labelledby="diff-heading">${heading}
<p>${esc(diff.from.id)} → ${esc(diff.to.id)}: ${diff.counts.added} added, ${diff.counts.removed} removed, ${diff.counts.unchanged} unchanged, ${diff.counts.newlySuppressed} newly suppressed, ${diff.counts.noLongerSuppressed} no longer suppressed.</p>
${notice}
${added}
${removed}
</section>`;
}

function vexSection(runs: readonly AggregateRun[], limit: number): string {
  const rows: Array<{ runId: string; finding: AggregateFinding }> = [];
  for (const run of runs) {
    for (const finding of run.findings) {
      if (finding.suppressions.some((entry) => entry.kind === 'vex')) rows.push({ runId: run.id, finding });
    }
  }

  const body =
    rows.length === 0
      ? '<p class="muted">No finding is suppressed by a VEX statement in this history.</p>'
      : `<table>
<caption>Findings a VEX statement refuted. They are still in their run and counted as suppressed there.</caption>
<thead><tr><th scope="col">Run</th><th scope="col">Rule</th><th scope="col">Vulnerability</th><th scope="col">Product</th><th scope="col">Status</th><th scope="col">Justification</th><th scope="col">Source</th></tr></thead>
<tbody>${rows
          .slice(0, limit)
          .map(({ runId, finding }) => {
            const vex = finding.suppressions.find((entry) => entry.kind === 'vex');
            return `<tr><th scope="row"><code>${esc(runId)}</code></th><td><code>${esc(finding.ruleId)}</code></td><td><code>${esc(vex?.vulnerabilityId ?? '')}</code></td><td><code>${esc(vex?.product ?? '')}</code></td><td>${esc(vex?.status ?? '')}</td><td>${vex?.justification ? esc(vex.justification) : '<span class="muted">no justification given</span>'}</td><td><code>${esc(vex?.source ?? '')}</code></td></tr>`;
          })
          .join('\n')}${
          rows.length > limit
            ? `\n<tr><td colspan="7" class="muted">and ${rows.length - limit} more, not shown on this page</td></tr>`
            : ''
        }</tbody></table>`;

  return `<section id="vex" aria-labelledby="vex-heading"><h2 id="vex-heading">VEX-suppressed (${rows.length})</h2>${body}</section>`;
}

function runsSection(runs: readonly AggregateRun[], limit: number): string {
  if (runs.length === 0) {
    return '<section id="runs" aria-labelledby="runs-heading"><h2 id="runs-heading">Runs</h2><p class="muted">The history is empty. Import a SARIF document with <code>arniko aggregate import</code>.</p></section>';
  }
  const blocks = runs
    .slice()
    .reverse()
    .map((run) => {
      const table =
        run.findings.length === 0
          ? '<p class="muted">This run carried no finding.</p>'
          : `<table><caption>${esc(run.id)}: ${esc(runSummary(run))}.</caption><thead><tr><th scope="col">Severity</th><th scope="col">Rule</th><th scope="col">Package</th><th scope="col">Location</th><th scope="col">Message</th><th scope="col">State</th></tr></thead><tbody>${run.findings
              .slice(0, limit)
              .map((finding) => `<tr>${findingCells(finding).join('')}</tr>`)
              .join('\n')}${
              run.findings.length > limit
                ? `\n<tr><td colspan="6" class="muted">and ${run.findings.length - limit} more, not shown on this page</td></tr>`
                : ''
            }</tbody></table>`;
      return `<details${run === runs[runs.length - 1] ? ' open' : ''}><summary><code>${esc(run.id)}</code> <span class="muted">${esc(when(run.createdAt))}</span> ${run.complete ? '' : '<span class="badge warn">did not complete</span>'}</summary>${table}</details>`;
    });
  return `<section id="runs" aria-labelledby="runs-heading"><h2 id="runs-heading">Runs (${runs.length})</h2>${blocks.join('\n')}</section>`;
}

/**
 * The whole page.
 *
 * `issues` are the history lines that could not be read. They are rendered at
 * the top, because a page built from a partial history that does not say so is
 * a confident answer to a question nobody could ask.
 */
export function renderDashboard(
  runs: readonly AggregateRun[],
  issues: readonly string[] = [],
  options: DashboardOptions = {},
): string {
  const limit = options.limit ?? 100;
  const generatedAt = options.generatedAt ?? new Date().toISOString();
  const title = options.title ?? 'Scan history';

  const bySeverity = emptySeverityTally();
  let suppressed = 0;
  for (const run of runs) {
    suppressed += run.summary.suppressed;
    for (const severity of SEVERITIES) bySeverity[severity] += run.summary.bySeverity[severity];
  }
  const total = runs.reduce((count, run) => count + run.findings.length, 0);
  const incomplete = runs.filter((run) => !run.complete);

  const tiles = [
    ['Runs', runs.length],
    ['Findings', total],
    ['Suppressed', suppressed],
    ['Actionable', total - suppressed],
    ...SEVERITIES.map((severity) => [severity, bySeverity[severity]] as [string, number]),
  ]
    .map(([label, value]) => `<li><span class="figure">${value}</span> <span class="label">${esc(label)}</span></li>`)
    .join('');

  const runRows = runs
    .map(
      (run) =>
        `<tr><th scope="row"><code>${esc(run.id)}</code></th><td>${esc(when(run.createdAt))}</td><td>${esc(run.producers.map((entry) => entry.name).join(', ') || 'unknown')}</td><td>${run.summary.total}</td><td>${run.summary.suppressed}</td><td>${run.summary.actionable}</td><td>${esc(tallyLine(run.summary.bySeverity))}</td></tr>`,
    )
    .join('\n');

  const notices: string[] = [];
  if (issues.length > 0) {
    notices.push(
      `<div class="notice bad"><strong>${issues.length} history line(s) could not be read</strong><ul>${issues.map((issue) => `<li>${esc(issue)}</li>`).join('')}</ul><p>The counts below are of what was readable, not of everything the file holds.</p></div>`,
    );
  }
  if (incomplete.length > 0) {
    notices.push(
      `<div class="notice"><strong>${incomplete.length} run(s) did not complete</strong> ${esc(incomplete.map((run) => run.id).join(', '))}. A finding absent from one of them may not have been re-checked.</div>`,
    );
  }

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)}</title>
<style>${STYLE}</style>
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<header class="shell">
<h1>${esc(title)}</h1>
<p class="subtitle">${runs.length} run(s), ${total} finding(s), generated <time datetime="${esc(generatedAt)}">${esc(when(generatedAt))}</time>.</p>
${notices.join('\n')}
</header>
<main id="main" class="shell">
<section id="summary" aria-labelledby="summary-heading">
<h2 id="summary-heading">Summary</h2>
<ul class="tiles">${tiles}</ul>
${
  runs.length === 0
    ? '<p class="muted">No run is stored.</p>'
    : `<table><caption>Every stored run, oldest first. Suppressed is a part of the total, not a subtraction from it.</caption><thead><tr><th scope="col">Run</th><th scope="col">Recorded</th><th scope="col">Producers</th><th scope="col">Findings</th><th scope="col">Suppressed</th><th scope="col">Actionable</th><th scope="col">By severity</th></tr></thead><tbody>${runRows}</tbody></table>`
}
</section>
${diffSection(runs, options, limit)}
${vexSection(runs, limit)}
${runsSection(runs, limit)}
</main>
<footer class="shell limits">
<p>What this page is: one static file rendered from the append-only history. It reads no target and runs no scanner.</p>
<ul>
<li>A suppressed finding is excluded, not fixed. Its state stays in its run.</li>
<li>An imported SARIF document carries only what its producer wrote. A field the producer omitted reads as absent here, never as zero.</li>
<li>A diff is by finding identity. When the newer run ran fewer producers, its removals are not called fixes.</li>
</ul>
</footer>
</body>
</html>`;
}

const STYLE = `
:root {
  --bg: #ffffff; --panel: #f7f7f8; --ink: #17181a; --muted: #5c6169; --line: #d9dce1; --accent: #1a4fd6;
  --ok-bg: #e7f5ec; --ok-ink: #125c2e; --warn-bg: #fff4d6; --warn-ink: #7a4b00;
  --bad-bg: #fdeaea; --bad-ink: #8c1d1d; --muted-bg: #eceef1; --muted-ink: #4a4f57; --info-bg: #e8eefc; --info-ink: #1a3f9e;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #14161a; --panel: #1b1e24; --ink: #e8eaed; --muted: #a2a8b3; --line: #2e333c; --accent: #7fa4ff;
    --ok-bg: #12351f; --ok-ink: #9be3b6; --warn-bg: #3a2c08; --warn-ink: #ffd68a;
    --bad-bg: #3d1717; --bad-ink: #ffb3b3; --muted-bg: #24282f; --muted-ink: #b9c0ca; --info-bg: #17213c; --info-ink: #b7c9ff;
  }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--ink); font: 15px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
.shell { max-width: 1180px; margin: 0 auto; padding: 0 20px; }
header.shell { padding-top: 28px; }
main.shell { padding-bottom: 40px; }
.skip { position: absolute; left: -999px; top: 0; background: var(--accent); color: #fff; padding: 8px 12px; }
.skip:focus { left: 8px; }
h1 { font-size: 24px; margin: 0 0 4px; letter-spacing: -0.01em; }
h2 { font-size: 17px; margin: 32px 0 10px; }
.subtitle { color: var(--muted); margin: 0 0 8px; }
a { color: var(--accent); }
table { width: 100%; border-collapse: collapse; margin: 8px 0 4px; font-size: 14px; }
caption { text-align: left; color: var(--muted); font-size: 13px; padding: 4px 0 8px; }
th, td { text-align: left; vertical-align: top; padding: 8px 10px; border-bottom: 1px solid var(--line); }
thead th { font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); font-weight: 600; }
tbody tr:hover { background: var(--panel); }
code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; }
.muted { color: var(--muted); }
.tiles { list-style: none; display: flex; flex-wrap: wrap; gap: 10px; padding: 0; margin: 8px 0 16px; }
.tiles li { background: var(--panel); border: 1px solid var(--line); border-radius: 8px; padding: 10px 14px; min-width: 96px; }
.figure { display: block; font-size: 22px; font-weight: 700; }
.label { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; }
.badge { display: inline-block; padding: 1px 7px; border-radius: 999px; font-size: 12px; font-weight: 600; white-space: nowrap; }
.badge.ok { background: var(--ok-bg); color: var(--ok-ink); }
.badge.warn { background: var(--warn-bg); color: var(--warn-ink); }
.badge.bad { background: var(--bad-bg); color: var(--bad-ink); }
.badge.muted { background: var(--muted-bg); color: var(--muted-ink); }
.badge.info { background: var(--info-bg); color: var(--info-ink); }
.sev { font-weight: 600; text-transform: capitalize; }
.sev.critical, .sev.high { color: var(--bad-ink); }
.sev.medium { color: var(--warn-ink); }
.sev.low, .sev.info { color: var(--muted-ink); }
.notice { border: 1px solid var(--line); background: var(--panel); border-radius: 8px; padding: 12px 14px; margin: 12px 0; }
.notice.bad { border-color: var(--bad-ink); }
.notice ul { margin: 6px 0 0; padding-left: 18px; }
details { border-bottom: 1px solid var(--line); padding: 8px 0; }
details summary { cursor: pointer; }
details[open] summary { margin-bottom: 8px; }
.limits { margin-top: 40px; padding-top: 14px; padding-bottom: 40px; border-top: 1px solid var(--line); color: var(--muted); font-size: 13px; }
.limits ul { margin: 6px 0 0; padding-left: 18px; }
`;
