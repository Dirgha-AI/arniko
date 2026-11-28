/**
 * The server-rendered page, as strings.
 *
 * No template engine and no client framework: a page is a string built from
 * escaped values, served with `content-type: text/html`. The one rule this
 * module exists to enforce is that every value goes through `esc`, because a
 * scan target, a scanner reason and a finding title all reach the page from
 * outside it — a file path with a quote in it is enough to break a page, and a
 * title with a tag in it is enough to move a row off the table.
 */

/** Text safe to place in an element body or an attribute value. */
export function esc(value: unknown): string {
  if (value === null || value === undefined) return '';
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/** How a badge reads: the word carries the meaning, the colour repeats it. */
export type Tone = 'ok' | 'warn' | 'bad' | 'muted' | 'info';

export function badge(label: string, tone: Tone, title?: string): string {
  const attribute = title ? ` title="${esc(title)}"` : '';
  return `<span class="badge ${tone}"${attribute}>${esc(label)}</span>`;
}

export interface PageOptions {
  title: string;
  heading: string;
  /** One line under the heading saying whose view this is and what it covers. */
  subtitle?: string | null;
  /** The line above the heading, already rendered. */
  breadcrumbs?: string | null;
  /** Elements above the main body, for what a reader must see first. */
  notice?: string | null;
  body: string;
  /** What the page could not tell you, rendered at the bottom where it cannot be missed. */
  footer?: string | null;
}

/**
 * The whole document.
 *
 * The stylesheet is inline because the page is served by the same process that
 * answers the API: a dashboard that needs a second origin to look like itself is
 * a dashboard an air-gapped install cannot use.
 */
export function page(options: PageOptions): string {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(options.title)}</title>
<style>${STYLESHEET}</style>
</head>
<body>
<div class="shell">
${options.breadcrumbs ? `<nav class="crumbs">${options.breadcrumbs}</nav>` : ''}
<header>
<h1>${esc(options.heading)}</h1>
${options.subtitle ? `<p class="subtitle">${esc(options.subtitle)}</p>` : ''}
</header>
${options.notice ? `<section class="notice">${options.notice}</section>` : ''}
<main>
${options.body}
</main>
${options.footer ? `<footer class="limits">${options.footer}</footer>` : ''}
</div>
</body>
</html>`;
}

const STYLESHEET = `
:root {
  --bg: #ffffff; --panel: #f7f7f8; --ink: #17181a; --muted: #5c6169;
  --line: #d9dce1; --accent: #1a4fd6;
  --ok-bg: #e7f5ec; --ok-ink: #125c2e;
  --warn-bg: #fff4d6; --warn-ink: #7a4b00;
  --bad-bg: #fdeaea; --bad-ink: #8c1d1d;
  --muted-bg: #eceef1; --muted-ink: #4a4f57;
  --info-bg: #e8eefc; --info-ink: #1a3f9e;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #14161a; --panel: #1b1e24; --ink: #e8eaed; --muted: #a2a8b3;
    --line: #2e333c; --accent: #7fa4ff;
    --ok-bg: #12351f; --ok-ink: #9be3b6;
    --warn-bg: #3a2c08; --warn-ink: #ffd68a;
    --bad-bg: #3d1717; --bad-ink: #ffb3b3;
    --muted-bg: #24282f; --muted-ink: #b9c0ca;
    --info-bg: #17213c; --info-ink: #b7c9ff;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0; background: var(--bg); color: var(--ink);
  font: 15px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
}
.shell { max-width: 1180px; margin: 0 auto; padding: 28px 20px 64px; }
a { color: var(--accent); }
h1 { font-size: 24px; margin: 0 0 4px; letter-spacing: -0.01em; }
h2 { font-size: 17px; margin: 32px 0 10px; }
h3 { font-size: 15px; margin: 18px 0 6px; }
.subtitle { color: var(--muted); margin: 0 0 8px; }
.crumbs { font-size: 13px; color: var(--muted); margin-bottom: 18px; }
.crumbs a { text-decoration: none; }
.notice { border: 1px solid var(--line); background: var(--panel); border-radius: 8px; padding: 12px 14px; margin: 18px 0; }
.notice ul { margin: 6px 0 0; padding-left: 18px; }
.notice li { margin: 2px 0; }
table { width: 100%; border-collapse: collapse; margin: 8px 0 4px; font-size: 14px; }
th, td { text-align: left; vertical-align: top; padding: 8px 10px; border-bottom: 1px solid var(--line); }
th { font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); font-weight: 600; }
tbody tr:hover { background: var(--panel); }
code, .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; }
.muted { color: var(--muted); }
.badge {
  display: inline-block; padding: 1px 7px; border-radius: 999px; font-size: 12px;
  font-weight: 600; white-space: nowrap; border: 1px solid transparent;
}
.badge.ok { background: var(--ok-bg); color: var(--ok-ink); }
.badge.warn { background: var(--warn-bg); color: var(--warn-ink); }
.badge.bad { background: var(--bad-bg); color: var(--bad-ink); }
.badge.muted { background: var(--muted-bg); color: var(--muted-ink); }
.badge.info { background: var(--info-bg); color: var(--info-ink); }
.line { background: var(--panel); border-left: 3px solid var(--line); padding: 10px 12px; margin: 8px 0; border-radius: 0 6px 6px 0; }
.line.gap { border-left-color: var(--warn-ink); }
.line.fail { border-left-color: var(--bad-ink); }
.counts { display: flex; flex-wrap: wrap; gap: 6px; }
details { border-bottom: 1px solid var(--line); padding: 8px 0; }
details summary { cursor: pointer; }
details[open] summary { margin-bottom: 8px; }
.evidence { margin: 6px 0 0 18px; }
.evidence dt { font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); margin-top: 8px; }
.evidence dd { margin: 2px 0 0; }
.pager { margin-top: 16px; display: flex; gap: 16px; }
.limits { margin-top: 40px; padding-top: 14px; border-top: 1px solid var(--line); color: var(--muted); font-size: 13px; }
.limits ul { margin: 6px 0 0; padding-left: 18px; }
form.login { max-width: 420px; }
form.login label { display: block; font-size: 13px; color: var(--muted); margin-bottom: 6px; }
form.login input { width: 100%; padding: 9px 10px; border: 1px solid var(--line); border-radius: 6px; background: var(--bg); color: var(--ink); }
button { padding: 9px 16px; border-radius: 6px; border: 1px solid var(--accent); background: var(--accent); color: #fff; font-size: 14px; cursor: pointer; }
button.quiet { background: transparent; color: var(--muted); border-color: var(--line); }
.error { color: var(--bad-ink); }
`;

/** A table with a header row and already-rendered cells. */
export function table(head: readonly string[], rows: readonly (readonly string[])[], caption?: string): string {
  const headRow = head.map((cell) => `<th scope="col">${esc(cell)}</th>`).join('');
  const bodyRows = rows
    .map((row) => `<tr>${row.map((cell) => `<td>${cell}</td>`).join('')}</tr>`)
    .join('\n');
  const captionTag = caption ? `<caption class="muted">${esc(caption)}</caption>` : '';
  return `<table>${captionTag}<thead><tr>${headRow}</tr></thead><tbody>${bodyRows}</tbody></table>`;
}

/** An empty-state sentence. Never an empty table with no explanation. */
export function empty(text: string): string {
  return `<p class="muted">${esc(text)}</p>`;
}
