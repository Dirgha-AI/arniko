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

/**
 * The whole look, in the page.
 *
 * Every colour is the Dirgha suite's warm-parchment palette. There is no
 * external stylesheet, no webfont and no CDN request, because this page is
 * served to air-gapped installs by the same process that answers the API. The
 * contrasts below are asserted in `tests/api/ui-brand.test.ts`: body and muted
 * text clear 4.5:1 against both paper tones, and the focus ring clears 3:1.
 */
const STYLESHEET = `
:root {
  --paper: #f4efe4;
  --paper-warm: #ebe3d4;
  --ink: #191612;
  --ink-soft: #433c34;
  --accent: #963d2b;
  --hairline: #d8cdbc;
  /* A border that clears 3:1 against paper, for form controls. */
  --hairline-strong: #8a7d6d;
  --ok-bg: #dfead9; --ok-ink: #1f5a2c;
  --warn-bg: #f5e6c4; --warn-ink: #6a4700;
  --bad-bg: #f3d9d1; --bad-ink: #7a2216;
  --muted-bg: #e6dfd0; --muted-ink: #3d362e;
  --info-bg: #dfe5ee; --info-ink: #243a5e;
}
* { box-sizing: border-box; }
body {
  margin: 0; background: var(--paper); color: var(--ink);
  font: 15px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
}
.shell { max-width: 1180px; margin: 0 auto; padding: 28px 20px 64px; }
a { color: var(--accent); text-underline-offset: 2px; }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
h1 { font-size: 24px; margin: 0 0 4px; letter-spacing: -0.01em; }
h2 { font-size: 17px; margin: 32px 0 10px; }
h3 { font-size: 15px; margin: 18px 0 6px; }
.subtitle { color: var(--ink-soft); margin: 0 0 8px; }
.crumbs { font-size: 13px; color: var(--ink-soft); margin-bottom: 18px; }
.crumbs a { text-decoration: none; }
.notice { border: 1px solid var(--hairline); background: var(--paper-warm); border-radius: 8px; padding: 12px 14px; margin: 18px 0; }
.notice ul { margin: 6px 0 0; padding-left: 18px; }
.notice li { margin: 2px 0; }
table { width: 100%; border-collapse: collapse; margin: 8px 0 4px; font-size: 14px; }
th, td { text-align: left; vertical-align: top; padding: 8px 10px; border-bottom: 1px solid var(--hairline); }
th { font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--ink-soft); font-weight: 600; }
tbody tr:hover { background: var(--paper-warm); }
code, .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; }
.muted { color: var(--ink-soft); }
.badge {
  display: inline-block; padding: 1px 7px; border-radius: 999px; font-size: 12px;
  font-weight: 600; white-space: nowrap; border: 1px solid transparent;
}
.badge.ok { background: var(--ok-bg); color: var(--ok-ink); }
.badge.warn { background: var(--warn-bg); color: var(--warn-ink); }
.badge.bad { background: var(--bad-bg); color: var(--bad-ink); }
.badge.muted { background: var(--muted-bg); color: var(--muted-ink); }
.badge.info { background: var(--info-bg); color: var(--info-ink); }
.line { background: var(--paper-warm); border-left: 3px solid var(--hairline); padding: 10px 12px; margin: 8px 0; border-radius: 0 6px 6px 0; }
.line.gap { border-left-color: var(--warn-ink); }
.line.fail { border-left-color: var(--bad-ink); }
.counts { display: flex; flex-wrap: wrap; gap: 6px; }
details { border-bottom: 1px solid var(--hairline); padding: 8px 0; }
details summary { cursor: pointer; }
details[open] summary { margin-bottom: 8px; }
.evidence { margin: 6px 0 0 18px; }
.evidence dt { font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--ink-soft); margin-top: 8px; }
.evidence dd { margin: 2px 0 0; }
.pager { margin-top: 16px; display: flex; gap: 16px; }
.limits { margin-top: 40px; padding-top: 14px; border-top: 1px solid var(--hairline); color: var(--ink-soft); font-size: 13px; }
.limits ul { margin: 6px 0 0; padding-left: 18px; }
form.login { max-width: 420px; }
form.login label { display: block; font-size: 13px; color: var(--ink-soft); margin-bottom: 6px; }
form.login input { width: 100%; padding: 9px 10px; border: 1px solid var(--hairline-strong); border-radius: 6px; background: var(--paper); color: var(--ink); }
.hint { border: 1px solid var(--hairline); background: var(--paper-warm); border-radius: 8px; padding: 10px 12px; margin: 0 0 16px; font-size: 13px; }
button { padding: 9px 16px; border-radius: 6px; border: 1px solid var(--accent); background: var(--accent); color: #fff; font-size: 14px; cursor: pointer; }
button.quiet { background: transparent; color: var(--ink-soft); border-color: var(--hairline-strong); }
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
