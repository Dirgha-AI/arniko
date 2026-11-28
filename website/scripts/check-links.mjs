#!/usr/bin/env node
/**
 * External link check.
 *
 * A documentation site is read by people who click. A 404 in the README reached
 * a funder before it reached us, so this check is a test rather than a habit: it
 * fetches every external URL in the pages and in `README.md` and fails the run
 * when one of them is gone.
 *
 * Status handling, and why it is not simply "not 200":
 *
 *   200-399  the link resolves (redirects are followed)
 *   403, 429 a host refused a scripted request. Real for a browser, unhelpful
 *            for a checker, so it is reported and does not fail the run
 *   404, 410 a link that is gone. This is the case the check exists for
 *   other    4xx and 5xx are failures unless the host is on the flaky list
 *
 *   node scripts/check-links.mjs            # check
 *   node scripts/check-links.mjs --list     # print what would be checked
 */

import { readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const docsRoot = resolve(here, '../docs');
const repoRoot = resolve(here, '../..');

/** GitHub answers 429 to bursts; one retry with a pause is enough. */
const RETRY_STATUS = new Set([429, 502, 503, 504]);
const RETRY_DELAY_MS = 2000;
const TIMEOUT_MS = 20000;
const CONCURRENCY = 6;

/**
 * Hosts the check will not fetch, each with the reason it is named in the pages
 * anyway. Nothing is skipped without a reason, and every skip is printed.
 */
const SKIP_HOSTS = new Map([
  ['localhost', 'local address, not reachable from the checker'],
  ['127.0.0.1', 'local address, not reachable from the checker'],
  [
    'arniko.dev',
    'named as an identifier, not an address: it is the schema URI in every emitted document, it is not served, and the pages that name it say so',
  ],
]);

function markdownFiles(dir) {
  const out = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) out.push(...markdownFiles(full));
    else if (entry.endsWith('.md') || entry.endsWith('.mdx')) out.push(full);
  }
  return out.sort();
}

/** Every http(s) URL in a document: link targets, bare URLs and HTML attributes. */
function externalUrls(source) {
  const urls = new Set();
  const text = source
    .replace(/```[\s\S]*?```/g, (block) => {
      // A fenced block may hold a URL a reader is told to fetch. Keep those in
      // shell and text fences, drop them from JSON and YAML examples.
      const language = /^```(\w*)/.exec(block)?.[1] ?? '';
      return /^(bash|sh|shell|text|console)$/.test(language) ? block : '';
    });

  for (const match of text.matchAll(/\]\((https?:\/\/[^)\s]+)\)/g)) urls.add(match[1]);
  for (const match of text.matchAll(/(?:href|src)="(https?:\/\/[^"]+)"/g)) urls.add(match[1]);
  for (const match of text.matchAll(/<(https?:\/\/[^>\s]+)>/g)) urls.add(match[1]);
  for (const match of text.matchAll(/(?:^|[\s(])(https?:\/\/[^\s)`"']+)/g)) urls.add(match[1]);
  // A URL in backticks is still a URL a reader may copy. Skipping them is how
  // the one dead host on this site stayed invisible to its own checker.
  for (const match of text.matchAll(/`(https?:\/\/[^`\s]+)`/g)) urls.add(match[1]);

  return [...urls].map((url) => url.replace(/[.,;:]+$/, ''));
}

const sources = [...markdownFiles(docsRoot)];
const readme = resolve(repoRoot, 'README.md');
try {
  statSync(readme);
  sources.push(readme);
} catch {
  // A repository with no README has nothing to check here.
}

/** url -> the documents that link it, so a failure names where to fix it. */
const found = new Map();
for (const file of sources) {
  for (const url of externalUrls(readFileSync(file, 'utf8'))) {
    const origin = relative(repoRoot, file);
    const existing = found.get(url);
    if (existing) existing.push(origin);
    else found.set(url, [origin]);
  }
}

const urls = [...found.keys()].sort();

if (process.argv.includes('--list')) {
  for (const url of urls) console.log(`${url}  (${found.get(url).join(', ')})`);
  console.log(`\n${urls.length} external URLs`);
  process.exit(0);
}

async function fetchOnce(url) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    return await fetch(url, {
      method: 'GET',
      redirect: 'follow',
      signal: controller.signal,
      headers: {
        // Some hosts answer 403 to a request with no user agent, and a 403 is
        // not evidence that the page is gone.
        'user-agent': 'arniko-docs-link-check (+https://github.com/Dirgha-AI/arniko)',
        accept: 'text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8',
      },
    });
  } finally {
    clearTimeout(timer);
  }
}

async function check(url) {
  const host = new URL(url).hostname;
  const skip = SKIP_HOSTS.get(host);
  if (skip) return { url, status: 'skip', detail: skip };

  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      const response = await fetchOnce(url);
      if (RETRY_STATUS.has(response.status) && attempt === 0) {
        await new Promise((r) => setTimeout(r, RETRY_DELAY_MS));
        continue;
      }
      const status = response.status;
      if (status >= 200 && status < 400) return { url, status: 'ok', detail: String(status) };
      if (status === 403 || status === 429) return { url, status: 'blocked', detail: String(status) };
      return { url, status: 'dead', detail: String(status) };
    } catch (error) {
      if (attempt === 0) {
        await new Promise((r) => setTimeout(r, RETRY_DELAY_MS));
        continue;
      }
      return { url, status: 'dead', detail: error instanceof Error ? error.message : String(error) };
    }
  }
  return { url, status: 'dead', detail: 'exhausted retries' };
}

const results = [];
let index = 0;
async function worker() {
  while (index < urls.length) {
    const url = urls[index++];
    results.push(await check(url));
  }
}
await Promise.all(Array.from({ length: Math.min(CONCURRENCY, urls.length) }, worker));

results.sort((a, b) => (a.status === b.status ? a.url.localeCompare(b.url) : a.status.localeCompare(b.status)));

const dead = results.filter((r) => r.status === 'dead');
const blocked = results.filter((r) => r.status === 'blocked');
const skipped = results.filter((r) => r.status === 'skip');

for (const result of results) {
  if (result.status === 'ok') continue;
  const where = found.get(result.url)?.join(', ') ?? '?';
  console.log(`${result.status.padEnd(7)} ${result.detail.padEnd(24)} ${result.url}\n         linked from ${where}`);
}

console.log('');
console.log(`${results.length} external URLs: ${results.length - dead.length - blocked.length - skipped.length} ok, ` +
  `${blocked.length} blocked, ${skipped.length} skipped, ${dead.length} dead`);

if (dead.length > 0) {
  console.error('\nlinks: dead external URLs. Fix the link or remove it; do not invent a replacement.');
  process.exit(1);
}

console.log('links: no dead external URLs');
