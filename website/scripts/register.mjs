#!/usr/bin/env node
/**
 * Sentence register check.
 *
 * The documentation is written to a measured register, not a house style that
 * somebody remembers. Published documentation corpora run a median sentence of
 * roughly 14 to 16 words, with the 90th percentile under about 30; marketing
 * copy runs 95 to 117 at the same percentile. This script measures the pages in
 * this repository against that band and fails when they drift out of it.
 *
 * The limits are upper bounds, and they apply twice: to the corpus as a whole
 * and to every individual page long enough to measure. A corpus average alone
 * lets one page drift to a 49-word median while the corpus still reports 11,
 * which is the hole this check exists to close.
 *
 * It reads the source, so a page that breaks the register fails before it is
 * built or published.
 *
 *   node scripts/register.mjs           # report, exit 1 outside the limits
 *   node scripts/register.mjs --verbose # also print the longest sentences
 */

import { readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const docsRoot = resolve(here, '../docs');
const repoRoot = resolve(here, '../..');

const MEDIAN_LIMIT = 20;
const P90_LIMIT = 30;
/**
 * No sentence may run past this, whatever the page averages. A page of four
 * 49-word sentences has a terrible median and only four data points, so the
 * percentile rule cannot see it; the cap can.
 */
const SENTENCE_CAP = 45;
const VERBOSE = process.argv.includes('--verbose');

/** Abbreviations whose full stop does not end a sentence. */
const ABBREVIATIONS = [
  'e.g', 'i.e', 'etc', 'vs', 'cf', 'approx', 'fig', 'no', 'dr', 'mr', 'ms',
  'v0', 'v1', 'v2', 'inc', 'ltd', 'al', 'esp', 'resp',
];

function markdownFiles(dir) {
  const out = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) out.push(...markdownFiles(full));
    else if (entry.endsWith('.md') || entry.endsWith('.mdx')) out.push(full);
  }
  return out.sort();
}

/**
 * Prose only. Code fences, inline code, tables, headings, front matter and
 * link targets carry no sentences a reader reads as sentences.
 */
function prose(source) {
  let text = source.replace(/^---\n[\s\S]*?\n---\n/, '');
  text = text.replace(/```[\s\S]*?```/g, ' ');
  text = text.replace(/~~~[\s\S]*?~~~/g, ' ');
  text = text.replace(/<[^>]+>/g, ' ');
  text = text
    .split('\n')
    .filter((line) => !/^\s*\|/.test(line))
    .filter((line) => !/^\s*#/.test(line))
    .filter((line) => !/^\s*import\s/.test(line))
    // A bullet is its own sentence. Without this a list of five items reads as
    // one 58-word sentence, which measures the list, not the prose.
    .map((line) => (/^\s*(?:[-*+]|\d+\.)\s+/.test(line) && !/[.!?:]$/.test(line.trim()) ? `${line}.` : line))
    .join('\n');
  text = text.replace(/!\[[^\]]*\]\([^)]*\)/g, ' ');
  text = text.replace(/\[([^\]]*)\]\([^)]*\)/g, '$1');
  text = text.replace(/`[^`]*`/g, ' ');
  text = text.replace(/https?:\/\/\S+/g, ' ');
  text = text.replace(/[*_>#]+/g, ' ');
  return text;
}

/** Sentence boundaries, with the abbreviations that must not create one. */
function sentences(text) {
  const guard = ABBREVIATIONS.map((a) => a.replace(/\./g, '\\.')).join('|');
  const boundary = new RegExp(`(?<=[.!?])\\s+(?![a-z])`, 'g');
  const parts = text
    .replace(new RegExp(`\\b(${guard})\\.`, 'gi'), '$1<DOT>')
    .split(boundary)
    .map((part) => part.replace(/<DOT>/g, '.').trim())
    .filter((part) => part.length > 1);

  // A heading or a list label leaves fragments behind; a sentence carries a
  // space and at least three words.
  return parts.filter((part) => /\s/.test(part) && words(part) >= 3);
}

function words(sentence) {
  return sentence.split(/\s+/).filter((w) => /[A-Za-z0-9]/.test(w)).length;
}

function quantile(sorted, q) {
  if (sorted.length === 0) return 0;
  const index = (sorted.length - 1) * q;
  const lower = Math.floor(index);
  const upper = Math.ceil(index);
  if (lower === upper) return sorted[lower];
  return sorted[lower] + (sorted[upper] - sorted[lower]) * (index - lower);
}

function median(sorted) {
  return quantile(sorted, 0.5);
}

const all = [];
const perPage = [];

for (const file of markdownFiles(docsRoot)) {
  const text = prose(readFileSync(file, 'utf8'));
  const lengths = sentences(text).map((sentence) => ({ length: words(sentence), sentence }));
  if (lengths.length === 0) continue;
  for (const entry of lengths) all.push({ ...entry, file });
  const sorted = lengths.map((entry) => entry.length).sort((a, b) => a - b);
  perPage.push({
    page: relative(repoRoot, file),
    sentences: sorted.length,
    median: median(sorted),
    p90: quantile(sorted, 0.9),
    longest: sorted.at(-1) ?? 0,
  });
}

// README.md is part of the register too, and it is the page most people read.
const readme = resolve(repoRoot, 'README.md');
try {
  const lengths = sentences(prose(readFileSync(readme, 'utf8'))).map((sentence) => ({
    length: words(sentence),
    sentence,
  }));
  for (const entry of lengths) all.push({ ...entry, file: readme });
  const sorted = lengths.map((entry) => entry.length).sort((a, b) => a - b);
  perPage.push({
    page: 'README.md',
    sentences: sorted.length,
    median: median(sorted),
    p90: quantile(sorted, 0.9),
    longest: sorted.at(-1) ?? 0,
  });
} catch {
  // No README is reported by the link check, not here.
}

const sortedAll = all.map((entry) => entry.length).sort((a, b) => a - b);
const corpusMedian = median(sortedAll);
const corpusP90 = quantile(sortedAll, 0.9);

console.log('page                                         sentences  median   p90  longest');
for (const page of perPage) {
  console.log(
    `${page.page.padEnd(44)} ${String(page.sentences).padStart(9)} ` +
      `${page.median.toFixed(1).padStart(7)} ${page.p90.toFixed(1).padStart(5)} ` +
      `${String(page.longest).padStart(8)}`,
  );
}

console.log('');
console.log(`corpus: ${sortedAll.length} sentences`);
console.log(`median ${corpusMedian.toFixed(1)} words (limit ${MEDIAN_LIMIT})`);
console.log(`p90    ${corpusP90.toFixed(1)} words (limit ${P90_LIMIT})`);

if (VERBOSE) {
  const longest = [...all].sort((a, b) => b.length - a.length).slice(0, 10);
  console.log('\nlongest sentences:');
  for (const entry of longest) {
    console.log(`  ${entry.length}  ${relative(repoRoot, entry.file)}: ${entry.sentence.slice(0, 120)}`);
  }
}

const failures = [];
if (corpusMedian > MEDIAN_LIMIT) failures.push(`corpus median ${corpusMedian.toFixed(1)} > ${MEDIAN_LIMIT}`);
if (corpusP90 > P90_LIMIT) failures.push(`corpus p90 ${corpusP90.toFixed(1)} > ${P90_LIMIT}`);

// No sentence, anywhere, over the cap.
for (const entry of all) {
  if (entry.length <= SENTENCE_CAP) continue;
  failures.push(
    `${relative(repoRoot, entry.file)}: ${entry.length}-word sentence over ${SENTENCE_CAP}: "${entry.sentence.slice(0, 60)}…"`,
  );
}

// Every page is held to the same bound as the corpus. An average hides a page,
// and an exemption for short pages shelters exactly the page nobody re-reads.
for (const page of perPage) {
  if (page.median > MEDIAN_LIMIT) failures.push(`${page.page} median ${page.median.toFixed(1)} > ${MEDIAN_LIMIT}`);
  if (page.p90 > P90_LIMIT) failures.push(`${page.page} p90 ${page.p90.toFixed(1)} > ${P90_LIMIT}`);
}

if (failures.length > 0) {
  console.error(`\nregister: out of band — ${failures.join(', ')}`);
  process.exit(1);
}

console.log('\nregister: inside the measured band');
