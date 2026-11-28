#!/usr/bin/env node
// Checks the docs against the writing rule in the captain's skills/writing/SKILL.md.
//
// Rules:
//   1. Sentence length. A page's median must stay at or under 16 words. A
//      sentence past 40 words is an error, and one past 30 is a warning.
//   2. Banned constructions. Each hit names the file, the line and the phrase.
//   3. Aside clauses. An em dash pair around more than eight words is a warning.
//   4. Bare numbers. A percentage or a ratio that opens a clause with no subject
//      is an error.
//   5. Paragraphs. A paragraph of more than four sentences is a warning.
//
// Sentences are split on terminal punctuation, so a wrapped line counts once.
// A sentence that opens on a lowercase word is still a sentence.
//
// The three length constants are 16, 30 and 40, set on 24 November 2026 from the
// measured medians of Anthropic's and Google's own documentation. skills/writing/
// SKILL.md carries the same numbers.
//
// Exit codes: 0 when there is nothing or only warnings, 1 on an error, 2 when a
// named path does not exist. A path that is not markdown is skipped, so a
// pre-commit hook can forward every staged file.
//
// Usage:
//   node scripts/check-docs-style.mjs                  # README.md, docs/, website/
//   node scripts/check-docs-style.mjs docs/docker.md    # one file, for a hook
//   node scripts/check-docs-style.mjs --report docs     # per-file medians

import { readFileSync, readdirSync, realpathSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const MEDIAN_LIMIT = 16;
const SOFT = 30;
const CEILING = 40;
const MAX_PARAGRAPH = 4;
const MIN_SAMPLE = 5;

// Every phrase the writing rule names, plus the ones it names as scaffolding
// and marketing words. `only` narrows a match to a word, so "leverage" in
// "leverage the graph" hits and "leveraged" does not.
const BANNED = [
  { phrase: "not just", why: "negative-to-positive pivot, say the second half" },
  { phrase: "not only", why: "negative-to-positive pivot, say the second half" },
  { phrase: "worth noting", why: "scaffolding" },
  { phrase: "it is important to note", why: "scaffolding" },
  { phrase: "importantly", why: "scaffolding" },
  { phrase: "crucially", why: "scaffolding" },
  { phrase: "load-bearing", why: "scaffolding" },
  { phrase: "here's the thing", why: "scaffolding" },
  { phrase: "let's unpack", why: "scaffolding" },
  { phrase: "let's dive", why: "scaffolding" },
  { phrase: "the key insight", why: "scaffolding" },
  { phrase: "at the end of the day", why: "scaffolding" },
  { phrase: "delve", why: "unreplaceable verb" },
  { phrase: "leverage", why: "say use", only: true },
  { phrase: "utilize", why: "say use" },
  { phrase: "seamless", why: "marketing adjective" },
  { phrase: "cutting-edge", why: "marketing adjective" },
  { phrase: "powerful", why: "marketing adjective", only: true },
  { phrase: "effortless", why: "marketing adjective" },
  { phrase: "revolutionary", why: "marketing adjective" },
  { phrase: "game-changing", why: "marketing adjective" },
  { phrase: "world-class", why: "marketing adjective" },
  { phrase: "best-in-class", why: "marketing adjective" },
  { phrase: "state-of-the-art", why: "marketing adjective" },
  { phrase: "supercharge", why: "marketing verb" },
  { phrase: "empower", why: "marketing verb" },
  { phrase: "unlock the power", why: "marketing verb" },
  { phrase: "blazing fast", why: "marketing adjective" },
];

// A period after one of these is part of the word, not the end of a sentence.
const ABBREVIATIONS = [
  "e.g", "i.e", "etc", "vs", "fig", "figs", "no", "approx", "al", "resp",
  "cf", "sec", "ref", "refs", "incl", "vol", "pp", "dr", "mr", "ms", "st",
  "u.s", "a.m", "p.m", "v", "inc", "ltd",
];

// The verb that turns a leading number into the subject of its clause: "18.9%
// of the suite" has a subject, "18.9% fell" does not.
const CLAUSE_VERB =
  /^(is|are|was|were|be|been|has|have|had|rose|fell|dropped|increased|decreased|climbed|grew|doubled|tripled|came|comes|remains|remain|means|shows|held|sits|looks|seems)\b/i;

const PERCENT = /^\d+(?:\.\d+)?\s?%/;
const RATIO = /^\d+\s*(?:\/|of|in)\s*\d+\b/i;

/** Read a markdown file into prose blocks with the line each one starts on. */
export function blocks(markdown) {
  const lines = markdown.split("\n");
  const out = [];
  let fence = null;
  let front = 0;
  let buffer = null;

  const flush = () => {
    if (buffer && buffer.text.trim()) out.push(buffer);
    buffer = null;
  };
  const add = (text, line) => {
    if (!buffer) buffer = { text: "", line, offsets: [], starts: [] };
    if (buffer.text) {
      buffer.offsets.push(buffer.text.length + 1);
      buffer.text += " ";
    } else {
      buffer.offsets.push(0);
    }
    buffer.starts.push(line);
    buffer.text += text;
  };

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i].replace(/\s+$/, "");
    const line = i + 1;

    if (i === 0 && raw.trim() === "---") {
      front = 1;
      continue;
    }
    if (front === 1) {
      if (raw.trim() === "---") front = 2;
      continue;
    }

    const fenceMatch = /^\s{0,3}(```+|~~~+)/.exec(raw);
    if (fenceMatch) {
      flush();
      if (fence === null) fence = fenceMatch[1][0].repeat(3);
      else fence = null;
      continue;
    }
    if (fence) continue;

    const trimmed = raw.trim();
    if (!trimmed) {
      flush();
      continue;
    }
    if (/^<!--/.test(trimmed)) {
      flush();
      while (i + 1 < lines.length && !/-->/.test(lines[i])) i++;
      continue;
    }
    if (/^(import|export)\s/.test(trimmed)) {
      flush();
      continue;
    }
    if (/^(#{1,6})\s/.test(raw)) {
      flush();
      out.push({ text: raw.replace(/^#{1,6}\s+/, ""), line, heading: true, offsets: [0], starts: [line] });
      continue;
    }
    const item = /^\s*(?:[-*+]|\d+\.)\s+(.*)$/.exec(raw);
    if (item) {
      flush();
      add(clean(item[1]), line);
      buffer.item = true;
      continue;
    }
    if (/^\|?[\s:|-]{3,}\|?$/.test(trimmed)) {
      flush();
      continue;
    }
    if (/^\|/.test(trimmed)) {
      // A table cell is data, not prose: its words are not measured, but a banned
      // construction in one still counts as a banned construction.
      flush();
      out.push({ text: clean(trimmed), line, table: true, offsets: [0], starts: [line] });
      continue;
    }
    if (/^<[^>]+>$/.test(trimmed) || /^:::+/.test(trimmed)) {
      flush();
      continue;
    }
    if (/^\s{4,}/.test(raw) && !buffer) {
      continue;
    }
    if (trimmed.startsWith(">")) {
      const quote = trimmed.replace(/^>\s?/, "");
      if (!quote) {
        flush();
        continue;
      }
      add(clean(quote), line);
      continue;
    }
    add(clean(trimmed), line);
  }
  flush();
  return out;
}

/** Strip the markdown that is markup rather than words. */
function clean(text) {
  return text
    .replace(/!\[([^\]]*)\]\([^)]*\)/g, "$1")
    .replace(/\[([^\]]*)\]\([^)]*\)/g, "$1")
    .replace(/<\/?[a-zA-Z][^>]*>/g, " ")
    .replace(/`([^`]+)`/g, "\u0002$1\u0003")
    .replace(/`+/g, "")
    .replace(/\*\*|__/g, "")
    .replace(/(^|\s)[*_](\S[^_]*?)[*_](?=[\s.,;:!?)]|$)/g, "$1$2")
    .replace(/https?:\/\/\S+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

/** Split prose into sentences on terminal punctuation, never on a newline. */
export function sentences(text) {
  let guarded = text;
  for (const abbreviation of ABBREVIATIONS) {
    guarded = guarded.replace(new RegExp(`\\b${abbreviation.replace(/\./g, "\\.")}\\.`, "gi"), (m) => `${m.slice(0, -1)}\u0000`);
  }
  guarded = guarded.replace(/\b([A-Z])\.(?=\s+[A-Z])/g, "$1\u0000");
  guarded = guarded.replace(/(\d)\.(\d)/g, "$1\u0000$2");

  const out = [];
  let start = 0;
  const boundary = /[.!?]+[)"'”’`*_]*\s+/g;
  let match;
  while ((match = boundary.exec(guarded)) !== null) {
    const end = match.index + match[0].length;
    const piece = text.slice(start, end).trim();
    if (piece) out.push({ text: piece, offset: start });
    start = end;
  }
  const tail = text.slice(start).trim();
  if (tail) out.push({ text: tail, offset: start });
  return out.map((s) => ({ ...s, text: s.text.replace(/\u0000/g, ".").replace(/[\u0002\u0003]/g, "") }));
}

/** Words in a sentence. Punctuation and markup do not count. */
export function words(text) {
  return (text.match(/[A-Za-z0-9][\w'’.-]*/g) || []).length;
}

/** The source line for a character offset inside a block. */
function lineAt(block, offset) {
  let line = block.line;
  for (let i = 0; i < block.offsets.length; i++) {
    if (block.offsets[i] <= offset) line = block.starts[i];
    else break;
  }
  return line;
}

/** Measure one markdown file: sentence lengths, medians and percentiles. */
export function measure(markdown) {
  const lengths = [];
  for (const block of blocks(markdown)) {
    if (block.heading || block.table) continue;
    for (const sentence of sentences(block.text)) lengths.push(words(sentence.text));
  }
  return {
    sentences: lengths.length,
    lengths,
    median: percentile(lengths, 0.5),
    p90: percentile(lengths, 0.9),
    over35: lengths.filter((n) => n > SOFT).length,
    over45: lengths.filter((n) => n > CEILING).length,
  };
}

function percentile(values, p) {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const index = (sorted.length - 1) * p;
  const low = Math.floor(index);
  const high = Math.ceil(index);
  return Math.round((sorted[low] + (sorted[high] - sorted[low]) * (index - low)) * 10) / 10;
}

const show = (text, max = 88) => (text.length <= max ? text : `${text.slice(0, max - 1)}…`);

/** Check one markdown file. Returns its errors and warnings. */
export function check(markdown, file = "<input>") {
  const errors = [];
  const warnings = [];
  const error = (line, rule, message) => errors.push({ file, line, rule, message });
  const warning = (line, rule, message) => warnings.push({ file, line, rule, message });

  const lengths = [];
  for (const block of blocks(markdown)) {
    // Text inside a code span is not prose, so a phrase there is not a hit.
    const prose = block.text.replace(/\u0002[^\u0003]*\u0003/g, (span) => " ".repeat(span.length)).toLowerCase();
    for (const { phrase, why, only } of BANNED) {
      const pattern = only
        ? new RegExp(`\\b${phrase.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`, "gi")
        : new RegExp(phrase.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "gi");
      for (const hit of prose.matchAll(pattern)) {
        error(lineAt(block, hit.index), "banned-phrase", `"${phrase}" — ${why}`);
      }
    }

    if (block.heading || block.table) continue;

    if (!block.item) {
      const count = sentences(block.text).length;
      if (count > MAX_PARAGRAPH) {
        warning(block.line, "paragraph-length", `${count} sentences, keep to ${MAX_PARAGRAPH} or split`);
      }
    }

    // An aside is a pair of em dashes. The pair is read over the block rather than
    // the sentence, so an aside that holds a full stop is still measured. Two
    // dashes more than one sentence apart are not a pair, which is what keeps a
    // bold lead-in from pairing with a dash three sentences later.
    const starts = sentences(block.text).slice(1).map((sentence) => sentence.offset);
    const dashes = [...block.text.matchAll(/—/g)].map((dash) => dash.index);
    for (let i = 0; i + 1 < dashes.length; i += 2) {
      const between = starts.filter((start) => start > dashes[i] && start < dashes[i + 1]).length;
      if (between > 1) continue;
      const inner = block.text.slice(dashes[i] + 1, dashes[i + 1]);
      const count = words(inner);
      if (count > 8) {
        warning(lineAt(block, dashes[i]), "aside-clause", `${count} words between em dashes: ${show(inner.trim())}`);
      }
    }

    for (const sentence of sentences(block.text)) {
      const length = words(sentence.text);
      lengths.push(length);
      const line = lineAt(block, sentence.offset);
      if (length > CEILING) {
        error(line, "sentence-length", `${length} words, ceiling ${CEILING}: ${show(sentence.text)}`);
      } else if (length > SOFT) {
        warning(line, "sentence-length", `${length} words, aim under ${SOFT}: ${show(sentence.text)}`);
      }

      for (const clause of sentence.text.split(/[,;:]|—/)) {
        const text = clause.trim();
        const number = PERCENT.exec(text) || RATIO.exec(text);
        if (!number) continue;
        const rest = text.slice(number[0].length).trim();
        if (!rest || CLAUSE_VERB.test(rest) || /^[,.;:]|^$/.test(rest)) {
          error(line, "bare-number", `no subject for "${number[0]}": ${show(text)}`);
        }
      }
    }
  }

  if (lengths.length >= MIN_SAMPLE) {
    const median = percentile(lengths, 0.5);
    if (median > MEDIAN_LIMIT) {
      error(1, "median-length", `median ${median} words, keep it at or under ${MEDIAN_LIMIT}`);
    }
  }

  return { file, errors, warnings, measure: { sentences: lengths.length, median: percentile(lengths, 0.5) } };
}

/** Markdown under a path, in a stable order. */
function markdownFiles(paths) {
  const out = [];
  const walk = (path) => {
    let stat;
    try {
      stat = statSync(path);
    } catch {
      throw new Error(`cannot read ${path}`);
    }
    if (stat.isDirectory()) {
      for (const entry of readdirSync(path).sort()) {
        if (entry === "node_modules" || entry === ".git" || entry === "build" || entry === ".docusaurus") continue;
        walk(join(path, entry));
      }
    } else if (/\.mdx?$/.test(path)) {
      out.push(path);
    }
  };
  for (const path of paths) walk(path);
  return out;
}

const DEFAULT_TARGETS = ["README.md", "docs", "website"];

function main(argv) {
  const report = argv.includes("--report");
  const help = argv.includes("--help") || argv.includes("-h");
  if (help) {
    console.log("usage: node scripts/check-docs-style.mjs [--report] [file-or-dir ...]");
    return 0;
  }
  const targets = argv.filter((arg) => !arg.startsWith("-"));
  let files;
  try {
    files = markdownFiles(targets.length > 0 ? targets : DEFAULT_TARGETS);
  } catch (cause) {
    console.error(String(cause.message ?? cause));
    return 2;
  }
  if (files.length === 0) {
    const where = (targets.length > 0 ? targets : DEFAULT_TARGETS).join(", ");
    if (targets.length > 0) {
      console.log(`docs style: no markdown in ${where}`);
      return 0;
    }
    console.error(`no markdown found in: ${where}`);
    return 2;
  }

  let errors = 0;
  let warnings = 0;
  let sentences = 0;
  const lengths = [];
  const rows = [];
  for (const path of files) {
    const name = relative(process.cwd(), path) || path;
    let markdown;
    try {
      markdown = readFileSync(path, "utf8");
    } catch {
      console.error(`cannot read ${name}`);
      return 2;
    }
    const result = check(markdown, name);
    const measured = measure(markdown);
    sentences += measured.sentences;
    lengths.push(...measured.lengths);
    rows.push({ name, ...measured });
    for (const item of result.errors) {
      errors++;
      console.error(`${item.file}:${item.line}  error  ${item.rule}  ${item.message}`);
    }
    for (const item of result.warnings) {
      warnings++;
      console.error(`${item.file}:${item.line}  warn   ${item.rule}  ${item.message}`);
    }
  }

  if (report) {
    const width = Math.max(...rows.map((row) => row.name.length));
    for (const row of rows) {
      console.log(
        `${row.name.padEnd(width)}  sentences=${String(row.sentences).padStart(4)}  median=${String(row.median).padStart(5)}  p90=${String(row.p90).padStart(5)}  over35=${row.over35}  over45=${row.over45}`,
      );
    }
    console.log("");
  }

  const median = percentile(lengths, 0.5);
  const short = rows.filter((row) => row.sentences < MIN_SAMPLE).length;
  const shortNote = short > 0 ? `, ${short} pages under ${MIN_SAMPLE} sentences not measured` : "";
  console.log(
    `docs style: ${files.length} files, ${sentences} sentences, median ${median} words, p90 ${percentile(lengths, 0.9)}, ${errors} errors, ${warnings} warnings${shortNote}`,
  );
  return errors > 0 ? 1 : 0;
}

const entry = process.argv[1] ? fileURLToPath(import.meta.url) === realpathSync(process.argv[1]) : false;
if (entry) {
  try {
    process.exit(main(process.argv.slice(2)));
  } catch (cause) {
    console.error(String(cause.message ?? cause));
    process.exit(2);
  }
}
