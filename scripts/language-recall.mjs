#!/usr/bin/env node
/**
 * Scores the first-party packs for the six languages added on 24 November 2026
 * against the labelled cases in `benchmark/corpus/`.
 *
 * The corpus labels are the ones `arniko benchmark` reads: `case.json` names the
 * class as its category, the file and the lines a detection has to land on, and
 * the safe twin that must stay clean. This script does not re-derive any of
 * that, so a number it prints is a number about the labels.
 *
 * What it does not do is run the twenty-six adapters. It runs opengrep with one
 * pack, because the question here is what the pack sees, not what the product
 * reports. `arniko benchmark` is where the product-level number comes from, and
 * `docs/language-packs-recall.md` says which of the two each figure is.
 *
 *   node scripts/language-recall.mjs [--json <path>] [--language go,ruby]
 *
 * A finding counts as catching a case when it lands in the labelled file within
 * LABEL_WINDOW lines of a labelled line, and a finding on a safe twin is a false
 * positive by construction, because the fix is in the file.
 */

import { spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse } from 'yaml';

const REPO = join(dirname(fileURLToPath(import.meta.url)), '..');
const CORPUS = join(REPO, 'benchmark', 'corpus');
const PACKS = join(REPO, 'rules', 'first-party');

/** Adapters differ on whether a detection lands on the sink or the line above. */
const LABEL_WINDOW = 2;

const LANGUAGES = {
  c: '.c',
  go: '.go',
  kotlin: '.kt',
  php: '.php',
  ruby: '.rb',
  scala: '.scala',
};

const args = process.argv.slice(2);
const jsonPath = args.includes('--json') ? args[args.indexOf('--json') + 1] : null;
const only = args.includes('--language') ? args[args.indexOf('--language') + 1].split(',') : Object.keys(LANGUAGES);

const hasOpengrep = spawnSync('opengrep', ['--version'], { encoding: 'utf8' }).status === 0;
if (!hasOpengrep) {
  console.error('opengrep is not on PATH. The measurement is not available, and this is not a clean run.');
  process.exit(2);
}

/** The class each rule declares, so a finding is scored by its own claim. */
function classesOfPack(file) {
  const document = parse(readFileSync(file, 'utf8'));
  const classes = new Map();
  for (const rule of document?.rules ?? []) {
    const klass = rule?.metadata?.['arniko.class'];
    if (typeof rule?.id === 'string' && typeof klass === 'string') classes.set(rule.id, klass);
  }
  return classes;
}

/** The class a reported check belongs to, matched on the end of the id. */
function ownerClass(classes, checkId) {
  if (classes.has(checkId)) return classes.get(checkId);
  for (const [id, klass] of classes) {
    if (checkId.endsWith(`.${id}`)) return klass;
  }
  return null;
}

/** Every labelled case in the corpus whose tree is written in one language. */
function casesFor(extension) {
  const found = [];
  for (const category of readdirSync(CORPUS).sort()) {
    const categoryPath = join(CORPUS, category);
    // A captured corpus tree is committed as a `.tar.gz` beside the directory
    // the extractor writes (`benchmark/corpus/secrets.tar.gz`), so not every
    // entry here is a category directory. Reading a tarball is an ENOTDIR
    // crash, not a smaller corpus.
    if (!statSync(categoryPath).isDirectory()) continue;
    for (const name of readdirSync(categoryPath).sort()) {
      const directory = join(categoryPath, name);
      const labelPath = join(directory, 'case.json');
      if (!existsSync(labelPath)) continue;
      const label = JSON.parse(readFileSync(labelPath, 'utf8'));
      if (!Array.isArray(label.vulnerable?.files) || label.vulnerable.files.length === 0) continue;
      const suffix = label.vulnerable.files[0].split('.').pop();
      if (`${suffix}` !== extension.replace('.', '')) continue;
      found.push({ id: label.id, category: label.category, directory, label });
    }
  }
  return found;
}

function scan(packFile, target) {
  const run = spawnSync(
    'opengrep',
    ['scan', '--config', packFile, '--json', '--quiet', '--disable-version-check', '--no-git-ignore', target],
    { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 }
  );
  if (run.status !== 0 && run.status !== 1) {
    throw new Error(`opengrep exited ${run.status} on ${target}: ${run.stderr}`);
  }
  const parsed = JSON.parse(run.stdout);
  if (!Array.isArray(parsed.results)) {
    throw new Error(`opengrep printed no result list for ${target}, so this run found nothing it can be scored on`);
  }
  return parsed.results;
}

const results = { generated: '2026-11-24', window: LABEL_WINDOW, languages: {} };

for (const language of only) {
  const extension = LANGUAGES[language];
  if (!extension) {
    console.error(`unknown language ${language}`);
    process.exit(2);
  }
  const packFile = join(PACKS, `${language}.yml`);
  const classes = classesOfPack(packFile);
  const cases = casesFor(extension);
  if (cases.length === 0) {
    console.error(`no labelled ${language} cases in the corpus`);
    process.exit(2);
  }

  const workspace = mkdtempSync(join(tmpdir(), `arniko-recall-${language}-`));
  const perClass = new Map();
  let caught = 0;
  let missed = [];
  let falsePositives = 0;
  let truePositives = 0;
  let findings = 0;

  try {
    for (const entry of cases) {
      const tree = join(workspace, entry.id);
      cpSync(join(entry.directory, 'vulnerable'), join(tree, 'vulnerable'), { recursive: true });
      cpSync(join(entry.directory, 'safe'), join(tree, 'safe'), { recursive: true });
      const reported = scan(packFile, tree);

      const wanted = new Set(entry.label.vulnerable.files);
      const lines = entry.label.vulnerable.lines ?? {};
      let hit = false;
      for (const result of reported) {
        const klass = ownerClass(classes, result.check_id);
        if (klass !== entry.category) continue;
        findings += 1;
        // `vulnerable/main.go` or `safe/main.go`, relative to the copied tree.
        const inside = result.path.startsWith(tree) ? result.path.slice(tree.length + 1) : result.path;
        const slash = inside.indexOf('/');
        const kind = slash < 0 ? '' : inside.slice(0, slash);
        const inner = slash < 0 ? inside : inside.slice(slash + 1);
        if (kind === 'safe') {
          falsePositives += 1;
          continue;
        }
        // The label names files relative to the case directory: `vulnerable/report.c`
        // or, after stripping the tree and the first segment, `report.c`.
        const key = inner;
        if (kind !== 'vulnerable' || !wanted.has(key)) continue;
        const labelled = lines[key];
        const lands =
          labelled === undefined || labelled.some((line) => Math.abs(line - result.start.line) <= LABEL_WINDOW);
        if (lands) {
          hit = true;
          truePositives += 1;
        }
      }
      if (hit) {
        caught += 1;
      } else {
        missed.push(`${entry.id} (${entry.category})`);
      }
      const row = perClass.get(entry.category) ?? { cases: 0, caught: 0 };
      row.cases += 1;
      if (hit) row.caught += 1;
      perClass.set(entry.category, row);
    }
  } finally {
    rmSync(workspace, { recursive: true, force: true });
  }

  const pct = (part, whole) => (whole === 0 ? null : Math.round((1000 * part) / whole) / 10);
  results.languages[language] = {
    pack: `rules/first-party/${language}.yml`,
    cases: cases.length,
    caught,
    recall: pct(caught, cases.length),
    findings,
    true_positives: truePositives,
    false_positives: falsePositives,
    precision: pct(truePositives, truePositives + falsePositives),
    missed,
    by_class: Object.fromEntries(
      [...perClass].sort((a, b) => a[0].localeCompare(b[0])).map(([klass, row]) => [
        klass,
        { cases: row.cases, caught: row.caught, recall: pct(row.caught, row.cases) },
      ])
    ),
  };
}

console.log(`${'language'.padEnd(10)}${'cases'.padStart(7)}${'caught'.padStart(8)}${'recall'.padStart(9)}${'FP'.padStart(6)}${'precision'.padStart(11)}`);
for (const [language, row] of Object.entries(results.languages)) {
  console.log(
    `${language.padEnd(10)}${String(row.cases).padStart(7)}${String(row.caught).padStart(8)}${`${row.recall}%`.padStart(9)}${String(row.false_positives).padStart(6)}${`${row.precision ?? 'n/a'}%`.padStart(11)}`
  );
}
for (const [language, row] of Object.entries(results.languages)) {
  if (row.missed.length > 0) console.log(`\n${language} missed: ${row.missed.join(', ')}`);
}

if (jsonPath) {
  writeFileSync(jsonPath, JSON.stringify(results, null, 2) + '\n');
  console.log(`\nwrote ${jsonPath}`);
}
