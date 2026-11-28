/**
 * Loading the corpus: `benchmark/corpus/<category>/<case>/case.json`.
 *
 * Everything here is validation on purpose. A corpus whose labels are wrong
 * produces a number that means nothing, so a malformed case stops the run
 * instead of being skipped: a case nobody loaded is a case silently missing
 * from both the numerator and the denominator.
 *
 * The rules a case has to satisfy are the ones that keep the corpus honest:
 * a case that expects to be detected has a safe twin beside it, a case that
 * expects nothing has code that looks wrong and is not, and every file a label
 * points at exists in the tree it describes.
 */

import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { CATEGORIES, TARGET_KINDS, type CaseLabel, type CorpusCase, type TargetKind } from './types.js';

const CWE_PATTERN = /^CWE-\d+$/;
const CVE_PATTERN = /^CVE-\d{4}-\d{4,}$/;
const DATE_PATTERN = /^\d{4}-\d{2}-\d{2}$/;

export interface CorpusLoad {
  cases: CorpusCase[];
  /** Every problem found, so one run reports all of them. */
  problems: string[];
}

function isDirectory(path: string): boolean {
  try {
    return statSync(path).isDirectory();
  } catch {
    return false;
  }
}

/** Case directories are the ones holding a `case.json`; nothing else is a case. */
function caseDirectories(root: string): string[] {
  const out: string[] = [];
  for (const category of readdirSync(root).sort()) {
    const categoryPath = join(root, category);
    if (!isDirectory(categoryPath)) continue;
    for (const name of readdirSync(categoryPath).sort()) {
      const directory = join(categoryPath, name);
      if (isDirectory(directory) && existsSync(join(directory, 'case.json'))) out.push(directory);
    }
  }
  return out;
}

/**
 * A scanner list from JSON: an array of non-empty strings, duplicates removed
 * so a typo cannot double-count a case.
 */
function scannerList(value: unknown, field: string, where: string, problems: string[]): string[] {
  if (!Array.isArray(value) || value.length === 0 || value.some((entry) => typeof entry !== 'string' || entry === '')) {
    problems.push(`${where}: '${field}' must be a non-empty array of scanner ids`);
    return [];
  }
  const unique = [...new Set(value as string[])];
  if (unique.length !== (value as string[]).length) problems.push(`${where}: '${field}' repeats a scanner`);
  return unique;
}

function stringField(value: unknown, field: string, problems: string[], where: string): string {
  if (typeof value !== 'string' || value.trim() === '') {
    problems.push(`${where}: '${field}' must be a non-empty string`);
    return '';
  }
  return value;
}

/**
 * Reads one label and its trees.
 *
 * The scanner ids a case expects are checked against the set the caller
 * passes: a case expecting a scanner that does not exist would be excluded from
 * recall by a typo rather than by a missing binary.
 */
function readCase(directory: string, knownScanners: Set<string>, problems: string[]): CorpusCase | null {
  const where = directory;
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(join(directory, 'case.json'), 'utf8'));
  } catch (error) {
    problems.push(`${where}: case.json is not valid JSON (${error instanceof Error ? error.message : String(error)})`);
    return null;
  }
  if (typeof raw !== 'object' || raw === null) {
    problems.push(`${where}: case.json must be an object`);
    return null;
  }
  const record = raw as Record<string, unknown>;
  const label: CaseLabel = {
    id: stringField(record['id'], 'id', problems, where),
    category: stringField(record['category'], 'category', problems, where) as CaseLabel['category'],
    cwe: (record['cwe'] ?? null) as string | null,
    cve: (record['cve'] ?? null) as string | null,
    reachable: record['reachable'] === true,
    justification: stringField(record['justification'], 'justification', problems, where),
    added: stringField(record['added'], 'added', problems, where),
    scanners: scannerList(record['scanners'], 'scanners', where, problems),
    expect: Array.isArray(record['expect']) ? (record['expect'] as unknown[]).map((entry) => String(entry)) : [],
    vulnerable: null,
    ...(Array.isArray(record['rules']) ? { rules: (record['rules'] as unknown[]).map((entry) => String(entry)) } : {}),
  };

  if (!Array.isArray(record['expect'])) problems.push(`${where}: 'expect' must be an array (empty for a negative case)`);
  if (typeof record['reachable'] !== 'boolean') problems.push(`${where}: 'reachable' must be true or false`);
  if (!CATEGORIES.includes(label.category)) {
    problems.push(`${where}: category must be one of ${CATEGORIES.join(', ')}`);
  }
  if (label.cwe !== null && (typeof label.cwe !== 'string' || !CWE_PATTERN.test(label.cwe))) {
    problems.push(`${where}: cwe must be null or 'CWE-<number>'`);
  }
  if (label.cve !== null && (typeof label.cve !== 'string' || !CVE_PATTERN.test(label.cve))) {
    problems.push(`${where}: cve must be null or 'CVE-<year>-<id>'`);
  }
  if (!DATE_PATTERN.test(label.added)) problems.push(`${where}: added must be a YYYY-MM-DD date`);
  for (const scanner of label.scanners) {
    if (!knownScanners.has(scanner)) problems.push(`${where}: scanners names '${scanner}', which is not a registered scanner`);
  }
  for (const scanner of label.expect) {
    if (!knownScanners.has(scanner)) problems.push(`${where}: expect names '${scanner}', which is not a registered scanner`);
    else if (!label.scanners.includes(scanner)) problems.push(`${where}: expect names '${scanner}', which is not in scanners, so it would never run`);
  }
  if (new Set(label.expect).size !== label.expect.length) problems.push(`${where}: expect repeats a scanner`);
  if (label.rules && (label.rules.length === 0 || label.rules.some((rule) => typeof rule !== 'string' || rule === ''))) {
    problems.push(`${where}: rules must be a non-empty array of rule ids when given`);
  }
  if (label.rules && label.expect.length === 0) problems.push(`${where}: rules names detection rules, so the case needs an expectation`);

  const vulnerable = record['vulnerable'];
  if (vulnerable !== undefined && vulnerable !== null) {
    const spec = vulnerable as { files?: unknown; lines?: unknown };
    if (!Array.isArray(spec.files) || spec.files.length === 0 || spec.files.some((file) => typeof file !== 'string')) {
      problems.push(`${where}: vulnerable.files must be a non-empty array of paths relative to the target`);
    } else {
      label.vulnerable = {
        files: spec.files as string[],
        ...(spec.lines && typeof spec.lines === 'object' ? { lines: spec.lines as Record<string, number[]> } : {}),
      };
    }
  }

  const targets: Partial<Record<TargetKind, string>> = {};
  for (const kind of TARGET_KINDS) {
    const path = join(directory, kind);
    if (isDirectory(path)) targets[kind] = path;
  }
  if (label.expect.length > 0) {
    if (!targets.vulnerable) problems.push(`${where}: expects detection but has no vulnerable/ tree`);
    if (!targets.safe) problems.push(`${where}: expects detection but has no safe/ twin; the pair is the point of the case`);
    if (!label.vulnerable) problems.push(`${where}: expects detection but names no vulnerable files`);
    if (targets.negative) problems.push(`${where}: has a negative/ tree and an expectation; a case is one or the other`);
  } else {
    if (!targets.negative) problems.push(`${where}: expects nothing, so it needs a negative/ tree to hold the shape that looks wrong`);
    if (targets.vulnerable) problems.push(`${where}: has a vulnerable/ tree but expects nothing from it`);
  }

  // A label pointing at a file that is not there would make its case
  // undetectable for a reason that has nothing to do with Arniko.
  for (const file of label.vulnerable?.files ?? []) {
    if (targets.vulnerable && !existsSync(join(targets.vulnerable, file))) {
      problems.push(`${where}: vulnerable.files names '${file}', which is not in vulnerable/`);
    }
  }
  for (const [file, lines] of Object.entries(label.vulnerable?.lines ?? {})) {
    if (!label.vulnerable?.files.includes(file)) problems.push(`${where}: vulnerable.lines names '${file}', which is not in vulnerable.files`);
    if (!Array.isArray(lines) || lines.some((line) => !Number.isInteger(line) || line < 1)) {
      problems.push(`${where}: vulnerable.lines['${file}'] must be line numbers`);
    }
  }

  return { label, directory, targets };
}

/** Loads a corpus, or reports everything wrong with it. */
export function loadCorpus(root: string, knownScanners: Iterable<string>): CorpusLoad {
  const problems: string[] = [];
  if (!isDirectory(root)) {
    return { cases: [], problems: [`corpus root '${root}' is not a directory`] };
  }
  const scanners = new Set(knownScanners);
  const cases: CorpusCase[] = [];
  const seen = new Set<string>();
  for (const directory of caseDirectories(root)) {
    const loaded = readCase(directory, scanners, problems);
    if (!loaded) continue;
    if (seen.has(loaded.label.id)) {
      problems.push(`${directory}: id '${loaded.label.id}' is used by another case`);
      continue;
    }
    const parent = directory.split('/').slice(-2)[0];
    if (parent !== loaded.label.category) {
      problems.push(`${directory}: category '${loaded.label.category}' does not match its directory`);
    }
    if (directory.split('/').pop() !== loaded.label.id) {
      problems.push(`${directory}: directory name must equal the case id '${loaded.label.id}'`);
    }
    seen.add(loaded.label.id);
    cases.push(loaded);
  }
  if (cases.length === 0 && problems.length === 0) problems.push(`corpus root '${root}' holds no cases`);

  // A corpus where every case is a negative would score perfect precision on
  // nothing; a corpus with no negatives cannot see a false positive at all.
  if (cases.length > 0) {
    if (!cases.some((entry) => entry.targets.negative)) problems.push('corpus holds no negative cases');
    if (!cases.some((entry) => entry.targets.vulnerable)) problems.push('corpus holds no vulnerable cases');
  }
  return { cases, problems };
}

/**
 * A hash of the labels, not of the trees: it answers "did the corpus change",
 * which is the question a reader asks of two reports side by side.
 */
export function corpusDigest(cases: CorpusCase[]): string {
  const hash = createHash('sha256');
  for (const entry of [...cases].sort((a, b) => a.label.id.localeCompare(b.label.id))) {
    hash.update(JSON.stringify(entry.label));
    hash.update('\n');
  }
  return `sha256:${hash.digest('hex')}`;
}
