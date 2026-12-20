/**
 * Loading the parity corpus: `benchmark/parity/cases/<category>/<case>/case.json`.
 *
 * The manifest is verified first, so a case is only read from a corpus whose
 * bytes are the ones the labels were written against. Then every label is
 * validated: the id names its directory, the category names its parent and is
 * one this benchmark scores, the scanners exist and are responsible for that
 * category, a planted case plants something and a clean control plants nothing,
 * and every file a plant points at is really in the tree.
 *
 * All problems are collected rather than thrown one at a time: a corpus with
 * three broken labels should say three things, not send the reader round three
 * times.
 */

import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { isDirectory, loadManifest } from './manifest.js';
import { scannerMeta } from './scanners.js';
import { CASE_KINDS, PARITY_CATEGORIES, type CaseLabel, type ParityCase, type ParityManifest } from './types.js';

const ID = /^[a-z0-9][a-z0-9-]*$/;
const ECOSYSTEMS = new Set(['npm', 'PyPI', 'Go', 'crates.io', 'Maven', 'NuGet', 'RubyGems', 'Packagist', 'Debian', 'Alpine']);

export interface LoadedCorpus {
  root: string;
  manifest: ParityManifest;
  digest: string;
  cases: ParityCase[];
}

export interface CorpusLoad {
  corpus: LoadedCorpus | null;
  /** Every problem found; the corpus is usable only when this is empty. */
  problems: string[];
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function nonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.trim() !== '';
}

/** The case directories, one level under each category. */
function caseDirectories(root: string): Array<{ category: string; id: string; directory: string }> {
  const cases: Array<{ category: string; id: string; directory: string }> = [];
  const base = join(root, 'cases');
  if (!isDirectory(base)) return cases;
  for (const category of readdirSync(base).sort()) {
    const categoryPath = join(base, category);
    if (!isDirectory(categoryPath)) continue;
    for (const id of readdirSync(categoryPath).sort()) {
      const directory = join(categoryPath, id);
      if (isDirectory(directory)) cases.push({ category, id, directory });
    }
  }
  return cases;
}

function labelOf(raw: unknown, where: string, problems: string[]): CaseLabel | null {
  if (!isObject(raw)) {
    problems.push(`${where}: case.json must be an object`);
    return null;
  }
  const label: Partial<CaseLabel> = {};
  const before = problems.length;
  if (!nonEmptyString(raw['id'])) problems.push(`${where}: id must be a non-empty string`);
  else label.id = raw['id'];
  if (!PARITY_CATEGORIES.includes(raw['category'] as never)) {
    problems.push(`${where}: category must be one of ${PARITY_CATEGORIES.join(', ')}`);
  } else label.category = raw['category'] as CaseLabel['category'];
  if (!CASE_KINDS.includes(raw['kind'] as never)) {
    problems.push(`${where}: kind must be one of ${CASE_KINDS.join(', ')}`);
  } else label.kind = raw['kind'] as CaseLabel['kind'];

  const scanners = raw['scanners'];
  if (!Array.isArray(scanners) || scanners.length === 0 || scanners.some((entry) => !nonEmptyString(entry))) {
    problems.push(`${where}: scanners must be a non-empty array of scanner ids`);
  } else if (new Set(scanners).size !== scanners.length) {
    problems.push(`${where}: scanners repeats an id`);
  } else {
    label.scanners = scanners as string[];
  }

  const planted = raw['planted'];
  if (!Array.isArray(planted)) {
    problems.push(`${where}: planted must be an array (empty for a clean control)`);
  } else {
    const issues: CaseLabel['planted'] = [];
    const seen = new Set<string>();
    for (const [index, entry] of planted.entries()) {
      const at = `${where}: planted[${index}]`;
      if (!isObject(entry)) {
        problems.push(`${at} must be an object`);
        continue;
      }
      if (!nonEmptyString(entry['id'])) problems.push(`${at}: id must be a non-empty string`);
      else if (seen.has(entry['id'])) problems.push(`${at}: id '${entry['id']}' repeats`);
      else seen.add(entry['id']);
      if (entry['file'] !== undefined && !nonEmptyString(entry['file'])) problems.push(`${at}: file must be a non-empty string when present`);
      if (entry['line'] !== undefined && (!Number.isInteger(entry['line']) || (entry['line'] as number) < 1)) {
        problems.push(`${at}: line must be a positive integer when present`);
      }
      if (entry['rule'] !== undefined && !nonEmptyString(entry['rule'])) problems.push(`${at}: rule must be a non-empty string when present`);
      if (nonEmptyString(entry['id'])) {
        issues.push({
          id: entry['id'],
          ...(nonEmptyString(entry['file']) ? { file: entry['file'] } : {}),
          ...(Number.isInteger(entry['line']) ? { line: entry['line'] as number } : {}),
          ...(nonEmptyString(entry['rule']) ? { rule: entry['rule'] } : {}),
        });
      }
    }
    label.planted = issues;
  }

  const advisories = raw['advisories'];
  if (advisories !== undefined) {
    if (!isObject(advisories)) problems.push(`${where}: advisories must be an object of ecosystem to directory`);
    else {
      label.advisories = {};
      for (const [ecosystem, path] of Object.entries(advisories)) {
        if (!ECOSYSTEMS.has(ecosystem)) problems.push(`${where}: advisories names '${ecosystem}', which is not an ecosystem this benchmark reads`);
        if (!nonEmptyString(path)) problems.push(`${where}: advisories['${ecosystem}'] must be a non-empty relative path`);
        else label.advisories[ecosystem] = path;
      }
    }
  }

  if (label.kind === 'planted' && label.planted !== undefined && label.planted.length === 0) {
    problems.push(`${where}: a planted case must plant at least one issue`);
  }
  if (label.kind === 'clean' && label.planted !== undefined && label.planted.length > 0) {
    problems.push(`${where}: a clean control must plant nothing; its findings are false positives`);
  }
  return problems.length === before ? (label as CaseLabel) : null;
}

export function loadCorpus(root: string): CorpusLoad {
  const manifest = loadManifest(root);
  const problems = [...manifest.problems];
  const cases: ParityCase[] = [];
  const advisoryOwners = new Map<string, string>();

  if (manifest.problems.length === 0) {
    for (const { category, id, directory } of caseDirectories(root)) {
      const where = `cases/${category}/${id}`;
      const labelPath = join(directory, 'case.json');
      if (!existsSync(labelPath)) {
        problems.push(`${where}: case.json is missing`);
        continue;
      }
      let raw: unknown;
      try {
        raw = JSON.parse(readFileSync(labelPath, 'utf8'));
      } catch (error) {
        problems.push(`${where}: case.json is not JSON: ${error instanceof Error ? error.message : String(error)}`);
        continue;
      }
      const label = labelOf(raw, where, problems);
      if (!label) continue;

      if (!ID.test(id)) problems.push(`${where}: the directory name must be lowercase words joined by dashes`);
      if (label.id !== id) problems.push(`${where}: case.json id is '${label.id}', which is not its directory`);
      if (label.category !== category) problems.push(`${where}: case.json category is '${label.category}', which is not its parent`);

      const tree = join(directory, 'tree');
      if (!isDirectory(tree)) problems.push(`${where}: tree/ is missing`);
      else if (readdirSync(tree).length === 0) problems.push(`${where}: tree/ is empty`);

      for (const scanner of label.scanners ?? []) {
        const meta = scannerMeta(scanner);
        if (!meta) problems.push(`${where}: scanner '${scanner}' is not registered`);
        else if (!meta.covers.includes(label.category)) {
          problems.push(`${where}: scanner '${scanner}' does not answer for '${label.category}' (it covers ${meta.covers.join(', ')})`);
        }
      }

      for (const issue of label.planted ?? []) {
        if (issue.file && !existsSync(join(tree, issue.file))) {
          problems.push(`${where}: planted '${issue.id}' points at '${issue.file}', which is not in tree/`);
        }
      }

      const advisories: Record<string, string> = {};
      for (const [ecosystem, path] of Object.entries(label.advisories ?? {})) {
        const source = join(directory, path);
        if (!isDirectory(source)) {
          problems.push(`${where}: advisories['${ecosystem}'] points at '${path}', which is not a directory`);
          continue;
        }
        const owner = advisoryOwners.get(ecosystem);
        if (owner) {
          problems.push(`${where}: advisories['${ecosystem}'] is already declared by ${owner}; one ecosystem has one source per run`);
          continue;
        }
        advisoryOwners.set(ecosystem, where);
        advisories[ecosystem] = source;
      }

      cases.push({ label, directory, tree, advisories });
    }
  }

  if (cases.length === 0 && problems.length === 0) problems.push('cases/: no case found');
  if (problems.length > 0) return { corpus: null, problems };
  return { corpus: { root, manifest: manifest.manifest, digest: manifest.digest, cases }, problems };
}
