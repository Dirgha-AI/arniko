/**
 * Reading a suite's ground truth from the suite's own metadata.
 *
 * Nothing here infers a label. OWASP Benchmark publishes its answers in
 * `expectedresults-<version>.csv` — one row per case, with the category, whether
 * the case is really vulnerable, and the CWE — and the only work this module
 * does is to read that honestly and refuse the file if it does not add up.
 *
 * The refusals are the point. A CWE that is not a number, a row whose test file
 * is not in the tree, a duplicated case id, or a header naming a different
 * benchmark version all mean the labels and the code are not the same suite,
 * and a number computed across that seam is not a number about anything.
 */

import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { SuiteCase } from './suite.js';

export interface LabelLoad {
  cases: SuiteCase[];
  /** Every problem found, so one run reports all of them. */
  problems: string[];
  /** What the suite's header says about itself. */
  header: { version: string | null; generated: string | null } | null;
}

const HEADER_VERSION = /Benchmark version:\s*([^,]+),\s*(\S+)\s*$/i;

/**
 * Splits one CSV line. OWASP's file is four or five plain fields with no quoted
 * commas in any published version, and a general CSV reader would only hide a
 * malformed line behind a parser's forgiveness.
 */
function fields(line: string): string[] {
  return line.split(',').map((field) => field.trim());
}

/**
 * `expectedresults-<version>.csv` → cases.
 *
 * The case's file is derived from its own name the way the suite lays it out:
 * `BenchmarkTest00001` is `testcode/BenchmarkTest00001.py` in the Python suite
 * and `src/main/java/org/owasp/benchmark/testcode/BenchmarkTest00001.java` in the
 * Java one. Those two strings are in the descriptor, not here.
 */
export function loadOwaspExpectedResults(
  path: string,
  options: { root: string; codeRoot: string; extension: string },
): LabelLoad {
  if (!existsSync(path)) return { cases: [], problems: [`no label file at ${path}`], header: null };

  let text: string;
  try {
    text = readFileSync(path, 'utf8');
  } catch (error) {
    return { cases: [], problems: [`${path} could not be read: ${error instanceof Error ? error.message : String(error)}`], header: null };
  }

  const lines = text.split(/\r?\n/).filter((line) => line.trim() !== '');
  const first = lines[0];
  if (!first || !first.startsWith('#')) {
    return { cases: [], problems: [`${path} does not start with the suite's own header line`], header: null };
  }
  const headerMatch = HEADER_VERSION.exec(first);
  const header = { version: headerMatch?.[1]?.trim() ?? null, generated: headerMatch?.[2]?.trim() ?? null };

  const problems: string[] = [];
  const cases: SuiteCase[] = [];
  const seen = new Set<string>();
  let missing = 0;

  for (const line of lines.slice(1)) {
    const parts = fields(line);
    const [name, category, real, cwe] = parts;
    if (!name || !category || real === undefined || cwe === undefined) {
      problems.push(`a label row is short: '${line}'`);
      continue;
    }
    if (real !== 'true' && real !== 'false') {
      problems.push(`${name}: 'real vulnerability' must be true or false, not '${real}'`);
      continue;
    }
    if (!/^\d+$/.test(cwe)) {
      problems.push(`${name}: cwe '${cwe}' is not a CWE number`);
      continue;
    }
    if (seen.has(name)) {
      problems.push(`${name} appears twice; a duplicate row double-counts a case`);
      continue;
    }
    seen.add(name);

    const file = join(options.codeRoot, `${name}${options.extension}`).split('\\').join('/');
    if (!existsSync(join(options.root, file))) {
      missing += 1;
      continue;
    }
    cases.push({
      id: name,
      category,
      positive: real === 'true',
      where: { files: [file], cwes: [`CWE-${cwe}`] },
    });
  }

  // A label pointing at a file that is not in the tree is the one disagreement
  // that would otherwise turn into a false negative for a reason that has
  // nothing to do with Arniko. It is reported once, with the count.
  if (missing > 0) problems.push(`${missing} label(s) name a test file that is not in ${join(options.root, options.codeRoot)}`);

  if (cases.length === 0 && problems.length === 0) problems.push(`${path} holds no cases`);
  return { cases, problems, header };
}

/** The CSV a descriptor names, resolved inside the suite tree. */
export function labelPathFor(root: string, relativePath: string): string {
  return join(root, relativePath);
}
