/**
 * Semgrep-style inline rule tests.
 *
 * A test file carries comments that name the rule expected on the next line:
 * `ruleid:` (must fire), `ok:` (must not fire), `todoruleid:` and `todook:`
 * (tolerated either way). A `<name>.fixed.<ext>` file beside it holds the text
 * the rule's own `fix:` must produce.
 *
 * The fixture directories in `verdict.ts` test a rule against three trees. This
 * module tests the same rule against the annotations a Semgrep or Opengrep rule
 * repository already ships, so an imported rule set can be tested without
 * rewriting its tests.
 */

import { createHash } from 'node:crypto';
import { copyFileSync, mkdirSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { basename, dirname, extname, join, relative, resolve, sep } from 'node:path';
import type { EngineFinding, EngineRequest, EngineRun } from './engine.js';
import { runEngine } from './engine.js';
import type { Pack, RuleDeclaration } from './pack.js';

export type AnnotationKind = 'ruleid' | 'ok' | 'todoruleid' | 'todook';

export interface Annotation {
  kind: AnnotationKind;
  ruleId: string;
  /** 1-based line the annotation applies to. */
  line: number;
  /** 1-based line the annotation is written on. */
  writtenAt: number;
}

const ANNOTATION = /^(ruleid|ok|todoruleid|todook):\s*([A-Za-z0-9_.\-/]+(?:\s*,\s*[A-Za-z0-9_.\-/]+)*)/;
const COMMENT_MARKERS = ['#', '//', '/*', '<!--', '--', ';'];
const SKIPPED_DIRECTORIES = new Set(['node_modules', '.git', 'dist', 'coverage', '.arniko', 'target']);
const TEST_FILE = /\.(py|js|jsx|ts|tsx|java|kt|kts|scala|go|rb|php|c|cc|cpp|h|hpp|cs|swift|rs|yaml|yml|json|tf|sh|bash)$/i;

/** The first comment marker on a line, or -1 when the line carries no comment. */
function commentStart(line: string): number {
  let best = -1;
  for (const marker of COMMENT_MARKERS) {
    let from = 0;
    for (;;) {
      const at = line.indexOf(marker, from);
      if (at < 0) break;
      // `--` and `;` are comment markers only at a word boundary, so `x--` and
      // `a;b` in code are not read as comments.
      if ((marker === '--' || marker === ';') && at > 0 && !/\s/.test(line[at - 1] ?? '')) {
        from = at + marker.length;
        continue;
      }
      if (best < 0 || at < best) best = at;
      break;
    }
  }
  return best;
}

function isAnnotationOnly(line: string): boolean {
  const start = commentStart(line);
  if (start < 0) return false;
  const rest = line
    .slice(start)
    .replace(/^(\/\/|\/\*|<!--|#|--|;)\s*/, '')
    .replace(/\*\/\s*$/, '')
    .trim();
  return rest === '' || /^(ruleid|ok|todoruleid|todook):/.test(rest);
}

/** Every annotation in a test file, with the line each one applies to. */
export function parseAnnotations(text: string): Annotation[] {
  const lines = text.split(/\r?\n/);
  const annotations: Annotation[] = [];
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i] ?? '';
    const start = commentStart(line);
    if (start < 0) continue;
    const comment = line
      .slice(start)
      .replace(/^(\/\/|\/\*|<!--|#|--|;)\s*/, '')
      .replace(/\s*(\*\/|-->)\s*$/, '')
      .replace(/^\*+\s*/, '')
      .trim();
    const match = ANNOTATION.exec(comment);
    if (match === null) continue;
    const ruleIds = (match[2] as string).split(',').map((id) => id.trim());
    const codeBefore = line.slice(0, start).trim();
    let targetLine: number;
    if (codeBefore !== '') {
      targetLine = i + 1;
    } else {
      let j = i + 1;
      while (j < lines.length && ((lines[j] ?? '').trim() === '' || isAnnotationOnly(lines[j] ?? ''))) j += 1;
      if (j >= lines.length) continue;
      targetLine = j + 1;
    }
    for (const ruleId of ruleIds) {
      annotations.push({
        kind: match[1] as AnnotationKind,
        ruleId,
        line: targetLine,
        writtenAt: i + 1,
      });
    }
  }
  return annotations;
}

function walk(directory: string, visit: (file: string) => void): void {
  let entries: string[];
  try {
    entries = readdirSync(directory);
  } catch {
    return;
  }
  for (const entry of entries) {
    const path = join(directory, entry);
    let isDirectory: boolean;
    try {
      isDirectory = statSync(path).isDirectory();
    } catch {
      continue;
    }
    if (isDirectory) {
      if (!SKIPPED_DIRECTORIES.has(entry)) walk(path, visit);
    } else {
      visit(path);
    }
  }
}

/**
 * The annotated test files for a pack.
 *
 * With an explicit path, every annotated file under it. Otherwise the files
 * beside the pack named after it (`<pack-stem>.<ext>`, `<pack-stem>.test.<ext>`)
 * and the annotated files under a `tests/` directory beside the pack. A file
 * with no annotation is not a test and is left alone.
 */
export function findAnnotationFiles(pack: Pack, explicit?: string): string[] {
  const found = new Set<string>();
  const fixturesRoot = pack.fixturesRoot + sep;
  const add = (file: string): void => {
    const absolute = resolve(file);
    if (absolute === resolve(pack.file) || absolute.startsWith(fixturesRoot)) return;
    if (/\.fixed\./i.test(basename(absolute)) || !TEST_FILE.test(absolute)) return;
    let text: string;
    try {
      text = readFileSync(absolute, 'utf8');
    } catch {
      return;
    }
    if (parseAnnotations(text).length > 0) found.add(absolute);
  };
  if (explicit !== undefined) {
    const path = resolve(explicit);
    const stat = statSync(path, { throwIfNoEntry: false });
    if (stat?.isFile()) add(path);
    else if (stat?.isDirectory()) walk(path, add);
    return [...found].sort();
  }
  const directory = dirname(pack.file);
  const stem = basename(pack.file).replace(/\.ya?ml$/, '');
  let entries: string[] = [];
  try {
    entries = readdirSync(directory);
  } catch {
    entries = [];
  }
  for (const entry of entries) {
    if (!entry.startsWith(`${stem}.`)) continue;
    const path = join(directory, entry);
    if (statSync(path, { throwIfNoEntry: false })?.isFile() === true) add(path);
  }
  const tests = join(directory, 'tests');
  if (statSync(tests, { throwIfNoEntry: false })?.isDirectory() === true) walk(tests, add);
  return [...found].sort();
}

export interface AnnotationCheck {
  file: string;
  line: number;
  ruleId: string;
  kind: AnnotationKind;
  state: 'pass' | 'missing' | 'unexpected' | 'todo';
  detail: string;
}

export interface AnnotationFixCheck {
  file: string;
  expectedFile: string;
  state: 'pass' | 'mismatch' | 'no-fix';
  detail: string;
}

export interface AnnotationReport {
  files: string[];
  checks: AnnotationCheck[];
  fixes: AnnotationFixCheck[];
  problems: string[];
  engine: { status: 'ok' | 'not-run' | 'skipped'; version?: string; reason?: string };
}

export interface AnnotationOptions {
  binary: string;
  timeoutMs: number;
  runner?: (request: EngineRequest) => Promise<EngineRun>;
  /** The run root, so reported paths are relative to it. */
  root: string;
  /** Parent directory for the copy the engine reads. */
  scratchRoot: string;
}

function owners(checkId: string, rules: RuleDeclaration[]): RuleDeclaration[] {
  return rules.filter((rule) => checkId === rule.id || checkId.endsWith(`.${rule.id}`));
}

function shown(path: string, root: string): string {
  const rel = relative(root, path);
  return rel.startsWith('..') || rel === '' ? path : rel.split(sep).join('/');
}

function commonDirectory(files: string[]): string {
  if (files.length === 0) return process.cwd();
  let common = dirname(files[0] as string);
  for (const file of files.slice(1)) {
    while (!file.startsWith(common + sep) && common !== dirname(common)) common = dirname(common);
  }
  return common;
}

function byteToIndex(text: string, offset: number): number | null {
  if (!Number.isInteger(offset) || offset < 0) return null;
  const bytes = Buffer.from(text, 'utf8');
  if (offset > bytes.length) return null;
  const prefix = bytes.subarray(0, offset).toString('utf8');
  if (Buffer.byteLength(prefix, 'utf8') !== offset) return null;
  return prefix.length;
}

function lineColumnToIndex(text: string, line: number, column: number): number | null {
  if (!Number.isInteger(line) || line < 1 || !Number.isInteger(column) || column < 1) return null;
  const lines = text.split('\n');
  if (line > lines.length) return null;
  let index = 0;
  for (let i = 0; i < line - 1; i += 1) index += (lines[i] ?? '').length + 1;
  const bytes = Buffer.from(lines[line - 1] ?? '', 'utf8');
  const byteColumn = column - 1;
  if (byteColumn > bytes.length) return null;
  const prefix = bytes.subarray(0, byteColumn).toString('utf8');
  if (Buffer.byteLength(prefix, 'utf8') !== byteColumn) return null;
  return index + prefix.length;
}

interface Edit {
  start: number;
  end: number;
  text: string;
}

function editsOf(text: string, findings: EngineFinding[]): Edit[] | null {
  const edits: Edit[] = [];
  for (const finding of findings) {
    if (typeof finding.fix !== 'string' || !finding.start || !finding.end) continue;
    const start =
      finding.start.offset !== undefined
        ? byteToIndex(text, finding.start.offset)
        : lineColumnToIndex(text, finding.start.line ?? 0, finding.start.col ?? 0);
    const end =
      finding.end.offset !== undefined
        ? byteToIndex(text, finding.end.offset)
        : lineColumnToIndex(text, finding.end.line ?? 0, finding.end.col ?? 0);
    if (start === null || end === null || end < start) return null;
    edits.push({ start, end, text: finding.fix });
  }
  edits.sort((a, b) => a.start - b.start);
  for (let i = 1; i < edits.length; i += 1) {
    if ((edits[i]?.start ?? 0) < (edits[i - 1]?.end ?? 0)) return null;
  }
  return edits;
}

function applyEdits(text: string, edits: Edit[]): string {
  let out = text;
  for (const edit of [...edits].sort((a, b) => b.start - a.start)) {
    out = out.slice(0, edit.start) + edit.text + out.slice(edit.end);
  }
  return out;
}

function normalise(text: string): string {
  return text.replace(/\r\n/g, '\n').replace(/\n+$/, '');
}

function firstDifference(actual: string, expected: string): string {
  const a = actual.split('\n');
  const b = expected.split('\n');
  const length = Math.max(a.length, b.length);
  for (let i = 0; i < length; i += 1) {
    if ((a[i] ?? '') !== (b[i] ?? '')) {
      return `line ${i + 1}: expected ${JSON.stringify(b[i] ?? '')}, got ${JSON.stringify(a[i] ?? '')}`;
    }
  }
  return 'the texts differ';
}

/** Run the annotation tests and the fix tests for one pack. */
export async function runAnnotationTests(
  pack: Pack,
  files: string[],
  options: AnnotationOptions,
): Promise<AnnotationReport> {
  const report: AnnotationReport = {
    files: files.map((file) => shown(file, options.root)),
    checks: [],
    fixes: [],
    problems: [],
    engine: { status: 'skipped', reason: 'no annotated test file was found' },
  };
  if (files.length === 0) return report;

  const base = commonDirectory(files);
  const copy = join(
    options.scratchRoot,
    `annotations-${createHash('sha256').update(pack.file).digest('hex').slice(0, 12)}`,
  );
  const relativeOf = new Map<string, string>();
  for (const file of files) {
    const rel = relative(base, file).split(sep).join('/');
    relativeOf.set(file, rel);
    const into = join(copy, rel);
    try {
      mkdirSync(dirname(into), { recursive: true });
      copyFileSync(file, into);
    } catch (error) {
      report.problems.push(
        `${shown(file, options.root)} could not be copied for the engine to read: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }

  const runner = options.runner ?? runEngine;
  const run = await runner({ binary: options.binary, packFile: pack.file, tree: copy, timeoutMs: options.timeoutMs });
  if (run.status === 'not-run') {
    report.engine = { status: 'not-run', reason: run.reason };
    return report;
  }
  report.engine = { status: 'ok', version: run.version };

  const declared = new Set(pack.rules.map((rule) => rule.id));
  const findingsByKey = new Map<string, EngineFinding>();
  const findingsByFile = new Map<string, EngineFinding[]>();
  for (const finding of run.findings) {
    const matched = owners(finding.rule, pack.rules);
    if (matched.length !== 1) {
      report.problems.push(
        matched.length === 0
          ? `${finding.rule} reported a finding and no rule in this pack declares it.`
          : `${finding.rule} matches ${matched.map((rule) => `'${rule.id}'`).join(' and ')}; a finding has to name one rule.`,
      );
      continue;
    }
    const ruleId = (matched[0] as RuleDeclaration).id;
    const line = finding.line ?? 0;
    findingsByKey.set(`${ruleId}\u0000${finding.file}\u0000${line}`, finding);
    const bucket = findingsByFile.get(finding.file) ?? [];
    bucket.push(finding);
    findingsByFile.set(finding.file, bucket);
  }

  for (const file of files) {
    const rel = relativeOf.get(file) as string;
    const text = readFileSync(file, 'utf8');
    for (const annotation of parseAnnotations(text)) {
      if (!declared.has(annotation.ruleId)) {
        report.problems.push(
          `${shown(file, options.root)}:${annotation.writtenAt} names rule ${annotation.ruleId}, which this pack does not declare.`,
        );
        continue;
      }
      const found = findingsByKey.has(`${annotation.ruleId}\u0000${rel}\u0000${annotation.line}`);
      const where = `${shown(file, options.root)}:${annotation.line}`;
      if (annotation.kind === 'ruleid') {
        report.checks.push({
          file: shown(file, options.root),
          line: annotation.line,
          ruleId: annotation.ruleId,
          kind: annotation.kind,
          state: found ? 'pass' : 'missing',
          detail: found
            ? `${annotation.ruleId} fired on ${where}`
            : `${annotation.ruleId} did not fire on ${where}, which is marked ruleid`,
        });
      } else if (annotation.kind === 'ok') {
        report.checks.push({
          file: shown(file, options.root),
          line: annotation.line,
          ruleId: annotation.ruleId,
          kind: annotation.kind,
          state: found ? 'unexpected' : 'pass',
          detail: found
            ? `${annotation.ruleId} fired on ${where}, which is marked ok`
            : `${annotation.ruleId} stayed silent on ${where}`,
        });
      } else if (annotation.kind === 'todoruleid') {
        report.checks.push({
          file: shown(file, options.root),
          line: annotation.line,
          ruleId: annotation.ruleId,
          kind: annotation.kind,
          state: 'todo',
          detail: found
            ? `todo resolved: ${annotation.ruleId} now fires on ${where}`
            : `todo: ${annotation.ruleId} does not fire on ${where} yet`,
        });
      } else {
        report.checks.push({
          file: shown(file, options.root),
          line: annotation.line,
          ruleId: annotation.ruleId,
          kind: annotation.kind,
          state: 'todo',
          detail: found
            ? `todo: ${annotation.ruleId} still fires on ${where}`
            : `todo resolved: ${annotation.ruleId} no longer fires on ${where}`,
        });
      }
    }

    const extension = extname(file);
    const stem = basename(file, extension);
    const expectedFile = join(dirname(file), `${stem}.fixed${extension}`);
    if (statSync(expectedFile, { throwIfNoEntry: false })?.isFile() !== true) continue;
    const expected = readFileSync(expectedFile, 'utf8');
    const fileFindings = findingsByFile.get(rel) ?? [];
    const edits = editsOf(text, fileFindings);
    if (edits === null) {
      report.fixes.push({
        file: shown(file, options.root),
        expectedFile: shown(expectedFile, options.root),
        state: 'mismatch',
        detail: 'the fixes overlap or name a range that does not address the file',
      });
      continue;
    }
    if (edits.length === 0) {
      report.fixes.push({
        file: shown(file, options.root),
        expectedFile: shown(expectedFile, options.root),
        state: 'no-fix',
        detail: 'a fixed file exists, and the engine reported no fix for this file',
      });
      continue;
    }
    const actual = applyEdits(text, edits);
    if (normalise(actual) === normalise(expected)) {
      report.fixes.push({
        file: shown(file, options.root),
        expectedFile: shown(expectedFile, options.root),
        state: 'pass',
        detail: `${edits.length} fix${edits.length === 1 ? '' : 'es'} produced the expected text`,
      });
    } else {
      report.fixes.push({
        file: shown(file, options.root),
        expectedFile: shown(expectedFile, options.root),
        state: 'mismatch',
        detail: firstDifference(actual, expected),
      });
    }
  }

  return report;
}
