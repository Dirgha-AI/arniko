/**
 * Which files a scan reads, and why the rest were skipped: `.semgrepignore` (or
 * the default template), `.gitignore` unless `--no-git-ignore`, repeatable
 * `--exclude` and `--include` patterns and `--project-root`. `.git` is always
 * excluded. Patterns follow gitignore syntax and are checked against ancestors
 * too, so an ignored directory takes its contents with it.
 */

import { spawnSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { basename, dirname, join, relative, resolve, sep } from 'node:path';

export const DEFAULT_SEMGREPIGNORE: readonly string[] = [
  '.git', '.svn', '.hg', '_darcs', 'CVS',
  'build/', 'vendor/', 'dist/', '*.min.js', '.env/', '.tox/',
  'node_modules/', '.npm/', '.yarn/', '.venv/', '_opam/', '_build/', '_cargo/',
  'test/', 'tests/', 'testsuite/', '*_test.go',
];

export class TargetSelectionError extends Error {}

export type SkipKind = 'git' | 'semgrepignore' | 'gitignore' | 'exclude' | 'include' | 'symlink' | 'unreadable';

export interface SkippedTarget { path: string; kind: SkipKind; reason: string }

export interface TargetSelectionOptions {
  include?: readonly string[];
  exclude?: readonly string[];
  useGitIgnore?: boolean;
  projectRoot?: string | null;
}

export interface TargetSelection {
  target: string;
  projectRoot: string;
  exists: boolean;
  explicitFile: boolean;
  files: string[];
  relative: string[];
  skipped: SkippedTarget[];
  skippedReason: string | null;
}

interface IgnoreRule { regex: RegExp; negated: boolean; dirOnly: boolean }

function escapeRegex(text: string): string {
  return text.replace(/[.+^${}()|\\]/g, '\\$&');
}

function globBody(pattern: string): string {
  let out = '';
  let i = 0;
  while (i < pattern.length) {
    const ch = pattern[i] ?? '';
    if (ch === '*') {
      if (pattern[i + 1] === '*') {
        if (pattern[i + 2] === '/') { out += '(?:.*/)?'; i += 3; continue; }
        out += '.*'; i += 2; continue;
      }
      out += '[^/]*'; i += 1; continue;
    }
    if (ch === '?') { out += '[^/]'; i += 1; continue; }
    if (ch === '[') {
      const end = pattern.indexOf(']', i + 1);
      if (end > i + 1) {
        const body = pattern.slice(i + 1, end);
        const negated = body.startsWith('!') || body.startsWith('^');
        out += `[${negated ? '^' : ''}${(negated ? body.slice(1) : body).replace(/\\/g, '\\\\')}]`;
        i = end + 1; continue;
      }
    }
    out += escapeRegex(ch); i += 1;
  }
  return out;
}

function compileRule(rawLine: string, baseRel: string, dialect: 'gitignore' | 'semgrepignore'): IgnoreRule | null {
  let line = rawLine.replace(/\r$/, '');
  if (line.trim() === '' || line.startsWith('#')) return null;
  line = line.replace(/(?<!\\)\s+$/, '');
  let negated = false;
  if (line.startsWith('!')) { negated = true; line = line.slice(1); }
  else if (line.startsWith('\\!') || line.startsWith('\\#')) line = line.slice(1);
  let dirOnly = false;
  if (line.endsWith('/')) { dirOnly = true; line = line.slice(0, -1); }
  if (line === '') return null;
  let anchored = false;
  if (line.startsWith('/')) { anchored = true; line = line.slice(1); }
  else if (line.includes('/')) anchored = true;
  const body = globBody(line);
  const basePrefix = baseRel === '' ? '' : `${escapeRegex(baseRel)}/`;
  const regex = anchored ? new RegExp(`^${basePrefix}${body}$`) : new RegExp(`^${basePrefix}(?:.*/)?${body}$`);
  return { regex, negated, dirOnly };
}

class IgnoreMatcher {
  private readonly rules: IgnoreRule[] = [];
  constructor(rules: readonly IgnoreRule[] = []) { this.rules.push(...rules); }
  add(rules: readonly IgnoreRule[]): void { this.rules.push(...rules); }
  private matchSelf(relPath: string, isDir: boolean): boolean {
    let ignored = false;
    for (const rule of this.rules) {
      if (rule.dirOnly && !isDir) continue;
      if (rule.regex.test(relPath)) ignored = !rule.negated;
    }
    return ignored;
  }
  ignored(relPath: string, isDir: boolean, minDepth = 0): boolean {
    const parts = relPath.split('/');
    for (let i = Math.max(1, minDepth + 1); i < parts.length; i += 1) {
      if (this.matchSelf(parts.slice(0, i).join('/'), true)) return true;
    }
    return this.matchSelf(relPath, isDir);
  }
  matches(relPath: string): boolean {
    const parts = relPath.split('/');
    for (let i = 1; i < parts.length; i += 1) if (this.matchSelf(parts.slice(0, i).join('/'), true)) return true;
    return this.matchSelf(relPath, false);
  }
}

function parseIgnoreLines(text: string, baseRel: string, dialect: 'gitignore' | 'semgrepignore'): IgnoreRule[] {
  const rules: IgnoreRule[] = [];
  for (const line of text.split('\n')) {
    const rule = compileRule(line, baseRel, dialect);
    if (rule) rules.push(rule);
  }
  return rules;
}

function parseSemgrepIgnore(text: string, projectRoot: string, depth = 0): { rules: IgnoreRule[]; errors: string[] } {
  const rules: IgnoreRule[] = [];
  const errors: string[] = [];
  for (const raw of text.split('\n')) {
    const line = raw.replace(/\r$/, '');
    if (line.startsWith('\\:')) {
      const rule = compileRule(line.slice(1), '', 'semgrepignore');
      if (rule) rules.push(rule);
      continue;
    }
    if (line.startsWith(':')) {
      const match = /^:include\s+(.+?)\s*$/.exec(line);
      if (!match) { errors.push(`.semgrepignore: unsupported directive '${line.trim()}'; only :include <file> is allowed`); continue; }
      if (depth >= 10) { errors.push(`.semgrepignore: :include ${match[1]} nests more than 10 files deep`); continue; }
      try {
        const nested = parseSemgrepIgnore(readFileSync(resolve(projectRoot, match[1] ?? ''), 'utf8'), projectRoot, depth + 1);
        rules.push(...nested.rules);
        errors.push(...nested.errors);
      } catch (error) {
        errors.push(`.semgrepignore: :include ${match[1]} could not be read: ${error instanceof Error ? error.message : String(error)}`);
      }
      continue;
    }
    const rule = compileRule(line, '', 'semgrepignore');
    if (rule) rules.push(rule);
  }
  return { rules, errors };
}

function findGitRoot(startDir: string): string | null {
  for (let dir = startDir; ; dir = dirname(dir)) {
    if (existsSync(join(dir, '.git'))) return dir;
    if (dirname(dir) === dir) return null;
  }
}

function gitTrackedFiles(projectRoot: string): Set<string> {
  const tracked = new Set<string>();
  try {
    const result = spawnSync('git', ['-C', projectRoot, 'ls-files', '-z'], {
      encoding: 'utf8', timeout: 5000, maxBuffer: 32 * 1024 * 1024,
    });
    if (result.status !== 0 || typeof result.stdout !== 'string') return tracked;
    for (const entry of result.stdout.split('\0')) if (entry !== '') tracked.add(entry);
  } catch {
    // No git on PATH: the ignore file still applies, with no tracked-file exemption.
  }
  return tracked;
}

function toPosix(path: string): string {
  return path.split(sep).join('/');
}

export function selectTargets(targetInput: string, options: TargetSelectionOptions = {}): TargetSelection {
  let target = resolve(targetInput);
  const include = options.include ?? [];
  const exclude = options.exclude ?? [];
  let targetStat;
  try {
    targetStat = statSync(target);
  } catch {
    return { target, projectRoot: target, exists: false, explicitFile: false, files: [], relative: [], skipped: [], skippedReason: null };
  }
  const explicitFile = targetStat.isFile();
  const targetDir = explicitFile ? dirname(target) : target;
  let projectRoot: string;
  let novcs = false;
  if (options.projectRoot !== undefined && options.projectRoot !== null && options.projectRoot !== '') {
    let realRoot: string;
    let realTarget: string;
    try {
      realRoot = realpathSync(resolve(options.projectRoot));
      realTarget = realpathSync(target);
    } catch (error) {
      throw new TargetSelectionError(`--project-root ${options.projectRoot} could not be resolved: ${error instanceof Error ? error.message : String(error)}`);
    }
    if (!statSync(realRoot).isDirectory()) throw new TargetSelectionError(`--project-root ${options.projectRoot} is not a directory`);
    const prefix = realRoot.endsWith(sep) ? realRoot : `${realRoot}${sep}`;
    if (realTarget !== realRoot && !realTarget.startsWith(prefix)) {
      throw new TargetSelectionError(`--project-root ${options.projectRoot} is not a directory ancestor of the scan target ${targetInput}`);
    }
    // Walk the path the ancestor check validated: a symlink target outside the
    // project root would otherwise be matched under its unresolved name.
    target = realTarget;
    projectRoot = realRoot;
    novcs = true;
  } else {
    projectRoot = findGitRoot(targetDir) ?? targetDir;
  }
  const semgrepPath = join(projectRoot, '.semgrepignore');
  let semgrepRules: IgnoreRule[];
  if (existsSync(semgrepPath)) {
    const parsed = parseSemgrepIgnore(readFileSync(semgrepPath, 'utf8'), projectRoot);
    if (parsed.errors.length > 0) throw new TargetSelectionError(parsed.errors.join('; '));
    semgrepRules = parsed.rules;
  } else {
    semgrepRules = parseIgnoreLines(DEFAULT_SEMGREPIGNORE.join('\n'), '', 'semgrepignore');
  }
  const semgrepMatcher = new IgnoreMatcher(semgrepRules);
  const useGit = options.useGitIgnore !== false && !novcs && findGitRoot(targetDir) !== null;
  const gitMatcher = new IgnoreMatcher();
  let tracked = new Set<string>();
  const trackedDirs = new Set<string>();
  if (useGit) {
    // Every .gitignore from the project root down to the target applies, not
    // only the root's: a subdirectory target sits under its ancestors' rules.
    const chain: string[] = [];
    for (let dir = targetDir; ; dir = dirname(dir)) {
      chain.unshift(dir);
      if (dir === projectRoot || dir === dirname(dir)) break;
    }
    for (const dir of chain) {
      const file = join(dir, '.gitignore');
      if (existsSync(file)) gitMatcher.add(parseIgnoreLines(readFileSync(file, 'utf8'), toPosix(relative(projectRoot, dir)), 'gitignore'));
    }
    tracked = gitTrackedFiles(projectRoot);
    // git ls-files names files, not their directories: a tracked file inside an
    // ignored directory keeps that directory in the walk.
    for (const file of tracked) {
      for (let dir = dirname(file); dir !== '.' && dir !== '' && !trackedDirs.has(dir); dir = dirname(dir)) trackedDirs.add(dir);
    }
  }
  const excludeMatcher = new IgnoreMatcher(exclude.flatMap((pattern) => compileRule(pattern, '', 'gitignore') ?? []));
  const includeMatcher = new IgnoreMatcher(include.flatMap((pattern) => compileRule(pattern, '', 'gitignore') ?? []));
  const relToProject = (abs: string): string => toPosix(relative(projectRoot, abs));
  const relToTarget = (abs: string): string => toPosix(relative(target, abs));
  const targetRel = relToProject(target);
  const minDepth = targetRel === '' || targetRel === '.' ? 0 : targetRel.split('/').length;
  const evaluate = (abs: string, isDir: boolean): { selected: boolean; kind?: SkipKind; reason?: string } => {
    const relP = relToProject(abs);
    if (basename(abs) === '.git') return { selected: false, kind: 'git', reason: '.git is always excluded' };
    if (semgrepMatcher.ignored(relP, isDir, minDepth)) return { selected: false, kind: 'semgrepignore', reason: 'ignored by .semgrepignore' };
    if (useGit && !tracked.has(relP) && !trackedDirs.has(relP) && gitMatcher.ignored(relP, isDir, minDepth)) {
      return { selected: false, kind: 'gitignore', reason: 'ignored by .gitignore' };
    }
    if (excludeMatcher.ignored(relP, isDir, minDepth)) return { selected: false, kind: 'exclude', reason: 'excluded by --exclude' };
    if (isDir) return { selected: true };
    if (include.length > 0 && !includeMatcher.matches(relP)) return { selected: false, kind: 'include', reason: 'not matched by --include' };
    return { selected: true };
  };

  const files: string[] = [];
  const relativeFiles: string[] = [];
  const skipped: SkippedTarget[] = [];
  if (explicitFile) {
    const verdict = evaluate(target, false);
    if (verdict.selected) {
      files.push(target);
      relativeFiles.push(relToTarget(target));
    } else {
      skipped.push({ path: relToTarget(target), kind: verdict.kind ?? 'unreadable', reason: verdict.reason ?? 'skipped' });
    }
    return { target, projectRoot, exists: true, explicitFile: true, files, relative: relativeFiles, skipped, skippedReason: skipped[0]?.reason ?? null };
  }
  const walk = (dir: string): void => {
    if (useGit && dir !== projectRoot) {
      const nested = join(dir, '.gitignore');
      if (existsSync(nested)) gitMatcher.add(parseIgnoreLines(readFileSync(nested, 'utf8'), relToProject(dir), 'gitignore'));
    }
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch (error) {
      skipped.push({ path: relToTarget(dir) || '.', kind: 'unreadable', reason: `directory could not be read: ${error instanceof Error ? error.message : String(error)}` });
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const abs = join(dir, entry.name);
      if (entry.isSymbolicLink()) { skipped.push({ path: relToTarget(abs), kind: 'symlink', reason: 'symbolic link; not followed' }); continue; }
      if (entry.isDirectory()) {
        const verdict = evaluate(abs, true);
        if (!verdict.selected) { skipped.push({ path: `${relToTarget(abs)}/`, kind: verdict.kind ?? 'unreadable', reason: verdict.reason ?? 'skipped' }); continue; }
        walk(abs);
        continue;
      }
      if (!entry.isFile()) continue;
      const verdict = evaluate(abs, false);
      if (!verdict.selected) { skipped.push({ path: relToTarget(abs), kind: verdict.kind ?? 'unreadable', reason: verdict.reason ?? 'skipped' }); continue; }
      files.push(abs);
      relativeFiles.push(relToTarget(abs));
    }
  };
  walk(target);
  return { target, projectRoot, exists: true, explicitFile: false, files, relative: relativeFiles, skipped, skippedReason: null };
}

export function selectionSummary(selection: TargetSelection): string {
  const counts = new Map<SkipKind, number>();
  for (const entry of selection.skipped) counts.set(entry.kind, (counts.get(entry.kind) ?? 0) + 1);
  const parts = [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(([kind, count]) => `${count} ${kind}`);
  const selected = `${selection.files.length} file${selection.files.length === 1 ? '' : 's'} selected`;
  if (parts.length === 0) return `Targets: ${selected}.`;
  return `Targets: ${selected}, ${selection.skipped.length} skipped (${parts.join(', ')}).`;
}
