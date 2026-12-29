/**
 * Which files a scan reads, and why the rest were skipped: `.semgrepignore` (or the default
 * template), `.gitignore` unless `--no-git-ignore`, repeatable `--exclude` and `--include`
 * patterns and `--project-root`. `.git` is always excluded; patterns follow gitignore syntax.
 */

import { spawnSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { basename, dirname, extname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { isSourceFile } from '../graph/languages.js';

export const DEFAULT_SEMGREPIGNORE: readonly string[] = [
  '.git', '.svn', '.hg', '_darcs', 'CVS', 'build/', 'vendor/', 'dist/', '*.min.js', '.env/', '.tox/',
  'node_modules/', '.npm/', '.yarn/', '.venv/', '_opam/', '_build/', '_cargo/',
  'test/', 'tests/', 'testsuite/', '*_test.go',
];

export class TargetSelectionError extends Error {}

/** `--max-target-bytes` default: files larger than 1,000,000 bytes are skipped. */
export const DEFAULT_MAX_TARGET_BYTES = 1_000_000;

export type SkipKind =
  | 'git'
  | 'semgrepignore'
  | 'gitignore'
  | 'exclude'
  | 'include'
  | 'symlink'
  | 'unreadable'
  | 'size'
  | 'unknown-extension';

/**
 * Extensions a native scanner or the engine reads, beside the source
 * extensions the graph models. A file with an extension outside this set is
 * `unknown-extension` when it is named directly on the command line: the
 * operator has to say `--scan-unknown-extensions` or name the language with
 * `--lang` before it is read. Files found by walking a directory are not
 * filtered by extension.
 */
const CONFIG_EXTENSIONS = new Set([
  '.yaml', '.yml', '.json', '.jsonc', '.toml', '.ini', '.cfg', '.conf', '.properties',
  '.xml', '.gradle', '.tf', '.tfvars', '.hcl', '.template', '.sql', '.sh', '.bash', '.zsh',
  '.ps1', '.bat', '.cmd', '.md', '.txt', '.lock', '.csv', '.html', '.htm', '.css', '.scss',
  '.vue', '.svelte', '.proto', '.graphql', '.gql', '.ipynb', '.dockerfile', '.mk', '.cmake',
  '.env', '.pem', '.key', '.crt', '.cer', '.p12', '.pfx', '.jks', '.keystore', '.asc', '.gpg',
  '.pub', '.snap', '.log', '.rst', '.adoc', '.tex',
]);

const KNOWN_NAMES = new Set([
  'Dockerfile', 'Containerfile', 'Makefile', 'GNUmakefile', 'Jenkinsfile', 'Procfile',
  'Gemfile', 'Rakefile', 'Vagrantfile', 'Tiltfile', 'Justfile', 'BUILD', 'WORKSPACE',
  'Brewfile', 'Podfile', 'Fastfile', 'Appfile', 'Deliverfile', 'Snapfile', 'Cartfile',
  'CMakeLists.txt', 'LICENSE', 'NOTICE', 'README', 'CHANGELOG',
]);

/** True when the file's extension (or name) is one a scanner reads. */
export function isKnownTargetFile(file: string): boolean {
  const base = basename(file);
  if (base.startsWith('.')) return true;
  const ext = extname(file).toLowerCase();
  if (ext === '') return KNOWN_NAMES.has(base);
  if (isSourceFile(file)) return true;
  return CONFIG_EXTENSIONS.has(ext);
}

/** Language names `--lang` accepts, mapped to the name the engine adapter takes. */
export const LANG_ALIASES: Readonly<Record<string, string>> = {
  py: 'python', python: 'python',
  js: 'javascript', javascript: 'javascript',
  ts: 'typescript', typescript: 'typescript',
  java: 'java',
  go: 'go',
  rb: 'ruby', ruby: 'ruby',
  php: 'php',
  c: 'c',
  cpp: 'cpp', 'c++': 'cpp',
  cs: 'csharp', csharp: 'csharp',
  kt: 'kotlin', kotlin: 'kotlin',
  scala: 'scala',
  swift: 'swift',
  rs: 'rust', rust: 'rust',
  jsonnet: 'jsonnet', libsonnet: 'jsonnet',
};

/** The canonical language name, or null when `--lang` named one this build does not know. */
export function normalizeLang(raw: string): string | null {
  return LANG_ALIASES[raw.trim().toLowerCase()] ?? null;
}

/** Parses `--max-target-bytes`: bytes, or a number with KB, MB or GB (decimal). */
export function parseMaxTargetBytes(raw: string): { value: number } | { error: string } {
  const match = /^\s*(-?\d+(?:\.\d+)?)\s*(b|kb|mb|gb)?\s*$/i.exec(raw);
  if (!match) {
    return { error: `--max-target-bytes needs a byte count such as 1500000 or 1.5MB, got '${raw}'` };
  }
  const amount = Number.parseFloat(match[1] ?? '');
  const unit = (match[2] ?? 'b').toLowerCase();
  const multiplier = unit === 'gb' ? 1_000_000_000 : unit === 'mb' ? 1_000_000 : unit === 'kb' ? 1_000 : 1;
  const value = Math.round(amount * multiplier);
  if (!Number.isFinite(value)) {
    return { error: `--max-target-bytes value '${raw}' is not a finite size` };
  }
  return { value };
}

export interface SkippedTarget { path: string; kind: SkipKind; reason: string }

export interface TargetSelectionOptions {
  include?: readonly string[]; exclude?: readonly string[]; useGitIgnore?: boolean; projectRoot?: string | null;
  /** `--max-target-bytes`: files larger than this are skipped; zero or negative disables. */
  maxTargetBytes?: number;
  /** `--scan-unknown-extensions`: explicit files with an unknown extension are selected. */
  scanUnknownExtensions?: boolean;
  /** `--lang`: the language of explicit files with an unknown extension. */
  lang?: string | null;
}

export interface TargetSelection {
  target: string; projectRoot: string; exists: boolean; explicitFile: boolean;
  files: string[]; relative: string[]; skipped: SkippedTarget[]; skippedReason: string | null;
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

function compileRule(rawLine: string, baseRel: string, source: string): IgnoreRule | null {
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
  let regex: RegExp;
  try {
    regex = anchored ? new RegExp(`^${basePrefix}${body}$`) : new RegExp(`^${basePrefix}(?:.*/)?${body}$`);
  } catch (error) {
    const detail = (error instanceof Error ? error.message : String(error)).replace(/^Invalid regular expression:.*?:\s*/, '');
    throw new TargetSelectionError(`${source}: the pattern '${line}' does not compile (${detail})`);
  }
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
    for (let i = Math.max(1, minDepth + 1); i < parts.length; i += 1) if (this.matchSelf(parts.slice(0, i).join('/'), true)) return true;
    return this.matchSelf(relPath, isDir);
  }
  matches(relPath: string): boolean {
    const parts = relPath.split('/');
    for (let i = 1; i < parts.length; i += 1) if (this.matchSelf(parts.slice(0, i).join('/'), true)) return true;
    return this.matchSelf(relPath, false);
  }
}

function parseIgnoreLines(text: string, baseRel: string, source: string): IgnoreRule[] {
  return text
    .split('\n')
    .map((line, index) => compileRule(line, baseRel, `${source}:${index + 1}`))
    .filter((rule): rule is IgnoreRule => rule !== null);
}

function readIgnoreFile(path: string, label: string): string {
  try {
    if (!statSync(path).isFile()) throw new Error('not a regular file');
    return readFileSync(path, 'utf8');
  } catch (error) {
    throw new TargetSelectionError(`${label} could not be read: ${error instanceof Error ? error.message : String(error)}`);
  }
}

function parseSemgrepIgnore(
  text: string,
  projectRoot: string,
  depth = 0,
  baseDir = projectRoot,
  source = '.semgrepignore'
): { rules: IgnoreRule[]; errors: string[] } {
  const rules: IgnoreRule[] = [];
  const errors: string[] = [];
  const realRoot = realpathSync(projectRoot);
  text.split('\n').forEach((raw, index) => {
    const line = raw.replace(/\r$/, '');
    const where = `${source}:${index + 1}`;
    if (line.startsWith('\\:')) {
      const rule = compileRule(line.slice(1), '', where);
      if (rule) rules.push(rule);
      return;
    }
    if (line.startsWith(':')) {
      const match = /^:include\s+(.+?)\s*$/.exec(line);
      if (!match) { errors.push(`${where}: unsupported directive '${line.trim()}'; only :include <file> is allowed`); return; }
      if (depth >= 10) { errors.push(`${where}: :include ${match[1]} nests more than 10 files deep`); return; }
      const requested = match[1] ?? '';
      const included = resolve(baseDir, requested);
      const relToRoot = relative(projectRoot, included);
      if (relToRoot.startsWith('..') || isAbsolute(relToRoot)) {
        errors.push(`${where}: :include ${requested} resolves outside the project root ${projectRoot}`);
        return;
      }
      let realIncluded: string;
      try {
        realIncluded = realpathSync(included);
      } catch (error) {
        errors.push(`${where}: :include ${requested} could not be read: ${error instanceof Error ? error.message : String(error)}`);
        return;
      }
      const realRel = relative(realRoot, realIncluded);
      if (realRel.startsWith('..') || isAbsolute(realRel)) {
        errors.push(`${where}: :include ${requested} resolves outside the project root ${projectRoot}`);
        return;
      }
      if (!statSync(realIncluded).isFile()) {
        errors.push(`${where}: :include ${requested} is not a regular file`);
        return;
      }
      let nestedText: string;
      try {
        nestedText = readFileSync(realIncluded, 'utf8');
      } catch (error) {
        errors.push(`${where}: :include ${requested} could not be read: ${error instanceof Error ? error.message : String(error)}`);
        return;
      }
      const display = toPosix(relative(projectRoot, realIncluded)) || requested;
      const nested = parseSemgrepIgnore(nestedText, projectRoot, depth + 1, dirname(realIncluded), display);
      rules.push(...nested.rules);
      errors.push(...nested.errors);
      return;
    }
    const rule = compileRule(line, '', where);
    if (rule) rules.push(rule);
  });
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
    const result = spawnSync('git', ['-C', projectRoot, 'ls-files', '-z'], { encoding: 'utf8', timeout: 5000, maxBuffer: 32 * 1024 * 1024 });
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
  const maxTargetBytes = options.maxTargetBytes ?? DEFAULT_MAX_TARGET_BYTES;
  const scanUnknownExtensions = options.scanUnknownExtensions === true;
  const lang = options.lang ?? null;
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
    // Walk the path the ancestor check validated: a symlink target outside the project root
    // would otherwise be matched under its unresolved name.
    target = realTarget;
    projectRoot = realRoot;
    novcs = true;
  } else {
    projectRoot = findGitRoot(targetDir) ?? targetDir;
  }
  const semgrepPath = join(projectRoot, '.semgrepignore');
  let semgrepRules: IgnoreRule[];
  if (existsSync(semgrepPath)) {
    const parsed = parseSemgrepIgnore(readIgnoreFile(semgrepPath, '.semgrepignore'), projectRoot);
    if (parsed.errors.length > 0) throw new TargetSelectionError(parsed.errors.join('; '));
    semgrepRules = parsed.rules;
  } else {
    semgrepRules = parseIgnoreLines(DEFAULT_SEMGREPIGNORE.join('\n'), '', 'default .semgrepignore template');
  }
  const semgrepMatcher = new IgnoreMatcher(semgrepRules);
  const useGit = options.useGitIgnore !== false && !novcs && findGitRoot(targetDir) !== null;
  const gitMatcher = new IgnoreMatcher();
  let tracked = new Set<string>();
  const trackedDirs = new Set<string>();
  if (useGit) {
    // Every .gitignore from the project root down to the target applies, not only the root's.
    const chain: string[] = [];
    for (let dir = targetDir; ; dir = dirname(dir)) {
      chain.unshift(dir);
      if (dir === projectRoot || dir === dirname(dir)) break;
    }
    for (const dir of chain) {
      const file = join(dir, '.gitignore');
      if (existsSync(file)) {
        const label = toPosix(relative(projectRoot, file));
        gitMatcher.add(parseIgnoreLines(readIgnoreFile(file, label), toPosix(relative(projectRoot, dir)), label));
      }
    }
    tracked = gitTrackedFiles(projectRoot);
    // git ls-files names files, not their directories: a tracked file inside an ignored
    // directory keeps that directory in the walk.
    for (const file of tracked) {
      for (let dir = dirname(file); dir !== '.' && dir !== '' && !trackedDirs.has(dir); dir = dirname(dir)) trackedDirs.add(dir);
    }
  }
  const excludeMatcher = new IgnoreMatcher(exclude.flatMap((pattern) => compileRule(pattern, '', '--exclude') ?? []));
  const includeMatcher = new IgnoreMatcher(include.flatMap((pattern) => compileRule(pattern, '', '--include') ?? []));
  const relToProject = (abs: string): string => toPosix(relative(projectRoot, abs));
  const relToTarget = (abs: string): string => toPosix(relative(target, abs));
  const targetRel = relToProject(target);
  const minDepth = targetRel === '' || targetRel === '.' ? 0 : targetRel.split('/').length;
  const evaluate = (abs: string, isDir: boolean): { selected: boolean; kind?: SkipKind; reason?: string } => {
    const relP = relToProject(abs);
    if (basename(abs) === '.git') return { selected: false, kind: 'git', reason: '.git is always excluded' };
    if (semgrepMatcher.ignored(relP, isDir, minDepth)) return { selected: false, kind: 'semgrepignore', reason: 'ignored by .semgrepignore' };
    if (useGit && !tracked.has(relP) && !trackedDirs.has(relP) && gitMatcher.ignored(relP, isDir, minDepth)) return { selected: false, kind: 'gitignore', reason: 'ignored by .gitignore' };
    if (excludeMatcher.ignored(relP, isDir, minDepth)) return { selected: false, kind: 'exclude', reason: 'excluded by --exclude' };
    if (isDir) return { selected: true };
    if (include.length > 0 && !includeMatcher.matches(relP)) return { selected: false, kind: 'include', reason: 'not matched by --include' };
    if (maxTargetBytes > 0) {
      let size = 0;
      try {
        size = statSync(abs).size;
      } catch {
        // A file that cannot be stat'ed is left for the scanner to report.
      }
      if (size > maxTargetBytes) return { selected: false, kind: 'size', reason: `larger than --max-target-bytes (${maxTargetBytes} bytes)` };
    }
    if (explicitFile && !scanUnknownExtensions && lang === null && !isKnownTargetFile(abs)) {
      return { selected: false, kind: 'unknown-extension', reason: 'unknown extension; pass --scan-unknown-extensions or --lang to scan it' };
    }
    return { selected: true };
  };

  const files: string[] = [];
  const relativeFiles: string[] = [];
  const skipped: SkippedTarget[] = [];
  if (explicitFile) {
    const verdict = evaluate(target, false);
    if (verdict.selected) { files.push(target); relativeFiles.push(relToTarget(target)); }
    else skipped.push({ path: relToTarget(target), kind: verdict.kind ?? 'unreadable', reason: verdict.reason ?? 'skipped' });
    return { target, projectRoot, exists: true, explicitFile: true, files, relative: relativeFiles, skipped, skippedReason: skipped[0]?.reason ?? null };
  }
  const walk = (dir: string): void => {
    if (useGit && dir !== projectRoot && dir !== targetDir) {
      const nested = join(dir, '.gitignore');
      if (existsSync(nested)) {
        const label = toPosix(relative(projectRoot, nested));
        gitMatcher.add(parseIgnoreLines(readIgnoreFile(nested, label), relToProject(dir), label));
      }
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
