/**
 * Finding filters: the flags that narrow what a scan reports.
 *
 * One place decides whether a finding survives `--severity`, `--exclude-rule`,
 * `--include`, `--exclude` and `.arnikoignore`, so every surface — the table,
 * the contract document, the SARIF, the exit gate and autofix — sees the same
 * set. The engine is also handed the plain exclude patterns so it does not
 * spend time reading files nobody asked about; the post-filter is what makes
 * negation and the in-process scanners agree with it.
 */

import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { SEVERITIES, type Severity } from '../contract/types.js';
import { compileGlob, compileGlobs, matchesAny } from '../extensions/glob.js';

export const IGNORE_FILE = '.arnikoignore';

export interface IgnoreRule {
  /** The pattern as written, without a leading `!` or `/`. */
  pattern: string;
  negated: boolean;
  regex: RegExp;
}

export interface FindingFilterOptions {
  severity?: string | null;
  excludeRules?: readonly string[];
  include?: readonly string[];
  exclude?: readonly string[];
  ignore?: readonly IgnoreRule[];
}

export interface FilterableFinding {
  severity?: string | null;
  rule?: string | null;
  ruleId?: string | null;
  file?: string | null;
}

export interface FindingFilter {
  severity: Severity | null;
  excludeRules: string[];
  include: RegExp[];
  exclude: RegExp[];
  /** The exclude patterns as written, for the engine's own `--exclude`. */
  excludePatterns: string[];
  includePatterns: string[];
  ignore: IgnoreRule[];
}

const SEVERITY_ALIASES: Record<string, Severity> = {
  error: 'high',
  warning: 'medium',
  info: 'info',
};

const RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

/** The severity a threshold names, or a sentence naming the ones it accepts. */
export function severityThreshold(raw: string): Severity {
  const key = raw.trim().toLowerCase();
  if ((SEVERITIES as readonly string[]).includes(key)) return key as Severity;
  const alias = SEVERITY_ALIASES[key];
  if (alias) return alias;
  throw new Error(
    `--severity ${raw} is not a severity; use one of ${SEVERITIES.join(', ')} (or ERROR, WARNING, INFO)`
  );
}

/**
 * The rules in a `.arnikoignore` file.
 *
 * One pattern per line, `#` starts a comment, `!` re-includes a path an earlier
 * pattern excluded, a leading `/` anchors at the target root and a trailing `/`
 * matches a directory and everything under it. The glob dialect is the one the
 * checks already use (`src/extensions/glob.ts`).
 */
export function parseIgnoreFile(text: string): IgnoreRule[] {
  const rules: IgnoreRule[] = [];
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line === '' || line.startsWith('#')) continue;
    const negated = line.startsWith('!');
    let pattern = negated ? line.slice(1).trim() : line;
    if (pattern === '') continue;
    if (pattern.startsWith('/')) pattern = pattern.slice(1);
    if (pattern.endsWith('/')) pattern = `${pattern}**`;
    rules.push({ pattern, negated, regex: compileGlob(pattern) });
  }
  return rules;
}

/** The `.arnikoignore` rules at a target root, or none when the file is absent. */
export function loadIgnoreFile(target: string): IgnoreRule[] {
  const path = join(target, IGNORE_FILE);
  if (!existsSync(path)) return [];
  return parseIgnoreFile(readFileSync(path, 'utf8'));
}

export function compileFindingFilter(options: FindingFilterOptions = {}): FindingFilter {
  const exclude = [...(options.exclude ?? [])];
  const include = [...(options.include ?? [])];
  return {
    severity: options.severity ? severityThreshold(options.severity) : null,
    excludeRules: [...(options.excludeRules ?? [])],
    include: compileGlobs(include),
    exclude: compileGlobs(exclude),
    excludePatterns: exclude,
    includePatterns: include,
    ignore: [...(options.ignore ?? [])],
  };
}

/** Whether any filter is set, so a run with none pays nothing and says nothing. */
export function hasFilters(filter: FindingFilter): boolean {
  return (
    filter.severity !== null ||
    filter.excludeRules.length > 0 ||
    filter.include.length > 0 ||
    filter.exclude.length > 0 ||
    filter.ignore.length > 0
  );
}

function normaliseFile(file: string): string {
  return file.replace(/\\/g, '/').replace(/^\.\//, '');
}

function ignored(file: string, rules: readonly IgnoreRule[]): boolean {
  let result = false;
  for (const rule of rules) {
    if (rule.regex.test(file)) result = !rule.negated;
  }
  return result;
}

/** Whether one finding survives every filter that was set. */
export function findingPasses(finding: FilterableFinding, filter: FindingFilter): boolean {
  if (filter.severity !== null) {
    const severity = String(finding.severity ?? '').toLowerCase() as Severity;
    if (severity in RANK && RANK[severity] < RANK[filter.severity]) return false;
  }
  const rule = finding.ruleId ?? finding.rule ?? null;
  if (rule !== null && filter.excludeRules.some((id) => id === rule || rule.endsWith(`.${id}`))) return false;
  const file = typeof finding.file === 'string' && finding.file !== '' ? normaliseFile(finding.file) : null;
  if (file === null) return filter.include.length === 0;
  if (filter.include.length > 0 && !matchesAny(file, filter.include)) return false;
  if (matchesAny(file, filter.exclude)) return false;
  if (ignored(file, filter.ignore)) return false;
  return true;
}

export function filterFindings<T extends FilterableFinding>(
  findings: readonly T[],
  filter: FindingFilter
): { kept: T[]; removed: number } {
  const kept = findings.filter((finding) => findingPasses(finding, filter));
  return { kept, removed: findings.length - kept.length };
}

/**
 * The exclude patterns the engine can apply itself.
 *
 * A negated `.arnikoignore` rule cannot be expressed as an engine exclude, so
 * it is left to the post-filter; the plain rules and `--exclude` are passed on.
 */
export function engineExcludes(filter: FindingFilter): string[] {
  const patterns = [...filter.excludePatterns];
  for (const rule of filter.ignore) {
    if (!rule.negated) patterns.push(rule.pattern);
  }
  return patterns;
}

/** A one-line summary of what the filters removed, for the run's log. */
export function filterSummary(filter: FindingFilter, removed: number): string {
  const parts: string[] = [];
  if (filter.severity !== null) parts.push(`--severity ${filter.severity}`);
  if (filter.excludeRules.length > 0) parts.push(`--exclude-rule ${filter.excludeRules.join(', ')}`);
  if (filter.include.length > 0) parts.push(`--include ${filter.includePatterns.join(', ')}`);
  if (filter.exclude.length > 0) parts.push(`--exclude ${filter.excludePatterns.join(', ')}`);
  if (filter.ignore.length > 0) parts.push(IGNORE_FILE);
  return `Filtered ${removed} ${removed === 1 ? 'finding' : 'findings'} by ${parts.join(', ')}.`;
}
