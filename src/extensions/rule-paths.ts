/**
 * Path selection native to a rule collection rule.
 *
 * A leading slash anchors at the FileSet root; another pattern containing a
 * slash is root-relative too, while a slashless pattern matches at any depth.
 * As with the repository's native ignore globs, a pattern also matches through
 * a parent directory and the last matching pattern wins. `!` negates a match.
 * This is deliberately separate from check-document path matching.
 */

import { compileGlob } from './glob.js';
import type { DeclarativeCheck } from './types.js';

interface CompiledRulePath {
  regex: RegExp;
  rooted: boolean;
  directoryOnly: boolean;
  negated: boolean;
}

/** Compiles one collection path glob, including its ordered-negation marker. */
function compileRulePath(glob: string): CompiledRulePath {
  let pattern = glob.trim();
  const negated = pattern.startsWith('!');
  if (negated) pattern = pattern.slice(1);
  else if (pattern.startsWith('\\!')) pattern = pattern.slice(1);

  const directoryOnly = pattern.endsWith('/');
  if (directoryOnly) pattern = pattern.slice(0, -1);
  return {
    regex: compileGlob(pattern),
    rooted: pattern.startsWith('/'),
    directoryOnly,
    negated,
  };
}

/** Exported for load-time validation; matching reuses this exact compiler. */
export function validateRulePath(glob: string): void {
  compileRulePath(glob);
}

function matches(rule: CompiledRulePath, file: string): boolean {
  const parts = file.split('/');
  const last = parts.length - (rule.directoryOnly ? 1 : 0);
  for (let length = 1; length <= last; length += 1) {
    const relative = parts.slice(0, length).join('/');
    if (rule.regex.test(rule.rooted ? `/${relative}` : relative)) return true;
  }
  return false;
}

function decision(rules: readonly CompiledRulePath[], file: string): boolean {
  let matched = false;
  for (const rule of rules) {
    if (matches(rule, file)) matched = !rule.negated;
  }
  return matched;
}

/**
 * Narrows an existing FileSet listing. Language selection happens afterward,
 * so neither an include nor a negated exclude can admit another file or language.
 */
export function selectRulePaths(listing: string[], paths: DeclarativeCheck['paths']): string[] {
  if (!paths) return listing;
  const include = (paths.include ?? []).map(compileRulePath);
  const exclude = (paths.exclude ?? []).map(compileRulePath);
  return listing.filter((file) => {
    if (include.length > 0 && !decision(include, file)) return false;
    return exclude.length === 0 || !decision(exclude, file);
  });
}
