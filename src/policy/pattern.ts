/**
 * The pattern dialect for non-path fields.
 *
 * A file path is matched with the repository's path glob (`src/extensions/glob.ts`),
 * because `/` is a separator there. A rule id, a scanner name or a title is not
 * a path: rule ids routinely contain slashes (`javascript.lang.security...`)
 * and a `*` in one should cross them. So these fields get a plain wildcard
 * match instead: `*` is any run of characters, `?` is one, and everything else
 * is literal.
 *
 * A pattern with no wildcard is an exact match, case-insensitive by default:
 * `HIGH` and `high` are the same severity and `Trivy` and `trivy` the same
 * scanner. Paths keep their case, because two files can differ only in case.
 */

const SPECIAL = /[.+^${}()|[\]\\]/g;

export interface PatternOptions {
  caseSensitive?: boolean;
}

/**
 * Compiles a wildcard pattern to a predicate.
 *
 * Throws on an empty pattern: a rule that matches everything by accident is
 * worse than a rule that fails to load.
 */
export function wildcardMatcher(pattern: string, options: PatternOptions = {}): (value: string) => boolean {
  const needle = pattern.trim();
  if (needle.length === 0) throw new Error('the pattern is empty');
  const caseSensitive = options.caseSensitive ?? false;

  if (!/[*?]/.test(needle)) {
    const wanted = caseSensitive ? needle : needle.toLowerCase();
    return (value) => (caseSensitive ? value : value.toLowerCase()) === wanted;
  }

  let out = '';
  for (const char of needle) {
    if (char === '*') out += '.*';
    else if (char === '?') out += '.';
    else out += char.replace(SPECIAL, '\\$&');
  }
  const expression = new RegExp(`^${out}$`, caseSensitive ? '' : 'i');
  return (value) => expression.test(value);
}
