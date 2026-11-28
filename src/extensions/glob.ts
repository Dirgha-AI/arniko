/**
 * The glob dialect a check uses to name its files.
 *
 * Deliberately small, because a check that silently matches nothing reads as a
 * check that found nothing:
 *
 * - `**` crosses directories, `*` and `?` stay inside one path segment.
 * - `{a,b}` is one alternation. `[abc]` is a character class.
 * - A pattern with no `/` matches a file name at any depth, so `*.tf` means
 *   `**\/*.tf`. A pattern with a `/` is anchored at the target.
 *
 * Patterns are matched against paths relative to the scan target, written with
 * forward slashes on every platform.
 */

const SPECIAL = /[.+^$()|\\]/g;

function classBody(body: string): string {
  const negated = body.startsWith('!');
  const inner = negated ? body.slice(1) : body;
  return `[${negated ? '^' : ''}${inner.replace(/\\/g, '\\\\')}]`;
}

function braceAlteration(body: string): string {
  return `(?:${body
    .split(',')
    .map((part) => part.replace(SPECIAL, '\\$&'))
    .join('|')})`;
}

/**
 * Compiles a glob to an anchored regular expression.
 *
 * Throws on an unclosed `{`, `[` or a trailing `\`: a pattern nobody can read
 * must fail at load with the pattern named, not match nothing at run time.
 */
export function compileGlob(pattern: string): RegExp {
  const needle = pattern.trim();
  if (needle.length === 0) throw new Error('the glob pattern is empty');
  const anchored = needle.includes('/') ? needle : `**/${needle}`;

  let out = '';
  for (let i = 0; i < anchored.length; i += 1) {
    const char = anchored[i];
    if (char === undefined) continue;
    if (char === '*') {
      if (anchored[i + 1] === '*') {
        // `**/` may match no directory at all, so `**/*.tf` matches `main.tf`.
        if (anchored[i + 2] === '/') {
          out += '(?:[^/]+/)*';
          i += 2;
        } else {
          out += '.*';
          i += 1;
        }
      } else {
        out += '[^/]*';
      }
      continue;
    }
    if (char === '?') {
      out += '[^/]';
      continue;
    }
    if (char === '{') {
      const end = anchored.indexOf('}', i);
      if (end < 0) throw new Error(`the glob pattern '${pattern}' has an unclosed '{'`);
      out += braceAlteration(anchored.slice(i + 1, end));
      i = end;
      continue;
    }
    if (char === '[') {
      const end = anchored.indexOf(']', i);
      if (end < 0) throw new Error(`the glob pattern '${pattern}' has an unclosed '['`);
      out += classBody(anchored.slice(i + 1, end));
      i = end;
      continue;
    }
    out += char === '/' ? '/' : char.replace(SPECIAL, '\\$&');
  }

  try {
    return new RegExp(`^${out}$`);
  } catch (error) {
    throw new Error(
      `the glob pattern '${pattern}' is not valid: ${error instanceof Error ? error.message : String(error)}`
    );
  }
}

/** Whether a relative path matches any of the patterns. An empty list matches nothing. */
export function matchesAny(relativePath: string, patterns: readonly RegExp[]): boolean {
  return patterns.some((pattern) => pattern.test(relativePath));
}

/** Compiles a list of patterns, naming the one that does not parse. */
export function compileGlobs(patterns: readonly string[]): RegExp[] {
  return patterns.map((pattern) => {
    try {
      return compileGlob(pattern);
    } catch (error) {
      throw new Error(`${error instanceof Error ? error.message : String(error)}`);
    }
  });
}
