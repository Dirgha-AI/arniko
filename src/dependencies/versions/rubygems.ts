/**
 * RubyGems version ordering (`Gem::Version`).
 *
 * A gem version is a sequence of numeric and alphabetic segments: `1.2.3.pre1`
 * is `[1, 2, 3, "pre", 1]`. Trailing zero segments are dropped, so `1.0` and
 * `1.0.0` are equal; a missing segment compares as `0`, and a string segment
 * sorts below a numeric one, which is what makes `1.0.rc1` a pre-release of
 * `1.0`. `1.0.a10` sorts above `1.0.a2` because the numeric segments compare as
 * numbers, not strings.
 */

export interface GemVersion {
  raw: string;
  segments: Array<number | string>;
}

const SEGMENT = /[0-9]+|[a-z]+/gi;

/** Parses a gem version, or returns null when it has no numeric segment. */
export function parseGemVersion(raw: string): GemVersion | null {
  const trimmed = raw.trim();
  if (trimmed === '' || !/^[0-9]+(?:\.[0-9a-z]+)*$/i.test(trimmed)) return null;
  const segments: Array<number | string> = [];
  for (const match of trimmed.matchAll(SEGMENT)) {
    const token = match[0];
    segments.push(/^\d+$/.test(token) ? Number(token) : token.toLowerCase());
  }
  if (segments.length === 0 || typeof segments[0] !== 'number') return null;
  return { raw, segments: canonical(segments) };
}

function canonical(segments: Array<number | string>): Array<number | string> {
  let end = segments.length;
  while (end > 0 && segments[end - 1] === 0) end -= 1;
  return segments.slice(0, end);
}

/** −1, 0 or 1. Both sides must already have parsed. */
export function compareParsedGemVersion(a: GemVersion, b: GemVersion): -1 | 0 | 1 {
  const length = Math.max(a.segments.length, b.segments.length);
  for (let index = 0; index < length; index += 1) {
    const left = a.segments[index] ?? 0;
    const right = b.segments[index] ?? 0;
    if (left === right) continue;
    const leftNumeric = typeof left === 'number';
    const rightNumeric = typeof right === 'number';
    if (leftNumeric && rightNumeric) return left < right ? -1 : 1;
    if (!leftNumeric && rightNumeric) return -1;
    if (leftNumeric && !rightNumeric) return 1;
    return (left as string) < (right as string) ? -1 : 1;
  }
  return 0;
}
