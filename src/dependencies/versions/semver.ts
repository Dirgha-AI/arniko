/**
 * SemVer 2.0 ordering, leniently parsed.
 *
 * Lenient because the version strings that reach a matcher are whatever the
 * registry and the advisory both wrote: `v1.2.3`, `1.2`, `1.2.3-rc.1+build`.
 * Strictness here is not rigour — it silently drops a package, and a dropped
 * package reads as a clean one.
 *
 * Build metadata is ignored for ordering, as the specification requires.
 */

export interface SemverValue {
  /** The original string, for a report to quote. */
  raw: string;
  major: number;
  minor: number;
  patch: number;
  prerelease: Array<string | number>;
}

const PATTERN =
  /^[vV=]?\s*(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/;

/** Parses a version string, or returns null when it is not one. */
export function parseSemver(raw: string): SemverValue | null {
  const match = PATTERN.exec(raw.trim());
  if (!match?.[1]) return null;
  const major = Number(match[1]);
  const minor = match[2] === undefined ? 0 : Number(match[2]);
  const patch = match[3] === undefined ? 0 : Number(match[3]);
  if (!Number.isSafeInteger(major) || !Number.isSafeInteger(minor) || !Number.isSafeInteger(patch)) {
    return null;
  }

  const prerelease: Array<string | number> = [];
  if (match[4]) {
    for (const identifier of match[4].split('.')) {
      if (identifier === '') return null;
      prerelease.push(/^\d+$/.test(identifier) ? Number(identifier) : identifier);
    }
  }
  return { raw, major, minor, patch, prerelease };
}

/** −1, 0 or 1. Both sides must already have parsed. */
export function compareParsedSemver(a: SemverValue, b: SemverValue): -1 | 0 | 1 {
  for (const key of ['major', 'minor', 'patch'] as const) {
    if (a[key] !== b[key]) return a[key] < b[key] ? -1 : 1;
  }
  if (a.prerelease.length === 0 && b.prerelease.length === 0) return 0;
  // A version with a prerelease is lower than the release of the same core.
  if (a.prerelease.length === 0) return 1;
  if (b.prerelease.length === 0) return -1;
  return comparePrerelease(a.prerelease, b.prerelease);
}

function comparePrerelease(a: Array<string | number>, b: Array<string | number>): -1 | 0 | 1 {
  const length = Math.min(a.length, b.length);
  for (let index = 0; index < length; index += 1) {
    const left = a[index] as string | number;
    const right = b[index] as string | number;
    const leftNumeric = typeof left === 'number';
    const rightNumeric = typeof right === 'number';
    if (leftNumeric && rightNumeric) {
      if (left !== right) return (left as number) < (right as number) ? -1 : 1;
      continue;
    }
    // Numeric identifiers always have lower precedence than alphanumeric ones.
    if (leftNumeric) return -1;
    if (rightNumeric) return 1;
    if (left !== right) return (left as string) < (right as string) ? -1 : 1;
  }
  if (a.length === b.length) return 0;
  return a.length < b.length ? -1 : 1;
}
