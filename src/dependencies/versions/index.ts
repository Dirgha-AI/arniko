/**
 * Which version format orders a version, and what to do when one side does not
 * parse in it.
 *
 * The fallback is the point. An advisory range written as `0.3.7` is compared
 * against a package version written as `v0.3.0` in the same store, and a
 * comparator that only accepts one spelling of each silently answers "not
 * affected". `compareVersions` therefore tries the ecosystem's own format
 * first, then the other formats in a fixed order, and only reports a failure
 * when none of them can read both sides — with every attempt named.
 */

import { ECOSYSTEM_SOURCES, type Ecosystem } from '../ecosystems.js';
import { compareParsedComposerVersion, parseComposerVersion } from './composer.js';
import { compareParsedMaven, parseMaven } from './maven.js';
import { compareParsedPep440, parsePep440 } from './pep440.js';
import { compareParsedGemVersion, parseGemVersion } from './rubygems.js';
import { compareParsedSemver, parseSemver, type SemverValue } from './semver.js';

export type VersionFormat = 'semver' | 'pep440' | 'golang' | 'maven' | 'rubygems' | 'composer';

/** Both sides of a comparison could not be read by any format. */
export class VersionParseError extends Error {
  constructor(
    readonly ecosystem: Ecosystem,
    readonly left: string,
    readonly right: string,
    readonly attempts: string[],
  ) {
    super(
      `cannot compare "${left}" with "${right}" as ${ecosystem}: tried ${attempts.join(', ')}`,
    );
    this.name = 'VersionParseError';
  }
}

const FORMATS: readonly VersionFormat[] = ['semver', 'pep440', 'golang', 'maven', 'rubygems', 'composer'];

/** The format an ecosystem's own versions are written in. */
export function formatFor(ecosystem: Ecosystem): VersionFormat {
  return ECOSYSTEM_SOURCES[ecosystem].versionFormat;
}

/**
 * Go module versions are SemVer with a mandatory `v` and a handful of shapes
 * SemVer does not define (`+incompatible`, pseudo-versions that are ordinary
 * pre-releases). The lenient parser already reads all of them, so the format
 * exists to record which order applied rather than to add rules.
 */
function compareIn(format: VersionFormat, left: string, right: string): -1 | 0 | 1 | null {
  if (format === 'pep440') {
    const a = parsePep440(left);
    const b = parsePep440(right);
    if (!a || !b) return null;
    return compareParsedPep440(a, b);
  }
  if (format === 'maven') {
    const a = parseMaven(left);
    const b = parseMaven(right);
    if (!a || !b) return null;
    return compareParsedMaven(a, b);
  }
  if (format === 'rubygems') {
    const a = parseGemVersion(left);
    const b = parseGemVersion(right);
    if (!a || !b) return null;
    return compareParsedGemVersion(a, b);
  }
  if (format === 'composer') {
    const a = parseComposerVersion(left);
    const b = parseComposerVersion(right);
    if (!a || !b) return null;
    return compareParsedComposerVersion(a, b);
  }
  const a = parseSemver(left);
  const b = parseSemver(right);
  if (!a || !b) return null;
  return compareParsedSemver(a, b);
}

function parsesIn(format: VersionFormat, value: string): boolean {
  switch (format) {
    case 'pep440':
      return parsePep440(value) !== null;
    case 'maven':
      return parseMaven(value) !== null;
    case 'rubygems':
      return parseGemVersion(value) !== null;
    case 'composer':
      return parseComposerVersion(value) !== null;
    default:
      return parseSemver(value) !== null;
  }
}

/**
 * Orders two versions in an ecosystem, trying the ecosystem's format first and
 * the others after it. Throws `VersionParseError` when nothing reads both.
 */
export function compareVersions(ecosystem: Ecosystem, left: string, right: string): -1 | 0 | 1 {
  const preferred = formatFor(ecosystem);
  const order: VersionFormat[] = [preferred, ...FORMATS.filter((format) => format !== preferred)];
  for (const format of order) {
    const result = compareIn(format, left, right);
    if (result !== null) return result;
  }
  throw new VersionParseError(ecosystem, left, right, order);
}

/** True when two versions denote the same release in the ecosystem's order. */
export function versionsEqual(ecosystem: Ecosystem, left: string, right: string): boolean {
  try {
    return compareVersions(ecosystem, left, right) === 0;
  } catch {
    // Unreadable in every format: fall back to the only claim left, which is
    // that the strings are identical. A caller that needs more must treat this
    // as unresolved rather than as a decision.
    return left.trim() === right.trim();
  }
}

/** True when `value` can be ordered in at least one of the formats. */
export function isComparable(ecosystem: Ecosystem, value: string): boolean {
  const preferred = formatFor(ecosystem);
  const order: VersionFormat[] = [preferred, ...FORMATS.filter((format) => format !== preferred)];
  for (const format of order) {
    if (parsesIn(format, value)) return true;
  }
  return false;
}

export { compareParsedSemver, parseSemver, type SemverValue };
