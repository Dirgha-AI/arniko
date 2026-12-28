/**
 * Composer (Packagist) version ordering.
 *
 * Composer normalises a version to four numeric parts plus a stability suffix:
 * `v1.2.3` and `1.2.3.0` are the same release, `1.0.0-beta1` sorts below
 * `1.0.0`, `1.0.0-RC1` below `1.0.0` and above `beta`, and `1.0.0-p1` above
 * the release. `dev` sorts below every pre-release. A branch alias such as
 * `dev-main` or `1.x-dev` names a moving branch, not a release, and is refused
 * rather than guessed at.
 */

export interface ComposerVersion {
  raw: string;
  release: number[];
  /** Stability rank: dev 0, alpha 1, beta 2, rc 3, stable 4, patch 5. */
  stability: number;
  /** The stability suffix's numbers, e.g. `[7, 1]` for `beta.7.1`; `[0]` when absent. */
  stabilityNumbers: number[];
}

const STABILITY: Record<string, number> = {
  dev: 0,
  alpha: 1,
  a: 1,
  beta: 2,
  b: 2,
  rc: 3,
  stable: 4,
  patch: 5,
  pl: 5,
  p: 5,
};

const PATTERN =
  /^v?(\d+(?:\.\d+)*)(?:[._-]?(dev|alpha|a|beta|b|rc|stable|patch|pl|p)((?:[._-]?\d+)*))?(?:[._-]?(dev))?$/i;

/** Parses a Composer version, or returns null for a branch alias or non-version. */
export function parseComposerVersion(raw: string): ComposerVersion | null {
  const trimmed = raw.trim();
  if (trimmed === '') return null;
  const match = PATTERN.exec(trimmed);
  if (!match?.[1]) return null;
  const release = match[1].split('.').map(Number);
  if (release.some((part) => !Number.isSafeInteger(part))) return null;
  const label = (match[2] ?? match[4] ?? 'stable').toLowerCase();
  const stability = STABILITY[label];
  if (stability === undefined) return null;
  const stabilityNumbers = (match[3] ?? '')
    .split(/[._-]/)
    .filter((part) => part !== '')
    .map(Number);
  if (stabilityNumbers.some((part) => !Number.isSafeInteger(part))) return null;
  if (stabilityNumbers.length === 0) stabilityNumbers.push(0);
  return { raw, release, stability, stabilityNumbers };
}

/** −1, 0 or 1. Both sides must already have parsed. */
export function compareParsedComposerVersion(a: ComposerVersion, b: ComposerVersion): -1 | 0 | 1 {
  const length = Math.max(a.release.length, b.release.length);
  for (let index = 0; index < length; index += 1) {
    const left = a.release[index] ?? 0;
    const right = b.release[index] ?? 0;
    if (left !== right) return left < right ? -1 : 1;
  }
  if (a.stability !== b.stability) return a.stability < b.stability ? -1 : 1;
  const parts = Math.max(a.stabilityNumbers.length, b.stabilityNumbers.length);
  for (let index = 0; index < parts; index += 1) {
    const left = a.stabilityNumbers[index] ?? 0;
    const right = b.stabilityNumbers[index] ?? 0;
    if (left !== right) return left < right ? -1 : 1;
  }
  return 0;
}
