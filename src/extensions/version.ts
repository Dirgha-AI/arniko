import { readFileSync } from 'node:fs';

import type { CheckIssue } from './types.js';

let installedVersion: string | null | undefined;

/** Undefined is the cache sentinel; null is a proven-unavailable version. */
function installedArnikoVersion(): string | null {
  if (installedVersion !== undefined) return installedVersion;
  try {
    const parsed: unknown = JSON.parse(readFileSync(new URL('../../package.json', import.meta.url), 'utf8'));
    installedVersion =
      parsed !== null && typeof parsed === 'object' && 'version' in parsed && typeof parsed.version === 'string'
        ? parsed.version
        : null;
  } catch {
    // An unreadable installed package is unknown, never a compatible version.
    installedVersion = null;
  }
  return installedVersion;
}

type VersionField = 'min-version' | 'max-version';

interface SemVer {
  core: [bigint, bigint, bigint];
  prerelease: readonly (bigint | string)[];
}

export interface CollectionVersionGate {
  'min-version'?: string | undefined;
  'max-version'?: string | undefined;
}

const SEM_VER =
  /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/;

/** Strict SemVer: no prefixes, whitespace, missing fields or ranges. */
function parseVersion(value: string): SemVer | null {
  const match = SEM_VER.exec(value);
  if (match === null || match[1] === undefined || match[2] === undefined || match[3] === undefined) return null;

  const identifiers = match[4]?.split('.') ?? [];
  const prerelease: (bigint | string)[] = [];
  for (const identifier of identifiers) {
    if (/^[0-9]+$/.test(identifier)) {
      // A numeric prerelease follows the same no-leading-zero rule as the core.
      if (identifier.length > 1 && identifier.startsWith('0')) return null;
      prerelease.push(BigInt(identifier));
    } else {
      prerelease.push(identifier);
    }
  }
  return {
    core: [BigInt(match[1]), BigInt(match[2]), BigInt(match[3])],
    prerelease,
  };
}

function compare(left: SemVer, right: SemVer): number {
  for (let index = 0; index < 3; index += 1) {
    if (left.core[index] !== right.core[index]) return left.core[index]! < right.core[index]! ? -1 : 1;
  }
  if (left.prerelease.length === 0 || right.prerelease.length === 0) {
    if (left.prerelease.length === right.prerelease.length) return 0;
    return left.prerelease.length === 0 ? 1 : -1;
  }
  for (let index = 0; index < Math.min(left.prerelease.length, right.prerelease.length); index += 1) {
    const a = left.prerelease[index]!;
    const b = right.prerelease[index]!;
    if (a === b) continue;
    if (typeof a === 'bigint' || typeof b === 'bigint') {
      if (typeof a !== typeof b) return typeof a === 'bigint' ? -1 : 1;
      return a < b ? -1 : 1;
    }
    return a < b ? -1 : 1;
  }
  if (left.prerelease.length === right.prerelease.length) return 0;
  return left.prerelease.length < right.prerelease.length ? -1 : 1;
}

function issue(source: string, path: VersionField, message: string): CheckIssue {
  return { source, path, message, severity: 'error' };
}

/**
 * A bounded collection either loads against this Arniko version or it does not
 * load at all. Parse/entry failures must be handled before calling this gate.
 */
export function collectionVersionIssue(
  collection: CollectionVersionGate,
  source: string,
  arnikoVersion?: string | null | undefined,
): CheckIssue | undefined {
  const fields = (['min-version', 'max-version'] as const).filter((field) => collection[field] !== undefined);
  if (fields.length === 0) return undefined;

  const runningVersion = arnikoVersion === undefined ? installedArnikoVersion() : arnikoVersion;
  const parsed: Partial<Record<VersionField, SemVer>> = {};
  for (const field of fields) {
    const raw = collection[field]!;
    const version = parseVersion(raw);
    if (version === null) return issue(source, field, `${field} must be strict SemVer; received ${JSON.stringify(raw)}.`);
    parsed[field] = version;
  }

  const minimum = parsed['min-version'];
  const maximum = parsed['max-version'];
  if (minimum !== undefined && maximum !== undefined && compare(minimum, maximum) > 0) {
    return issue(
      source,
      'max-version',
      `min-version ${collection['min-version']} is after max-version ${collection['max-version']}; the version interval is inverted.`,
    );
  }

  if (runningVersion === null || runningVersion.trim() === '') {
    return issue(
      source,
      fields[0]!,
      'This collection is unsupported: the running Arniko version is unknown, so its version bounds cannot be evaluated.',
    );
  }
  const current = parseVersion(runningVersion);
  if (current === null) {
    return issue(
      source,
      fields[0]!,
      `This collection is unsupported: the running Arniko version ${JSON.stringify(runningVersion)} is not strict SemVer.`,
    );
  }
  if (minimum !== undefined && compare(current, minimum) < 0) {
    return issue(
      source,
      'min-version',
      `This collection is unsupported by Arniko ${runningVersion}: it requires Arniko >= ${collection['min-version']}; the running version is below the minimum.`,
    );
  }
  if (maximum !== undefined && compare(current, maximum) > 0) {
    return issue(
      source,
      'max-version',
      `This collection is unsupported by Arniko ${runningVersion}: it requires Arniko <= ${collection['max-version']}; the running version is greater than the maximum.`,
    );
  }
  return undefined;
}
