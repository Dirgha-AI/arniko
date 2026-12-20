/**
 * Release metadata: the few fields a consumer trusts before running a tarball.
 *
 * A release is malicious in cheap ways. The name is one character off the real
 * scope. The tarball is served from somewhere else. The hash changed after the
 * notes were written. Each of those is checked here against an expected
 * identity, and a fixture with all three must produce errors, not a log line
 * nobody reads.
 *
 * This is a check of the metadata a registry or a release page publishes. It
 * does not download the tarball; the hash comparison is against the digest the
 * expected identity carries.
 */

import { makeReport, type CheckFinding, type CheckReport } from './types.js';

export interface ExpectedRelease {
  name: string;
  version: string;
  /** Every URL the tarball may legitimately come from, as a prefix. */
  allowedTarballPrefixes: string[];
  repository: string;
  /** `sha512-...` or `sha256-...` the artifact must match, when known. */
  integrity?: string;
}

export const ARNIKO_RELEASE_NAME = '@dirgha/arniko';
export const ARNIKO_RELEASE_REPOSITORY = 'https://github.com/Dirgha-AI/arniko';
export const ARNIKO_TARBALL_PREFIXES = [
  'https://registry.npmjs.org/@dirgha/arniko/-/',
  'https://github.com/Dirgha-AI/arniko/releases/download/',
];

export function arnikoReleaseIdentity(version: string, integrity?: string): ExpectedRelease {
  return {
    name: ARNIKO_RELEASE_NAME,
    version,
    allowedTarballPrefixes: ARNIKO_TARBALL_PREFIXES,
    repository: ARNIKO_RELEASE_REPOSITORY,
    ...(integrity ? { integrity } : {}),
  };
}

interface ReleaseMetadata {
  name?: unknown;
  version?: unknown;
  repository?: unknown;
  dist?: { tarball?: unknown; integrity?: unknown; shasum?: unknown };
}

/** Characters that look like a Latin one in many fonts. */
const CONFUSABLES: Record<string, string> = {
  'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x',
  'і': 'i', 'ѕ': 's', 'ԁ': 'd', 'ӏ': 'l', 'ɡ': 'g',
  'α': 'a', 'ε': 'e', 'ο': 'o', 'ρ': 'p', 'ν': 'v', 'ι': 'i',
};

export function foldConfusables(value: string): string {
  return [...value.normalize('NFKC').toLowerCase()]
    .map((character) => CONFUSABLES[character] ?? character)
    .join('');
}

export function levenshtein(a: string, b: string): number {
  const previous = Array.from({ length: b.length + 1 }, (_, index) => index);
  for (let i = 1; i <= a.length; i += 1) {
    let diagonal = previous[0] ?? 0;
    previous[0] = i;
    for (let j = 1; j <= b.length; j += 1) {
      const above = previous[j] ?? 0;
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      previous[j] = Math.min(above + 1, (previous[j - 1] ?? 0) + 1, diagonal + cost);
      diagonal = above;
    }
  }
  return previous[b.length] ?? Math.max(a.length, b.length);
}

/** A different name that is close enough to be a typo or a look-alike. */
export function typosquatSuspected(actual: string, expected: string): boolean {
  if (actual === expected) return false;
  if (foldConfusables(actual) === foldConfusables(expected)) return true;
  const bare = (value: string) => value.toLowerCase().replace(/[^a-z0-9]/g, '');
  if (bare(actual) === bare(expected)) return true;
  const lower = actual.toLowerCase();
  const target = expected.toLowerCase();
  // A short suffix or prefix on the real name (`-js`, `-official`, `1`) is the
  // cheapest way to register a look-alike, and is never the published package.
  for (const [long, short] of [[lower, target], [target, lower]] as const) {
    if (long.startsWith(`${short}-`) || long.startsWith(`${short}.`) || long.endsWith(`-${short}`)) {
      if (long.length - short.length <= 10) return true;
    }
  }
  const distance = levenshtein(lower, target);
  return distance > 0 && distance <= 2;
}

function stringField(value: unknown): string | null {
  return typeof value === 'string' && value.trim() !== '' ? value.trim() : null;
}

export function checkReleaseMetadata(value: unknown, expected: ExpectedRelease): CheckReport {
  const findings: CheckFinding[] = [];
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return makeReport([{ rule: 'release/metadata-invalid', severity: 'error', message: 'release metadata is not a JSON object' }]);
  }
  const metadata = value as ReleaseMetadata;

  const name = stringField(metadata.name);
  if (name === null) {
    findings.push({ rule: 'release/name-missing', severity: 'error', message: `release metadata names no package; expected ${expected.name}` });
  } else if (name !== expected.name) {
    findings.push({ rule: 'release/name-mismatch', severity: 'error', message: `package is named ${JSON.stringify(name)}, expected ${expected.name}` });
    if (typosquatSuspected(name, expected.name)) {
      findings.push({
        rule: 'release/typosquat-suspected',
        severity: 'error',
        message: `${JSON.stringify(name)} is ${levenshtein(name.toLowerCase(), expected.name.toLowerCase())} edit(s) from ${expected.name} or folds to the same characters; treat it as a different package`,
      });
    }
  }

  const version = stringField(metadata.version);
  if (version === null) {
    findings.push({ rule: 'release/version-missing', severity: 'error', message: `release metadata has no version; expected ${expected.version}` });
  } else if (version !== expected.version) {
    findings.push({ rule: 'release/version-mismatch', severity: 'error', message: `release metadata says ${version}, expected ${expected.version}` });
  }

  const tarball = stringField(metadata.dist?.tarball);
  if (tarball === null) {
    findings.push({ rule: 'release/tarball-missing', severity: 'error', message: 'release metadata has no dist.tarball' });
  } else {
    let url: URL | null = null;
    try {
      url = new URL(tarball);
    } catch {
      url = null;
    }
    if (url === null || url.protocol !== 'https:') {
      findings.push({ rule: 'release/tarball-unexpected', severity: 'error', message: `${tarball} is not an https URL` });
    } else if (!expected.allowedTarballPrefixes.some((prefix) => tarball.startsWith(prefix))) {
      findings.push({
        rule: 'release/tarball-unexpected',
        severity: 'error',
        message: `the tarball is served from ${url.origin}${url.pathname}, which is not one of the published locations (${expected.allowedTarballPrefixes.join(', ')})`,
      });
    } else if (!tarball.includes(expected.version)) {
      findings.push({ rule: 'release/tarball-version-mismatch', severity: 'error', message: `${tarball} does not name version ${expected.version}` });
    }
  }

  const integrity = stringField(metadata.dist?.integrity);
  const shasum = stringField(metadata.dist?.shasum);
  if (expected.integrity) {
    const actual = integrity ?? (shasum ? `sha1-${shasum}` : null);
    if (actual === null) {
      findings.push({ rule: 'release/integrity-missing', severity: 'error', message: `release metadata carries no dist.integrity; expected ${expected.integrity}` });
    } else if (actual !== expected.integrity) {
      findings.push({ rule: 'release/integrity-mismatch', severity: 'error', message: `dist.integrity is ${actual}, expected ${expected.integrity}; the artifact changed` });
    }
  } else if (integrity === null && shasum === null) {
    findings.push({ rule: 'release/integrity-missing', severity: 'warning', message: 'release metadata carries no dist.integrity or dist.shasum' });
  }

  const repository = stringField(metadata.repository);
  const normalise = (url: string) => url.toLowerCase().replace(/^git\+/, '').replace(/\.git$/, '').replace(/\/$/, '');
  if (repository === null) {
    findings.push({ rule: 'release/repository-missing', severity: 'warning', message: `release metadata names no repository; expected ${expected.repository}` });
  } else if (normalise(repository) !== normalise(expected.repository)) {
    findings.push({ rule: 'release/repository-mismatch', severity: 'error', message: `release metadata points at ${repository}, expected ${expected.repository}` });
  }

  return makeReport(findings);
}
