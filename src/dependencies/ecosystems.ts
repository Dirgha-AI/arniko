/**
 * Ecosystem identity: the four names, how they are spelled upstream, how a
 * package name is normalised before it is looked up, and what licence the
 * upstream records carry.
 *
 * The normalisation is the part that silently loses findings when it is wrong.
 * OSV stores PyPI names lowercased with separator runs collapsed and crates.io
 * names as the crate published them, so a lookup on the raw manifest string
 * misses. Names are normalised on both sides — at build time into the database
 * and at scan time in this table — so the two can never disagree.
 */

/** The ecosystems this matcher resolves against. */
export const ECOSYSTEMS = ['npm', 'PyPI', 'Go', 'crates.io'] as const;
export type Ecosystem = (typeof ECOSYSTEMS)[number];

export interface EcosystemSource {
  /** The directory name inside the upstream bucket. */
  osvDirectory: string;
  /** The `ecosystem` string OSV records use. */
  osvEcosystem: string;
  url: string;
  /** The licence the upstream feed publishes its records under. */
  licence: string;
  attribution: string;
  /** The comparator family that orders versions in this ecosystem. */
  versionFormat: 'semver' | 'pep440' | 'golang';
}

export const ECOSYSTEM_SOURCES: Record<Ecosystem, EcosystemSource> = {
  npm: {
    osvDirectory: 'npm',
    osvEcosystem: 'npm',
    url: 'https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip',
    licence: 'CC-BY-4.0',
    attribution: 'GitHub Advisory Database, <https://github.com/github/advisory-database>',
    versionFormat: 'semver',
  },
  PyPI: {
    osvDirectory: 'PyPI',
    osvEcosystem: 'PyPI',
    url: 'https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip',
    licence: 'CC-BY-4.0',
    attribution: 'PyPA Advisory Database, <https://github.com/pypa/advisory-database>',
    versionFormat: 'pep440',
  },
  Go: {
    osvDirectory: 'Go',
    osvEcosystem: 'Go',
    url: 'https://osv-vulnerabilities.storage.googleapis.com/Go/all.zip',
    licence: 'CC-BY-4.0',
    attribution: 'Go vulnerability database, <https://vuln.go.dev>',
    versionFormat: 'golang',
  },
  'crates.io': {
    osvDirectory: 'crates.io',
    osvEcosystem: 'crates.io',
    url: 'https://osv-vulnerabilities.storage.googleapis.com/crates.io/all.zip',
    licence: 'CC0-1.0',
    attribution: 'RustSec advisory database, <https://github.com/rustsec/advisory-db>',
    versionFormat: 'semver',
  },
};

/**
 * OSV ecosystems Arniko must never ingest, with the reason recorded so the
 * exclusion is checkable rather than implied. Chainguard's Wolfi feed is
 * CC-BY-NC-ND 4.0 plus a commercial-scanner licence: non-commercial and
 * no-derivatives, which a redistributable database is not.
 */
export const EXCLUDED_OSV_ECOSYSTEMS: Record<string, string> = {
  Wolfi: 'CC-BY-NC-ND-4.0 and the Chainguard licence for commercial scanners: no redistribution and no derivatives',
  Chainguard: 'CC-BY-NC-ND-4.0 and the Chainguard licence for commercial scanners: no redistribution and no derivatives',
};

/** True for the ecosystem strings this matcher resolves against. */
export function isEcosystem(value: string): value is Ecosystem {
  return (ECOSYSTEMS as readonly string[]).includes(value);
}

/**
 * A lookup key for a package name.
 *
 * OSV's own matcher carries the same rules (`osv-scalibr`
 * `vulnmatch/osvlocal/internal/vulns.NormalizeName`); they are restated here
 * rather than copied. npm and crates.io names are compared case-insensitively;
 * PyPI additionally treats `-`, `_` and `.` as the same separator and folds runs
 * of them, which is why `zope.interface` and `zope-interface` are one package.
 * Go module paths are case-sensitive and are left alone.
 */
export function normaliseName(ecosystem: Ecosystem, name: string): string {
  const trimmed = name.trim();
  switch (ecosystem) {
    case 'npm':
      return trimmed.toLowerCase();
    case 'crates.io':
      return trimmed.toLowerCase();
    case 'PyPI':
      return trimmed.toLowerCase().replace(/[-_.]+/g, '-');
    case 'Go':
      return trimmed;
  }
}

/** `pkg:<type>/<name>@<version>`, with the scope `@` of an npm package escaped. */
export function purlFor(ecosystem: Ecosystem, name: string, version: string): string {
  const type = ecosystem === 'crates.io' ? 'cargo' : ecosystem === 'PyPI' ? 'pypi' : ecosystem === 'Go' ? 'golang' : 'npm';
  const encoded = name.startsWith('@') ? `%40${name.slice(1)}` : name;
  return `pkg:${type}/${encoded}@${version}`;
}
