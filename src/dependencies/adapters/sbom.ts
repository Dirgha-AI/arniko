/**
 * The manifest readers that already exist for the SBOM, mapped onto the
 * dependency matcher's package references.
 *
 * Maven (`pom.xml`, `gradle.lockfile`), RubyGems (`Gemfile.lock`) and Packagist
 * (`composer.lock`) are parsed by `src/compliance/sbom/` for the bill of
 * materials. Reusing those readers keeps one parser per manifest format, so the
 * SBOM and the vulnerability scan can never disagree about which packages a
 * tree contains. This file only translates: package identity, scope, origin and
 * the unresolved declarations the SBOM already recorded.
 */

import type { ResolverResult, SbomPackage } from '../../compliance/sbom/types.js';
import { purlFor, type Ecosystem } from '../ecosystems.js';
import type { AdapterOutput, PackageRef, UnresolvedDependency, UnresolvedReason } from '../types.js';

export type SbomBackedEcosystem = 'Maven' | 'RubyGems' | 'Packagist';

/** The OSV package name for a package the SBOM reader produced. */
function osvName(ecosystem: SbomBackedEcosystem, pkg: SbomPackage): string {
  if (ecosystem !== 'Maven') return pkg.name;
  // The SBOM reader keeps Maven's groupId in the purl namespace and the
  // artifactId as the name; OSV spells the package `groupId:artifactId`.
  const prefix = 'pkg:maven/';
  if (pkg.purl.startsWith(prefix)) {
    const body = pkg.purl.slice(prefix.length);
    const at = body.lastIndexOf('@');
    const coordinates = at > 0 ? body.slice(0, at) : body;
    const slash = coordinates.indexOf('/');
    if (slash > 0) return `${coordinates.slice(0, slash)}:${coordinates.slice(slash + 1)}`;
  }
  return pkg.name;
}

function scopeOf(pkg: SbomPackage): PackageRef['scope'] {
  if (pkg.scope === 'excluded') return 'development';
  if (pkg.scope === 'optional') return 'optional';
  return 'runtime';
}

const UNRESOLVED_REASON: Record<string, UnresolvedReason> = {
  unpinned_version: 'missing_version',
  no_version: 'missing_version',
  unreadable_source: 'unreadable_lockfile',
  no_lockfile: 'no_manifest',
};

export function fromSbomResult(
  ecosystem: SbomBackedEcosystem,
  result: ResolverResult,
  emptyReason: string,
): AdapterOutput {
  const direct = new Set(result.direct ?? []);
  const packages: PackageRef[] = [];
  const seen = new Set<string>();

  for (const pkg of result.packages) {
    const name = osvName(ecosystem, pkg);
    const key = `${name}@${pkg.version}`;
    if (seen.has(key)) continue;
    seen.add(key);
    packages.push({
      ecosystem,
      name,
      version: pkg.version,
      purl: purlFor(ecosystem, name, pkg.version),
      scope: scopeOf(pkg),
      origin: { file: pkg.source, locator: pkg.foundBy },
      ...(direct.has(pkg.purl) ? { direct: true } : {}),
    });
  }

  const unresolved: UnresolvedDependency[] = [];
  for (const entry of result.unresolved) {
    const reason = UNRESOLVED_REASON[entry.reason];
    if (!reason) continue;
    unresolved.push({
      ecosystem,
      name: entry.name,
      declaration: entry.version ? `${entry.name}@${entry.version}` : entry.name,
      reason,
      detail: entry.detail,
      origin: { file: entry.source, locator: entry.name },
    });
  }
  for (const source of result.sources) {
    if (source.status !== 'unreadable') continue;
    unresolved.push({
      ecosystem,
      name: null,
      declaration: source.file,
      reason: 'unreadable_lockfile',
      detail: source.detail ?? `${source.file} could not be read`,
      origin: { file: source.file, locator: source.file },
    });
  }

  const files = result.sources.map((source) => source.file);
  return {
    packages,
    unresolved,
    report: {
      ecosystem,
      files,
      packages: packages.length,
      unresolved: unresolved.length,
      reason: files.length === 0 ? emptyReason : null,
    },
  };
}
