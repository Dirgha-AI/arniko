/**
 * The SBOM inventory, across every ecosystem the tree has a manifest for.
 *
 * This is the dispatcher: it lists the files at the root, hands each ecosystem
 * the ones it reads, and merges the answers. Nothing is guessed at this layer.
 * A resolver that could not read its file returns a source with `unreadable`
 * and the parser's own message, and a dependency the manifest states but does
 * not pin returns an `UnresolvedPackage` with the constraint quoted.
 *
 * The same tree always produces the same inventory: packages are sorted by purl,
 * edges are sorted, and no field depends on the clock. The document's timestamp
 * is the only clock-dependent value and the emitter takes it as an argument.
 */

import { readdir } from 'node:fs/promises';
import { basename, join } from 'node:path';
import { resolveCargo } from './cargo.js';
import { inventoryCoverage } from './coverage.js';
import { resolveGolang } from './golang.js';
import { resolveJava } from './java.js';
import { resolveNpm } from './npm.js';
import { resolveComposer, resolveGem, resolveNuget } from './others.js';
import { resolvePython } from './python.js';
import type { Ecosystem, ResolverResult, SbomInventory, SbomPackage, UnresolvedPackage } from './types.js';

export * from './types.js';
export { inventoryCoverage } from './coverage.js';
export { CYCLONEDX_SPEC_VERSION, renderCycloneDx } from './emit-cyclonedx.js';
export { renderSpdx } from './emit-spdx.js';
export {
  detectSbomFormat,
  ingestSbom,
  parseCycloneDx,
  parseSpdx,
  type IngestedSbom,
  type SbomFormat,
} from './ingest.js';
export {
  formatIssues,
  validateCycloneDxDocument,
  validateSpdxDocument,
  type ValidationIssue,
} from './validate.js';

export interface BuildOptions {
  /** Directory holding the manifests. */
  root: string;
  /** The document's timestamp. Passed in so the same tree can produce one byte-for-byte. */
  timestamp?: Date;
  /** The generator's own version, recorded in `metadata.tools`. */
  toolVersion?: string;
}

/** Ecosystem names to the manifest that makes an SBOM possible without a lockfile. */
const MANIFESTS_WITHOUT_LOCK: Array<{ manifest: string; lockfile: string; ecosystem: Ecosystem }> = [
  { manifest: 'package.json', lockfile: 'a package lockfile (pnpm-lock.yaml, package-lock.json or yarn.lock)', ecosystem: 'npm' },
  { manifest: 'pyproject.toml', lockfile: 'poetry.lock or requirements.txt with pinned versions', ecosystem: 'pypi' },
  { manifest: 'Cargo.toml', lockfile: 'Cargo.lock', ecosystem: 'cargo' },
  { manifest: 'Gemfile', lockfile: 'Gemfile.lock', ecosystem: 'gem' },
  { manifest: 'composer.json', lockfile: 'composer.lock', ecosystem: 'composer' },
  { manifest: 'pom.xml', lockfile: 'nothing — a pom states its own direct dependencies', ecosystem: 'maven' },
];

export async function buildInventory(options: BuildOptions): Promise<SbomInventory> {
  const root = options.root;
  const present = await listRoot(root);

  const results: ResolverResult[] = [];
  results.push(await resolveNpm({ root, present, timestamp: options.timestamp, toolVersion: options.toolVersion }));
  results.push(await resolvePython({ root, present }));
  results.push(await resolveGolang({ root, present }));
  results.push(await resolveJava({ root, present }));
  results.push(await resolveCargo(root, present));
  results.push(await resolveGem(root, present));
  results.push(await resolveComposer(root, present));
  results.push(await resolveNuget(root, present));

  const packages = mergePackages(results.flatMap((result) => result.packages));
  const unresolved = dedupeUnresolved(results.flatMap((result) => result.unresolved));
  const sources = results.flatMap((result) => result.sources).sort((a, b) => a.file.localeCompare(b.file));
  const warnings = [...new Set(results.flatMap((result) => result.warnings ?? []))];

  for (const entry of MANIFESTS_WITHOUT_LOCK) {
    if (!present.has(entry.manifest) || sources.some((source) => source.file === entry.manifest)) continue;
    const covered = results.some((result) => result.sources.some((source) => source.ecosystem === entry.ecosystem));
    if (covered) continue;
    warnings.push(`${entry.manifest} is present but no lockfile beside it is: ${entry.lockfile}. Versions the tree does not state are listed as unresolved rather than guessed.`);
  }

  const ecosystemsWithLicences = new Set(packages.filter((pkg) => pkg.licences.length > 0).map((pkg) => pkg.ecosystem));
  const withoutLicences = [...new Set(packages.map((pkg) => pkg.ecosystem))].filter((ecosystem) => !ecosystemsWithLicences.has(ecosystem));
  if (withoutLicences.length > 0) {
    warnings.push(
      `no licence is recorded for ${withoutLicences.join(', ')} packages: those manifests do not state one and the tree holds no installed copy to read it from`,
    );
  }

  const direct = [...new Set(results.flatMap((result) => result.direct ?? []))].sort();
  const namedRoot = results.find((result) => result.root)?.root;
  const rootComponent = namedRoot ?? {
    name: basename(root) || 'sbom',
    version: 'unknown',
  };
  if (!namedRoot) {
    warnings.push('the tree names no single package, so the root component is the directory name at version unknown');
  }

  return {
    root: rootComponent,
    direct,
    packages,
    unresolved,
    sources,
    warnings,
    coverage: inventoryCoverage({ sources, packages, unresolved }),
  };
}

async function listRoot(root: string): Promise<Set<string>> {
  const entries = await readdir(root, { withFileTypes: true });
  return new Set(entries.filter((entry) => entry.isFile()).map((entry) => entry.name));
}

/**
 * One entry per purl.
 *
 * Two resolvers can reach the same package — a Gradle lockfile and a pom, or a
 * workspace's own manifest and its root — and the union of their edges is the
 * honest answer. The first entry's hashes and licence win, because the first
 * resolver asked was the more specific one.
 */
function mergePackages(packages: SbomPackage[]): SbomPackage[] {
  const byPurl = new Map<string, SbomPackage>();
  for (const pkg of packages) {
    const existing = byPurl.get(pkg.purl);
    if (!existing) {
      byPurl.set(pkg.purl, pkg);
      continue;
    }
    existing.dependsOn = [...new Set([...existing.dependsOn, ...pkg.dependsOn])].sort();
    if (existing.hashes.length === 0) existing.hashes = pkg.hashes;
    if (existing.licences.length === 0) existing.licences = pkg.licences;
  }
  return [...byPurl.values()].sort((a, b) => a.purl.localeCompare(b.purl));
}

function dedupeUnresolved(entries: UnresolvedPackage[]): UnresolvedPackage[] {
  const seen = new Set<string>();
  const out: UnresolvedPackage[] = [];
  for (const entry of entries) {
    const key = `${entry.ecosystem}:${entry.name}:${entry.version ?? ''}:${entry.reason}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(entry);
  }
  return out.sort((a, b) => `${a.ecosystem}:${a.name}`.localeCompare(`${b.ecosystem}:${b.name}`));
}

/** Only used for its side effect of type-checking the dispatcher's imports. */
export const RESOLVER_FILES = {
  npm: ['pnpm-lock.yaml', 'package-lock.json', 'yarn.lock', 'package.json'],
  pypi: ['poetry.lock', 'Pipfile.lock', 'requirements.txt', 'pyproject.toml', 'Pipfile'],
  golang: ['go.mod', 'go.sum'],
  maven: ['pom.xml', 'gradle.lockfile'],
  cargo: ['Cargo.lock', 'Cargo.toml'],
  gem: ['Gemfile.lock'],
  composer: ['composer.lock'],
  nuget: ['packages.lock.json'],
} as const satisfies Record<Ecosystem, readonly string[]>;

void join;
