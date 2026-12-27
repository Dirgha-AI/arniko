/**
 * Cargo, from `Cargo.lock`.
 *
 * The lockfile is the whole graph: every package, its checksum and the list of
 * `<name> <version>` strings it depends on. Edges are resolved against that list
 * rather than against version ranges, so no constraint solving happens here.
 */

import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { parse as parseToml } from 'smol-toml';
import { purlFor } from './purl.js';
import type { ResolverResult, SbomPackage, UnresolvedPackage } from './types.js';

interface CargoPackage {
  name?: string;
  version?: string;
  checksum?: string;
  source?: string;
  dependencies?: string[];
}

export async function resolveCargo(root: string, present: Set<string>): Promise<ResolverResult> {
  if (!present.has('Cargo.lock')) return { packages: [], unresolved: [], sources: [] };
  const file = 'Cargo.lock';
  let lock: { package?: CargoPackage[] };
  try {
    lock = parseToml(await readFile(join(root, file), 'utf8')) as { package?: CargoPackage[] };
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    return { packages: [], unresolved: [], sources: [{ file, ecosystem: 'cargo', status: 'unreadable', packages: 0, detail }] };
  }

  const entries = lock.package ?? [];
  const byNameVersion = new Map<string, CargoPackage>();
  for (const entry of entries) {
    if (entry.name && entry.version) byNameVersion.set(`${entry.name}@${entry.version}`, entry);
  }

  const packages: SbomPackage[] = [];
  const unresolved: UnresolvedPackage[] = [];
  for (const entry of entries) {
    if (!entry.name) continue;
    if (!entry.version) {
      unresolved.push({
        name: entry.name,
        ecosystem: 'cargo',
        source: file,
        reason: 'no_version',
        detail: `Cargo.lock has an entry for ${entry.name} with no version`,
      });
      continue;
    }
    const dependsOn = new Set<string>();
    for (const dependency of entry.dependencies ?? []) {
      // `name` alone is a path or workspace dependency; `name version` is a
      // registry entry, and `name version (source)` adds the registry.
      const parts = dependency.split(' ');
      const depName = parts[0];
      const depVersion = parts[1];
      if (!depName) continue;
      const target = depVersion
        ? byNameVersion.get(`${depName}@${depVersion}`)
        : [...byNameVersion.values()].find((candidate) => candidate.name === depName);
      if (!target?.version) continue;
      const purl = purlFor('cargo', depName, target.version);
      if (purl !== purlFor('cargo', entry.name, entry.version)) dependsOn.add(purl);
    }
    const checksum = entry.checksum && /^[0-9a-f]{64}$/i.test(entry.checksum) ? entry.checksum.toLowerCase() : null;
    packages.push({
      name: entry.name,
      version: entry.version,
      purl: purlFor('cargo', entry.name, entry.version),
      ecosystem: 'cargo',
      licences: [],
      hashes: checksum ? [{ alg: 'SHA-256', content: checksum }] : [],
      // A package with no `source` is a path dependency: this repository's own code.
      scope: entry.source ? 'required' : 'excluded',
      dependsOn: [...dependsOn].sort(),
      source: file,
      foundBy: 'cargo:cargo-lock',
    });
  }

  const sorted = packages.sort((a, b) => a.purl.localeCompare(b.purl));
  const result: ResolverResult = {
    packages: sorted,
    unresolved,
    sources: [{ file, ecosystem: 'cargo', status: 'read', packages: sorted.length }],
  };
  const rootToml = await readCargoManifest(root, present);
  if (rootToml) result.root = rootToml;
  result.direct = await directPurls(root, present, packages);
  return result;
}

/**
 * The project's own `[dependencies]` blocks, matched to the versions the lockfile
 * resolved. A crate named in `Cargo.toml` with no lock entry is a path or
 * workspace crate, and the lockfile already marks those `excluded`.
 */
async function directPurls(root: string, present: Set<string>, packages: SbomPackage[]): Promise<string[]> {
  if (!present.has('Cargo.toml')) return [];
  let doc: Record<string, unknown>;
  try {
    doc = parseToml(await readFile(join(root, 'Cargo.toml'), 'utf8')) as Record<string, unknown>;
  } catch {
    return [];
  }
  const declared = new Set<string>();
  for (const section of ['dependencies', 'dev-dependencies', 'build-dependencies']) {
    for (const name of Object.keys((doc[section] as Record<string, unknown> | undefined) ?? {})) declared.add(name);
  }
  const byName = new Map<string, SbomPackage[]>();
  for (const pkg of packages) {
    const list = byName.get(pkg.name) ?? [];
    list.push(pkg);
    byName.set(pkg.name, list);
  }
  const direct: string[] = [];
  for (const name of declared) {
    const candidates = byName.get(name) ?? [];
    if (candidates.length === 1 && candidates[0]) direct.push(candidates[0].purl);
  }
  return [...new Set(direct)].sort();
}

async function readCargoManifest(root: string, present: Set<string>): Promise<ResolverResult['root']> {
  if (!present.has('Cargo.toml')) return undefined;
  try {
    const doc = parseToml(await readFile(join(root, 'Cargo.toml'), 'utf8')) as { package?: { name?: string; version?: string } };
    const name = doc.package?.name;
    const version = doc.package?.version;
    if (!name) return undefined;
    return { name, version: version ?? 'unknown', purl: version ? purlFor('cargo', name, version) : undefined, ecosystem: 'cargo' };
  } catch {
    return undefined;
  }
}
