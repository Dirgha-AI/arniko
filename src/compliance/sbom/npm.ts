/**
 * npm, from whatever lockfile the tree has.
 *
 * Three shapes are in use and they are not interchangeable: pnpm records a
 * content-addressed snapshot graph, npm's `package-lock.json` records resolved
 * tarballs with integrity, and yarn v1 writes a near-YAML block per entry. The
 * pnpm reader is the one that already existed and is tested on this repository,
 * so it is called rather than reimplemented. Yarn Berry's lockfile is a different
 * format again, and it is reported unreadable rather than half-parsed.
 */

import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { SBOMGenerator } from '../sbom-generator.js';
import { purlFor } from './purl.js';
import type { ResolverResult, SbomHash, SbomPackage, SbomSource, UnresolvedPackage } from './types.js';

export interface NpmOptions {
  root: string;
  /** Absolute paths to the lockfiles that exist, keyed by name. */
  present: Set<string>;
  timestamp?: Date;
  toolVersion?: string;
}

export async function resolveNpm(options: NpmOptions): Promise<ResolverResult> {
  const { root, present } = options;
  if (present.has('pnpm-lock.yaml')) return resolvePnpm(options);
  if (present.has('package-lock.json')) return resolvePackageLock(root);
  if (present.has('yarn.lock')) return resolveYarnLock(root);
  return empty();
}

function empty(): ResolverResult {
  return { packages: [], unresolved: [], sources: [] };
}

/**
 * The pnpm path, mapped from the document the existing generator produces.
 *
 * Reusing it keeps one implementation of pnpm's snapshot graph: licences come
 * from each installed `package.json`, hashes from the lockfile's integrity
 * values, and scopes from the importers.
 */
async function resolvePnpm(options: NpmOptions): Promise<ResolverResult> {
  const { root, timestamp, toolVersion } = options;
  let result: Awaited<ReturnType<SBOMGenerator['generate']>>;
  try {
    result = await new SBOMGenerator().generate({ projectPath: root, timestamp, toolVersion });
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return {
      packages: [],
      unresolved: [],
      sources: [{ file: 'pnpm-lock.yaml', ecosystem: 'npm', status: 'unreadable', packages: 0, detail: message }],
    };
  }

  const dependsOn = new Map<string, string[]>();
  for (const entry of result.document.dependencies) dependsOn.set(entry.ref, entry.dependsOn);
  const packages: SbomPackage[] = result.document.components.map((component) => ({
    name: component.name,
    version: component.version,
    purl: component.purl,
    ecosystem: 'npm',
    licences: (component.licenses ?? []).map((entry) => entry.license.name),
    hashes: (component.hashes ?? []).map((hash) => ({ alg: hash.alg, content: hash.content })),
    scope: component.scope ?? 'required',
    dependsOn: [...new Set(dependsOn.get(component['bom-ref']) ?? [])].sort(),
    source: 'pnpm-lock.yaml',
    foundBy: 'npm:pnpm',
  }));

  const rootDependencies = result.document.dependencies.find(
    (entry) => entry.ref === result.document.metadata.component['bom-ref'],
  );
  return {
    packages,
    unresolved: [],
    direct: [...new Set(rootDependencies?.dependsOn ?? [])].sort(),
    sources: [{ file: 'pnpm-lock.yaml', ecosystem: 'npm', status: 'read', packages: packages.length }],
    root: {
      name: result.document.metadata.component.name,
      version: result.document.metadata.component.version,
      purl: result.document.metadata.component.purl,
      ecosystem: 'npm',
    },
    warnings: result.warnings,
  };
}

interface PackageLockEntry {
  version?: string;
  resolved?: string;
  integrity?: string;
  license?: string;
  dev?: boolean;
  optional?: boolean;
  link?: boolean;
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
}

interface PackageLock {
  name?: string;
  version?: string;
  lockfileVersion?: number;
  packages?: Record<string, PackageLockEntry>;
  dependencies?: Record<string, PackageLockEntry>;
}

/**
 * `package-lock.json`, lockfileVersion 2 and 3.
 *
 * The `packages` map is keyed by install path (`node_modules/a/node_modules/b`),
 * and nested copies are the same package at different versions, so the identity
 * is name plus version and the install path is only a location.
 */
async function resolvePackageLock(root: string): Promise<ResolverResult> {
  const file = 'package-lock.json';
  let lock: PackageLock;
  try {
    lock = JSON.parse(await readFile(join(root, file), 'utf8')) as PackageLock;
  } catch (error) {
    return unreadable(file, error);
  }
  const entries = lock.packages;
  if (!entries) {
    return {
      packages: [],
      unresolved: [],
      sources: [
        {
          file,
          ecosystem: 'npm',
          status: 'unreadable',
          packages: 0,
          detail: lock.lockfileVersion === 1 ? 'lockfileVersion 1 keeps no package paths; regenerate with npm 7 or later' : 'no `packages` map',
        },
      ],
    };
  }

  const byPath = new Map<string, SbomPackage>();
  const unresolved: UnresolvedPackage[] = [];
  const nameOf = (installPath: string): string => {
    const marker = installPath.lastIndexOf('node_modules/');
    return marker === -1 ? installPath : installPath.slice(marker + 'node_modules/'.length);
  };

  for (const [installPath, entry] of Object.entries(entries)) {
    if (installPath === '') continue;
    if (entry.link) continue;
    const name = nameOf(installPath);
    if (!name) continue;
    if (!entry.version) {
      unresolved.push({
        name,
        ecosystem: 'npm',
        source: file,
        reason: 'no_version',
        detail: `package-lock.json has an entry for ${name} with no version`,
      });
      continue;
    }
    const purl = purlFor('npm', name, entry.version);
    const existing = byPath.get(installPath);
    if (existing) continue;
    byPath.set(installPath, {
      name,
      version: entry.version,
      purl,
      ecosystem: 'npm',
      licences: entry.license ? [entry.license] : [],
      hashes: integrityHashes(entry.integrity),
      scope: entry.dev ? 'excluded' : entry.optional ? 'optional' : 'required',
      dependsOn: [],
      source: file,
      foundBy: 'npm:package-lock',
    });
  }

  // Edges are by install path: a nested copy depends on what sits beside it.
  const resolvePath = (fromInstallPath: string, dependency: string): string | null => {
    let base = fromInstallPath;
    for (;;) {
      const candidate = base ? `${base}/node_modules/${dependency}` : `node_modules/${dependency}`;
      if (byPath.has(candidate)) return candidate;
      // Node walks up the install tree, so the last place tried is the root.
      // Reaching `''` is not a failure: the root's own `node_modules` is next.
      if (base === '') return null;
      const marker = base.lastIndexOf('/node_modules/');
      base = marker === -1 ? '' : base.slice(0, marker);
    }
  };

  for (const [installPath, entry] of Object.entries(entries)) {
    if (installPath === '') continue;
    const pkg = byPath.get(installPath);
    if (!pkg) continue;
    const edges = new Set<string>();
    for (const dependency of Object.keys({ ...entry.dependencies, ...entry.optionalDependencies })) {
      const target = resolvePath(installPath, dependency);
      const child = target ? byPath.get(target) : null;
      if (child && child.purl !== pkg.purl) edges.add(child.purl);
    }
    pkg.dependsOn = [...edges].sort();
  }

  const direct: string[] = [];
  for (const dependency of Object.keys({ ...(entries['']?.dependencies ?? {}), ...(entries['']?.devDependencies ?? {}), ...(entries['']?.optionalDependencies ?? {}) })) {
    const target = resolvePath('', dependency);
    const pkg = target ? byPath.get(target) : null;
    if (pkg) direct.push(pkg.purl);
  }

  const packages = [...new Set(byPath.values())].sort((a, b) => a.purl.localeCompare(b.purl));
  const result: ResolverResult = {
    packages,
    direct: [...new Set(direct)].sort(),
    unresolved,
    sources: [{ file, ecosystem: 'npm', status: 'read', packages: packages.length }],
    warnings: [
      `${packages.filter((pkg) => pkg.hashes.length === 0).length} npm packages have no integrity value in package-lock.json, so none is emitted for them`,
    ],
  };
  const rootEntry = entries[''];
  if (rootEntry?.version) {
    result.root = { name: lock.name ?? rootEntry.version, version: rootEntry.version, ecosystem: 'npm' };
  }
  return result;
}

interface YarnEntry {
  keys: Set<string>;
  name: string;
  version: string;
  integrity?: string;
  dependencies: string[];
}

/**
 * `yarn.lock`, classic (v1).
 *
 * Each block begins with one or more `name@range` keys followed by a colon. The
 * block's own `dependencies:` map names ranges, not versions, so an edge is
 * resolved by matching the range key of a later block.
 */
async function resolveYarnLock(root: string): Promise<ResolverResult> {
  const file = 'yarn.lock';
  let text: string;
  try {
    text = await readFile(join(root, file), 'utf8');
  } catch (error) {
    return unreadable(file, error);
  }
  if (text.includes('__metadata:')) {
    return {
      packages: [],
      unresolved: [],
      sources: [
        {
          file,
          ecosystem: 'npm',
          status: 'unreadable',
          packages: 0,
          detail: 'yarn Berry lockfile (v2+) uses a different syntax; run `yarn export` or point the scan at node_modules',
        },
      ],
    };
  }

  const entries: YarnEntry[] = [];
  let current: YarnEntry | null = null;
  let inDependencies = false;

  for (const raw of text.split('\n')) {
    if (raw.trim() === '' || raw.startsWith('#')) {
      inDependencies = false;
      continue;
    }
    const indent = raw.length - raw.trimStart().length;
    const entryLine = /^"?([^"\s][^"]*?)"?:\s*$/.exec(raw.trim());
    if (indent === 0 && entryLine?.[1]) {
      const keys = entryLine[1].split(', ').map((key) => key.replace(/^"|"$/g, ''));
      const name = keys[0]?.split('@')[0] && keys[0]?.startsWith('@') ? `@${keys[0].split('@')[1]}` : (keys[0]?.split('@')[0] ?? '');
      current = { keys: new Set(keys), name, version: '', dependencies: [] };
      entries.push(current);
      inDependencies = false;
      continue;
    }
    if (!current) continue;
    if (indent === 2) {
      inDependencies = /^dependencies:\s*$/.test(raw.trim());
      const version = /^version\s+"?([^"\s]+)"?/.exec(raw.trim());
      if (version?.[1]) current.version = version[1];
      const integrity = /^integrity\s+(\S+)/.exec(raw.trim());
      if (integrity?.[1]) current.integrity = integrity[1];
      continue;
    }
    if (inDependencies && indent >= 4) {
      const dependency = /^"?(@?[^"\s]+?)"?\s+"?([^"\s]+)"?$/.exec(raw.trim());
      if (dependency?.[1] && dependency[2]) current.dependencies.push(`${dependency[1]}@${dependency[2]}`);
    }
  }

  const byKey = new Map<string, YarnEntry>();
  for (const entry of entries) for (const key of entry.keys) byKey.set(key, entry);

  const packages: SbomPackage[] = [];
  const unresolved: UnresolvedPackage[] = [];
  for (const entry of entries) {
    if (!entry.name) continue;
    if (!entry.version) {
      unresolved.push({
        name: entry.name,
        ecosystem: 'npm',
        source: file,
        reason: 'no_version',
        detail: `yarn.lock has an entry for ${entry.name} with no version`,
      });
      continue;
    }
    const dependsOn = new Set<string>();
    for (const dependency of entry.dependencies) {
      const target = byKey.get(dependency);
      if (!target?.version) continue;
      const targetName = target.name;
      if (!targetName) continue;
      const purl = purlFor('npm', targetName, target.version);
      if (purl !== purlFor('npm', entry.name, entry.version)) dependsOn.add(purl);
    }
    packages.push({
      name: entry.name,
      version: entry.version,
      purl: purlFor('npm', entry.name, entry.version),
      ecosystem: 'npm',
      licences: [],
      hashes: integrityHashes(entry.integrity),
      scope: 'required',
      dependsOn: [...dependsOn].sort(),
      source: file,
      foundBy: 'npm:yarn-classic',
    });
  }

  const deduped = dedupe(packages);
  const direct: string[] = [];
  try {
    const manifest = JSON.parse(await readFile(join(root, 'package.json'), 'utf8')) as Record<string, Record<string, string> | undefined>;
    const declared = { ...(manifest.dependencies ?? {}), ...(manifest.devDependencies ?? {}), ...(manifest.optionalDependencies ?? {}) };
    for (const [name, range] of Object.entries(declared)) {
      // yarn's block keys are `name@range`, so the manifest's own range is the
      // key, verbatim.
      const target = byKey.get(`${name}@${range}`) ?? null;
      if (target?.version) direct.push(purlFor('npm', name, target.version));
    }
  } catch {
    // best effort
  }
  return {
    packages: deduped,
    direct: [...new Set(direct)].sort(),
    unresolved,
    sources: [{ file, ecosystem: 'npm', status: 'read', packages: deduped.length }],
    warnings:
      deduped.length === 0
        ? ['yarn.lock produced no entries; the file was read and nothing in it named a version, which usually means the format is one this reader does not understand']
        : [],
  };
}

/** `sha512-<base64>` from an integrity field, decoded to the hex CycloneDX and SPDX want. */
export function integrityHashes(integrity: string | undefined): SbomHash[] {
  if (!integrity) return [];
  const hashes: SbomHash[] = [];
  for (const part of integrity.split(/\s+/)) {
    const match = /^(sha1|sha256|sha384|sha512)-([A-Za-z0-9+/=]+)$/.exec(part);
    if (!match?.[1] || !match[2]) continue;
    const alg = (`SHA-${match[1].slice(3)}` as SbomHash['alg']);
    hashes.push({ alg, content: Buffer.from(match[2], 'base64').toString('hex') });
  }
  return hashes;
}

function dedupe(packages: SbomPackage[]): SbomPackage[] {
  const byPurl = new Map<string, SbomPackage>();
  for (const pkg of packages) if (!byPurl.has(pkg.purl)) byPurl.set(pkg.purl, pkg);
  return [...byPurl.values()].sort((a, b) => a.purl.localeCompare(b.purl));
}

function unreadable(file: string, error: unknown): ResolverResult {
  const detail = error instanceof Error ? error.message : String(error);
  const sources: SbomSource[] = [{ file, ecosystem: 'npm', status: 'unreadable', packages: 0, detail }];
  const unresolved: UnresolvedPackage[] = [];
  return { packages: [], unresolved, sources };
}
