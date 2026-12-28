/**
 * npm: `package-lock.json`, `npm-shrinkwrap.json` and `pnpm-lock.yaml`.
 *
 * The tree is enumerated from the lockfile rather than from `node_modules`,
 * because the lockfile is what an operator commits and what a scan in CI sees
 * before anything is installed. Three declarations are deliberately not turned
 * into packages and are reported instead: a `link: true` entry, a version that
 * is a path or a git URL, and an entry whose version is missing. A local
 * dependency has no advisory to find, but saying so is different from saying
 * nothing, and only one of those is checkable.
 */

import { parseAllDocuments } from 'yaml';
import { readOptional, asString, nonRegistryReason } from './common.js';
import type { AdapterOutput, PackageRef, UnresolvedDependency } from '../types.js';

const PACKAGE_NAME = /^(@[a-z0-9._~-]+\/)?[a-z0-9._~-]+$/i;
const VERSION_LIKE = /^\d+\.\d+\.\d+([-+].*)?$/;

interface LockV1Entry {
  version?: string;
  dev?: boolean;
  optional?: boolean;
  link?: boolean;
  requires?: Record<string, string>;
  dependencies?: Record<string, LockV1Entry>;
}

interface LockV2Entry {
  version?: string;
  dev?: boolean;
  optional?: boolean;
  link?: boolean;
  resolved?: string;
  name?: string;
}

interface PackageLock {
  lockfileVersion?: number;
  packages?: Record<string, LockV2Entry>;
  dependencies?: Record<string, LockV1Entry>;
}

interface PnpmRef {
  specifier?: string;
  version?: string;
}

interface PnpmPackageEntry {
  dependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
  dev?: boolean;
}

interface PnpmImporter {
  dependencies?: Record<string, PnpmRef>;
  devDependencies?: Record<string, PnpmRef>;
  optionalDependencies?: Record<string, PnpmRef>;
}

interface PnpmLock {
  lockfileVersion?: number | string;
  importers?: Record<string, PnpmImporter>;
  dependencies?: Record<string, PnpmRef>;
  devDependencies?: Record<string, PnpmRef>;
  optionalDependencies?: Record<string, PnpmRef>;
  packages?: Record<string, PnpmPackageEntry>;
  snapshots?: Record<string, PnpmPackageEntry>;
}

/** The package name a `node_modules/...` path addresses, or null for a non-package path. */
function nameFromInstallPath(path: string): string | null {
  const marker = path.lastIndexOf('node_modules/');
  if (marker < 0) return null;
  const tail = path.slice(marker + 'node_modules/'.length);
  if (tail === '') return null;
  if (tail.startsWith('@')) {
    const [scope, name] = tail.split('/');
    return scope && name ? `${scope}/${name}` : null;
  }
  const [name] = tail.split('/');
  return name && PACKAGE_NAME.test(name) ? name : null;
}

function scopeOf(entry: { dev?: boolean; optional?: boolean }): PackageRef['scope'] {
  if (entry.dev) return 'development';
  if (entry.optional) return 'optional';
  return 'runtime';
}

interface DirectDeclaration {
  range: string;
  scope: PackageRef['scope'];
}

interface PackageManifest {
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
}

/** Direct declarations from package.json, when the manifest is present. */
async function directDeclarations(root: string): Promise<Map<string, DirectDeclaration>> {
  const map = new Map<string, DirectDeclaration>();
  const text = await readOptional(`${root}/package.json`);
  if (text === null) return map;
  let manifest: PackageManifest;
  try {
    manifest = JSON.parse(text) as PackageManifest;
  } catch {
    return map;
  }
  const add = (section: Record<string, string> | undefined, scope: PackageRef['scope']): void => {
    if (!section || typeof section !== 'object') return;
    for (const [name, range] of Object.entries(section)) {
      if (typeof range === 'string' && !map.has(name)) map.set(name, { range, scope });
    }
  };
  add(manifest.dependencies, 'runtime');
  add(manifest.optionalDependencies, 'optional');
  add(manifest.devDependencies, 'development');
  return map;
}

export async function readNpm(root: string): Promise<AdapterOutput> {
  const packages: PackageRef[] = [];
  const unresolved: UnresolvedDependency[] = [];
  const files: string[] = [];
  const seen = new Map<string, number>();
  const directMap = await directDeclarations(root);

  const add = (
    name: string,
    version: string,
    file: string,
    locator: string,
    scope: PackageRef['scope'],
    isDirect = false,
  ): void => {
    const key = `${name}@${version}`;
    const declaration = directMap.get(name);
    const direct = isDirect || declaration !== undefined;
    // A runtime or optional appearance outranks a development one: a package
    // that ships through any path is not a development-only tool.
    const resolvedScope = scope === 'development' ? (declaration?.scope ?? 'development') : scope;
    const entry: PackageRef = {
      ecosystem: 'npm',
      name,
      version,
      purl: `pkg:npm/${name.startsWith('@') ? `%40${name.slice(1)}` : name}@${version}`,
      scope: resolvedScope,
      origin: { file, locator },
      ...(direct ? { direct: true } : {}),
      ...(direct && declaration ? { declaredRange: declaration.range } : {}),
    };
    const existing = seen.get(key);
    if (existing !== undefined) {
      if (packages[existing]?.scope === 'development' && resolvedScope !== 'development') {
        packages[existing] = entry;
      }
      return;
    }
    seen.set(key, packages.length);
    packages.push(entry);
  };

  for (const lockName of ['package-lock.json', 'npm-shrinkwrap.json']) {
    const text = await readOptional(`${root}/${lockName}`);
    if (text === null) continue;
    files.push(lockName);

    let lock: PackageLock;
    try {
      lock = JSON.parse(text) as PackageLock;
    } catch (error) {
      unresolved.push({
        ecosystem: 'npm',
        name: null,
        declaration: lockName,
        reason: 'unreadable_lockfile',
        detail: `${lockName} is not valid JSON: ${error instanceof Error ? error.message : String(error)}`,
        origin: { file: lockName, locator: lockName },
      });
      continue;
    }

    if (lock.packages && typeof lock.packages === 'object') {
      for (const [path, entry] of Object.entries(lock.packages)) {
        if (path === '' || !entry || typeof entry !== 'object') continue;
        const name = entry.name ?? nameFromInstallPath(path);
        if (!name) continue;
        if (entry.link) {
          unresolved.push({
            ecosystem: 'npm',
            name,
            declaration: path,
            reason: 'non_registry_source',
            detail: `${name} is a link to another directory, so it has no registry identity`,
            origin: { file: lockName, locator: path },
          });
          continue;
        }
        const version = asString(entry.version);
        if (!version) {
          unresolved.push({
            ecosystem: 'npm',
            name,
            declaration: path,
            reason: 'missing_version',
            detail: `${name} is in the lockfile without a version`,
            origin: { file: lockName, locator: path },
          });
          continue;
        }
        const nonRegistry = nonRegistryReason(version);
        if (nonRegistry) {
          unresolved.push({
            ecosystem: 'npm',
            name,
            declaration: `${name}@${version}`,
            reason: 'non_registry_source',
            detail: `${name} resolves to ${version}, which is not a registry version`,
            origin: { file: lockName, locator: path },
          });
          continue;
        }
        const isDirectV2 = path === `node_modules/${name}`;
        add(name, version, lockName, path, scopeOf(entry), isDirectV2);
      }
    }

    if (lock.dependencies && typeof lock.dependencies === 'object') {
      const walk = (entries: Record<string, LockV1Entry>, path: string): void => {
        for (const [name, entry] of Object.entries(entries)) {
          if (!entry || typeof entry !== 'object') continue;
          const locator = `${path}${name}`;
          const version = asString(entry.version);
          if (entry.link) {
            unresolved.push({
              ecosystem: 'npm',
              name,
              declaration: locator,
              reason: 'non_registry_source',
              detail: `${name} is a link to another directory, so it has no registry identity`,
              origin: { file: lockName, locator },
            });
          } else if (!version) {
            unresolved.push({
              ecosystem: 'npm',
              name,
              declaration: locator,
              reason: 'missing_version',
              detail: `${name} is in the lockfile without a version`,
              origin: { file: lockName, locator },
            });
          } else if (nonRegistryReason(version)) {
            unresolved.push({
              ecosystem: 'npm',
              name,
              declaration: `${name}@${version}`,
              reason: 'non_registry_source',
              detail: `${name} resolves to ${version}, which is not a registry version`,
              origin: { file: lockName, locator },
            });
          } else {
            add(name, version, lockName, locator, scopeOf(entry), path === '');
          }
          if (entry.dependencies) walk(entry.dependencies, `${locator} > `);
        }
      };
      walk(lock.dependencies, '');
    }
  }

  const pnpmText = await readOptional(`${root}/pnpm-lock.yaml`);
  if (pnpmText !== null) {
    files.push('pnpm-lock.yaml');
    const documents = parseAllDocuments(pnpmText).map((document) => {
      try {
        return document.toJS() as Partial<PnpmLock> | null;
      } catch {
        return null;
      }
    });
    const lock = documents.filter((document) => document?.lockfileVersion !== undefined).pop();
    if (!lock) {
      unresolved.push({
        ecosystem: 'npm',
        name: null,
        declaration: 'pnpm-lock.yaml',
        reason: 'unreadable_lockfile',
        detail: 'pnpm-lock.yaml has no readable lockfileVersion header',
        origin: { file: 'pnpm-lock.yaml', locator: 'lockfileVersion' },
      });
    } else {
      const { devOnly, runtimeReach } = pnpmDevOnly(lock);
      const keys = new Set<string>([
        ...Object.keys(lock.snapshots ?? {}),
        ...Object.keys(lock.packages ?? {}),
      ]);
      for (const key of keys) {
        const parsed = parsePnpmKey(key);
        if (!parsed) continue;
        if (nonRegistryReason(parsed.version)) {
          unresolved.push({
            ecosystem: 'npm',
            name: parsed.name,
            declaration: key,
            reason: 'non_registry_source',
            detail: `${parsed.name} resolves to ${parsed.version}, which is not a registry version`,
            origin: { file: 'pnpm-lock.yaml', locator: key },
          });
          continue;
        }
        const declaration = directMap.get(parsed.name);
        const id = `${parsed.name}@${parsed.version}`;
        const explicit = (lock.packages?.[key] ?? lock.snapshots?.[key])?.dev;
        let scope: PackageRef['scope'];
        if (declaration?.scope === 'runtime' || explicit === false || runtimeReach.has(key) || runtimeReach.has(id)) {
          scope = 'runtime';
        } else if (devOnly.has(key) || devOnly.has(id) || declaration?.scope === 'development') {
          scope = 'development';
        } else {
          scope = declaration?.scope ?? 'runtime';
        }
        add(parsed.name, parsed.version, 'pnpm-lock.yaml', key, scope, declaration !== undefined);
      }
    }
  }

  const yarnText = await readOptional(`${root}/yarn.lock`);
  if (yarnText !== null) {
    files.push('yarn.lock');
    const entries = parseYarnLock(yarnText);
    const { devOnly, runtimeReach } = yarnDevOnly(entries, directMap);
    for (const entry of entries) {
      if (nonRegistryReason(entry.version)) {
        unresolved.push({
          ecosystem: 'npm',
          name: entry.name,
          declaration: `${entry.name}@${entry.version}`,
          reason: 'non_registry_source',
          detail: `${entry.name} resolves to ${entry.version}, which is not a registry version`,
          origin: { file: 'yarn.lock', locator: entry.locator },
        });
        continue;
      }
      const declaration = directMap.get(entry.name);
      const id = `${entry.name}@${entry.version}`;
      let scope: PackageRef['scope'];
      if (declaration?.scope === 'runtime' || runtimeReach.has(id)) {
        scope = 'runtime';
      } else if (devOnly.has(id) || declaration?.scope === 'development') {
        scope = 'development';
      } else {
        scope = declaration?.scope ?? 'runtime';
      }
      add(entry.name, entry.version, 'yarn.lock', entry.locator, scope, declaration !== undefined);
    }
  }

  // With no lockfile beside it, package.json is still a manifest: an exact pin
  // names an installed version, while a range does not and is reported as
  // unresolved rather than guessed at.
  if (files.length === 0) {
    const manifestText = await readOptional(`${root}/package.json`);
    if (manifestText !== null) {
      files.push('package.json');
      let manifest: PackageManifest;
      try {
        manifest = JSON.parse(manifestText) as PackageManifest;
      } catch (error) {
        unresolved.push({
          ecosystem: 'npm',
          name: null,
          declaration: 'package.json',
          reason: 'unreadable_lockfile',
          detail: `package.json is not valid JSON: ${error instanceof Error ? error.message : String(error)}`,
          origin: { file: 'package.json', locator: 'package.json' },
        });
        manifest = {};
      }
      const sections: Array<[Record<string, string> | undefined, PackageRef['scope'], string]> = [
        [manifest.dependencies, 'runtime', 'dependencies'],
        [manifest.optionalDependencies, 'optional', 'optionalDependencies'],
        [manifest.devDependencies, 'development', 'devDependencies'],
      ];
      for (const [section, scope, sectionName] of sections) {
        if (!section || typeof section !== 'object') continue;
        for (const [name, range] of Object.entries(section)) {
          if (typeof range !== 'string') continue;
          const locator = `${sectionName}.${name}`;
          const nonRegistry = nonRegistryReason(range);
          if (nonRegistry) {
            unresolved.push({
              ecosystem: 'npm',
              name,
              declaration: `${name}@${range}`,
              reason: 'non_registry_source',
              detail: `${name} resolves to ${range}, which is not a registry version`,
              origin: { file: 'package.json', locator },
            });
            continue;
          }
          const exact = exactVersion(range);
          if (exact) {
            add(name, exact, 'package.json', locator, scope, true);
            continue;
          }
          unresolved.push({
            ecosystem: 'npm',
            name,
            declaration: `${name}@${range}`,
            reason: 'missing_version',
            detail: `${name} is declared as "${range}" in package.json with no lockfile beside it, so the installed version is unknown`,
            origin: { file: 'package.json', locator },
          });
        }
      }
    }
  }

  return {
    packages,
    unresolved,
    report: {
      ecosystem: 'npm',
      files,
      packages: packages.length,
      unresolved: unresolved.length,
      reason:
        files.length === 0
          ? 'no package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, yarn.lock or package.json in the scanned directory'
          : null,
    },
  };
}

/** `1.2.3`, `=1.2.3` and `v1.2.3` name one installed version; `^1.2.3` and `1.x` do not. */
function exactVersion(range: string): string | null {
  const match = /^=?v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$/.exec(range.trim());
  return match?.[1] ?? null;
}

/** The package name a yarn descriptor (`name@range`, `name@npm:range`) addresses. */
function yarnDescriptorName(descriptor: string): string | null {
  if (descriptor === '') return null;
  const berry = descriptor.indexOf('@npm:');
  if (berry > 0) {
    const name = descriptor.slice(0, berry);
    return PACKAGE_NAME.test(name) ? name : null;
  }
  const at = descriptor.indexOf('@', descriptor.startsWith('@') ? 1 : 0);
  if (at <= 0) return null;
  const name = descriptor.slice(0, at);
  return PACKAGE_NAME.test(name) ? name : null;
}

export interface YarnEntry {
  name: string;
  version: string;
  locator: string;
  /** Every descriptor the block answers, e.g. `lodash@^4.17.15` or `lodash@npm:^4.17.15`. */
  descriptors: string[];
  /** Descriptors of the block's own dependencies, in the same spelling. */
  dependencies: string[];
}

/**
 * A yarn.lock entry: a block header naming one or more descriptors, then an
 * indented `version` line and an optional `dependencies` block. Yarn v1 writes
 * `version "1.2.3"` and `name "range"`; Berry writes `version: 1.2.3`,
 * `name@npm:^1.0.0` descriptors and `name: "npm:^1.0.0"` dependencies.
 */
export function parseYarnLock(text: string): YarnEntry[] {
  const entries: YarnEntry[] = [];
  let header: string[] | null = null;
  let current: YarnEntry | null = null;
  let section: 'dependencies' | 'optionalDependencies' | null = null;
  let berry = false;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (line === '' || line.startsWith('#')) continue;
    const indent = raw.length - raw.trimStart().length;
    if (indent === 0) {
      section = null;
      current = null;
      header = null;
      if (!line.endsWith(':')) continue;
      const head = line.slice(0, -1).trim();
      if (head === '__metadata') {
        berry = true;
        continue;
      }
      header = head
        .split(',')
        .map((part) => part.trim().replace(/^"|"$/g, ''))
        .filter((part) => part !== '');
      continue;
    }
    if (header === null) continue;
    if (indent === 2) {
      if (/^(dependencies|optionalDependencies):$/.test(line)) {
        section = line.startsWith('optional') ? 'optionalDependencies' : 'dependencies';
        continue;
      }
      section = null;
      const versionMatch = /^version(?::\s*|\s+)"?([^"\s]+)"?$/.exec(line);
      if (versionMatch?.[1] && current === null) {
        const first = header[0] ?? '';
        const name = yarnDescriptorName(first);
        if (!name) {
          header = null;
          continue;
        }
        if (first.includes('@npm:')) berry = true;
        current = { name, version: versionMatch[1], locator: header.join(', '), descriptors: header, dependencies: [] };
        entries.push(current);
      }
      continue;
    }
    if (indent >= 4 && current !== null && section !== null) {
      const berryLine = /^("[^"]+"|@?[^\s:]+):\s*"?([^"]+)"?$/.exec(line);
      const v1Line = /^("[^"]+"|@?[^\s:]+)\s+"([^"]+)"$/.exec(line);
      let name: string | null = null;
      let range: string | null = null;
      if (berryLine?.[1] && berryLine[2]) {
        name = berryLine[1].replace(/^"|"$/g, '');
        range = berryLine[2].trim();
      } else if (v1Line?.[1] && v1Line[2]) {
        name = v1Line[1].replace(/^"|"$/g, '');
        range = v1Line[2].trim();
      }
      if (!name || !range) continue;
      const protocol = /^(npm|workspace|patch|portal|link|file):/.test(range);
      current.dependencies.push(protocol ? `${name}@${range}` : `${name}@${berry ? 'npm:' : ''}${range}`);
    }
  }
  return entries;
}

/**
 * The packages reachable only from devDependencies in a yarn.lock.
 *
 * Neither yarn v1 nor Berry records a `dev` flag on a lockfile entry: whether a
 * package is a development tool is a property of the dependency graph. The
 * lockfile carries that graph — each block names its own dependencies, and
 * package.json names the roots — so a walk from the runtime roots and one from
 * the dev roots decides it.
 */
function yarnDevOnly(
  entries: YarnEntry[],
  directMap: Map<string, DirectDeclaration>,
): { devOnly: Set<string>; runtimeReach: Set<string> } {
  const byDescriptor = new Map<string, YarnEntry>();
  let berry = false;
  for (const entry of entries) {
    for (const descriptor of entry.descriptors) {
      if (!byDescriptor.has(descriptor)) byDescriptor.set(descriptor, entry);
      if (descriptor.includes('@npm:')) berry = true;
    }
  }
  const lookup = (descriptor: string): YarnEntry | null => {
    const direct = byDescriptor.get(descriptor);
    if (direct) return direct;
    const at = descriptor.indexOf('@', descriptor.startsWith('@') ? 1 : 0);
    if (at <= 0) return null;
    const name = descriptor.slice(0, at);
    const range = descriptor.slice(at + 1);
    const alternate = range.startsWith('npm:') ? `${name}@${range.slice(4)}` : `${name}@npm:${range}`;
    return byDescriptor.get(alternate) ?? null;
  };
  const rootDescriptor = (name: string, range: string): string => {
    if (range.startsWith('npm:') || range.startsWith('workspace:') || range.startsWith('patch:') || range.startsWith('portal:') || range.startsWith('link:') || range.startsWith('file:')) {
      return `${name}@${range}`;
    }
    return berry ? `${name}@npm:${range}` : `${name}@${range}`;
  };
  const runtimeRoots: string[] = [];
  const devRoots: string[] = [];
  for (const [name, declaration] of directMap) {
    const descriptor = rootDescriptor(name, declaration.range);
    if (declaration.scope === 'development') devRoots.push(descriptor);
    else runtimeRoots.push(descriptor);
  }
  const reach = (roots: string[]): Set<YarnEntry> => {
    const seen = new Set<YarnEntry>();
    const queue: YarnEntry[] = [];
    for (const root of roots) {
      const entry = lookup(root);
      if (entry && !seen.has(entry)) {
        seen.add(entry);
        queue.push(entry);
      }
    }
    while (queue.length > 0) {
      const entry = queue.shift() as YarnEntry;
      for (const dependency of entry.dependencies) {
        const next = lookup(dependency);
        if (next && !seen.has(next)) {
          seen.add(next);
          queue.push(next);
        }
      }
    }
    return seen;
  };
  const runtime = reach(runtimeRoots);
  const dev = reach(devRoots);
  const devOnly = new Set<string>();
  const runtimeReach = new Set<string>();
  for (const entry of runtime) runtimeReach.add(`${entry.name}@${entry.version}`);
  for (const entry of dev) {
    if (!runtime.has(entry)) devOnly.add(`${entry.name}@${entry.version}`);
  }
  return { devOnly, runtimeReach };
}

function pnpmRefVersion(ref: PnpmRef | string | undefined): string | null {
  if (typeof ref === 'string') return ref;
  if (ref && typeof ref === 'object' && typeof ref.version === 'string') return ref.version;
  return null;
}

/**
 * The packages reachable only from devDependencies in a pnpm lockfile.
 *
 * pnpm records no `dev` flag on a package entry: whether a package is a
 * development tool is a property of the dependency graph. The lockfile carries
 * that graph — `importers` (v9) or the top-level dependency maps (v5/v6) name
 * the roots, and `snapshots`/`packages` name each package's own dependencies —
 * so a walk from the runtime roots and one from the dev roots decides it.
 */
function pnpmDevOnly(lock: PnpmLock): { devOnly: Set<string>; runtimeReach: Set<string> } {
  const entries = new Map<string, PnpmPackageEntry>();
  for (const [key, entry] of Object.entries(lock.packages ?? {})) {
    if (entry && typeof entry === 'object') entries.set(key, entry);
  }
  for (const [key, entry] of Object.entries(lock.snapshots ?? {})) {
    if (entry && typeof entry === 'object') entries.set(key, entry);
  }
  const index = new Map<string, string>();
  const indexKey = (key: string): void => {
    const parsed = parsePnpmKey(key);
    if (!parsed) return;
    const id = `${parsed.name}@${parsed.version}`;
    if (!index.has(id)) index.set(id, key);
  };
  // pnpm 9 keeps the dependency graph in `snapshots` and only metadata in
  // `packages`; index the snapshots first so a bare `name@version` resolves to
  // the entry that carries the dependencies.
  for (const key of Object.keys(lock.snapshots ?? {})) indexKey(key);
  for (const key of Object.keys(lock.packages ?? {})) indexKey(key);
  const resolveKey = (name: string, version: string): string | null => {
    const exact = index.get(`${name}@${version}`);
    if (exact) return exact;
    const bare = version.split('(')[0] ?? version;
    return index.get(`${name}@${bare}`) ?? null;
  };
  const roots = (section: Record<string, PnpmRef> | undefined): Array<[string, string]> => {
    const out: Array<[string, string]> = [];
    for (const [name, ref] of Object.entries(section ?? {})) {
      const version = pnpmRefVersion(ref);
      if (version !== null && version !== '') out.push([name, version]);
    }
    return out;
  };
  const runtimeRoots: Array<[string, string]> = [];
  const devRoots: Array<[string, string]> = [];
  for (const importer of Object.values(lock.importers ?? {})) {
    if (!importer || typeof importer !== 'object') continue;
    runtimeRoots.push(...roots(importer.dependencies), ...roots(importer.optionalDependencies));
    devRoots.push(...roots(importer.devDependencies));
  }
  runtimeRoots.push(...roots(lock.dependencies), ...roots(lock.optionalDependencies));
  devRoots.push(...roots(lock.devDependencies));
  // pnpm 5 and 6 record an explicit `dev` flag on each package entry. It is
  // the lockfile's own answer and outranks the graph walk, which can miss a
  // root whose specifier it cannot resolve.
  const explicitRuntime: string[] = [];
  const explicitDev: string[] = [];
  for (const [key, entry] of entries) {
    if (entry.dev === false) explicitRuntime.push(key);
    else if (entry.dev === true) explicitDev.push(key);
  }
  const reach = (start: Array<[string, string]>, seeds: string[]): Set<string> => {
    const seen = new Set<string>();
    const queue: string[] = [];
    for (const [name, version] of start) {
      const key = resolveKey(name, version);
      if (key && !seen.has(key)) {
        seen.add(key);
        queue.push(key);
      }
    }
    for (const key of seeds) {
      if (!seen.has(key)) {
        seen.add(key);
        queue.push(key);
      }
    }
    while (queue.length > 0) {
      const key = queue.shift() as string;
      const entry = entries.get(key);
      if (!entry) continue;
      for (const section of [entry.dependencies, entry.optionalDependencies]) {
        for (const [name, version] of Object.entries(section ?? {})) {
          if (typeof version !== 'string') continue;
          const next = resolveKey(name, version);
          if (next && !seen.has(next)) {
            seen.add(next);
            queue.push(next);
          }
        }
      }
    }
    return seen;
  };
  const runtime = reach(runtimeRoots, explicitRuntime);
  const dev = reach(devRoots, explicitDev);
  const devOnly = new Set<string>();
  const runtimeReach = new Set<string>();
  for (const key of runtime) {
    runtimeReach.add(key);
    const parsed = parsePnpmKey(key);
    if (parsed) runtimeReach.add(`${parsed.name}@${parsed.version}`);
  }
  for (const key of dev) {
    if (runtime.has(key)) continue;
    devOnly.add(key);
    const parsed = parsePnpmKey(key);
    if (parsed) devOnly.add(`${parsed.name}@${parsed.version}`);
  }
  return { devOnly, runtimeReach };
}

/** `name@1.2.3(peer@1.0.0)`, and pnpm 5's `/@scope/name/1.2.3`. */
export function parsePnpmKey(key: string): { name: string; version: string } | null {
  const trimmed = key.trim();
  if (trimmed === '') return null;

  if (trimmed.startsWith('/')) {
    const body = trimmed.slice(1);
    // pnpm 6: `/name@version` or `/@scope/name@version` (with an optional peer suffix).
    const at = body.indexOf('@', body.startsWith('@') ? 1 : 0);
    if (at > 0) {
      const name = body.slice(0, at);
      const version = body.slice(at + 1).split('(')[0] ?? '';
      if (PACKAGE_NAME.test(name) && VERSION_LIKE.test(version)) return { name, version };
    }
    // pnpm 5: `/name/version` or `/@scope/name/version`.
    const lastSlash = body.lastIndexOf('/');
    if (lastSlash <= 0) return null;
    const name = body.slice(0, lastSlash);
    const version = body.slice(lastSlash + 1);
    return PACKAGE_NAME.test(name) && VERSION_LIKE.test(version) ? { name, version } : null;
  }

  const at = trimmed.indexOf('@', trimmed.startsWith('@') ? 1 : 0);
  if (at <= 0) return null;
  const name = trimmed.slice(0, at);
  const version = trimmed.slice(at + 1).split('(')[0] ?? '';
  return PACKAGE_NAME.test(name) && VERSION_LIKE.test(version) ? { name, version } : null;
}
