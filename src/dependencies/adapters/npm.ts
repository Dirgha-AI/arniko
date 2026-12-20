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

interface PnpmLock {
  lockfileVersion?: number | string;
  importers?: Record<string, unknown>;
  packages?: Record<string, unknown>;
  snapshots?: Record<string, unknown>;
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
  const seen = new Set<string>();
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
    if (seen.has(key)) return;
    seen.add(key);
    const declaration = directMap.get(name);
    const direct = isDirect || declaration !== undefined;
    const resolvedScope = direct && declaration ? declaration.scope : scope;
    packages.push({
      ecosystem: 'npm',
      name,
      version,
      purl: `pkg:npm/${name.startsWith('@') ? `%40${name.slice(1)}` : name}@${version}`,
      scope: resolvedScope,
      origin: { file, locator },
      ...(direct ? { direct: true } : {}),
      ...(direct && declaration ? { declaredRange: declaration.range } : {}),
    });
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
        add(parsed.name, parsed.version, 'pnpm-lock.yaml', key, 'runtime', directMap.has(parsed.name));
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
          ? 'no package-lock.json, npm-shrinkwrap.json or pnpm-lock.yaml in the scanned directory'
          : null,
    },
  };
}

/** `name@1.2.3(peer@1.0.0)`, and pnpm 5's `/@scope/name/1.2.3`. */
export function parsePnpmKey(key: string): { name: string; version: string } | null {
  const trimmed = key.trim();
  if (trimmed === '') return null;

  if (trimmed.startsWith('/')) {
    const lastSlash = trimmed.lastIndexOf('/');
    if (lastSlash <= 0) return null;
    const name = trimmed.slice(1, lastSlash);
    const version = trimmed.slice(lastSlash + 1);
    return PACKAGE_NAME.test(name) && VERSION_LIKE.test(version) ? { name, version } : null;
  }

  const at = trimmed.indexOf('@', trimmed.startsWith('@') ? 1 : 0);
  if (at <= 0) return null;
  const name = trimmed.slice(0, at);
  const version = trimmed.slice(at + 1).split('(')[0] ?? '';
  return PACKAGE_NAME.test(name) && VERSION_LIKE.test(version) ? { name, version } : null;
}
