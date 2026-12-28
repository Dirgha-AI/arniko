/**
 * The adapter registry: one reader per ecosystem, and one place that decides
 * what a scan of a directory yields when several lockfiles describe the same
 * package.
 *
 * Discovery walks the tree below the scanned root, because a repository's
 * manifests live in its packages and services, not only at the top level. Three
 * kinds of directory are not walked: build and vendor output (`node_modules`,
 * `vendor`, `dist`, `target`, …), hidden directories, and — unless the caller
 * asks for them — test, example, documentation, fixture and non-shipping
 * tooling directories (`website`, `site`, `experimental`, `android`, `ios`,
 * `fastlane`, `benchmark`). A lockfile in a test fixture describes a fixture,
 * not the program the repository ships, and reporting it is how a dependency
 * scan's precision drops. The directories skipped for that reason are named in
 * `skipped`.
 */

import { readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { ECOSYSTEMS, type Ecosystem } from '../ecosystems.js';
import type { AdapterOutput, AdapterReport, PackageRef, UnresolvedDependency } from '../types.js';
import { readCargo } from './cargo.js';
import { readGo } from './go.js';
import { readMaven } from './maven.js';
import { readNpm } from './npm.js';
import { readPackagist } from './packagist.js';
import { readPypi } from './pypi.js';
import { readRubyGems } from './rubygems.js';

export type Adapter = (root: string) => Promise<AdapterOutput>;

export const ADAPTERS: Record<Ecosystem, Adapter> = {
  npm: readNpm,
  PyPI: readPypi,
  Go: readGo,
  'crates.io': readCargo,
  Maven: readMaven,
  RubyGems: readRubyGems,
  Packagist: readPackagist,
};

export interface ManifestDiscoveryOptions {
  /** Walk into test, example, documentation, fixture and non-shipping tooling directories too. */
  includeTests?: boolean;
  /** Maximum directory depth below the scanned root. Default 8. */
  maxDepth?: number;
}

export interface ManifestReadResult {
  packages: PackageRef[];
  unresolved: UnresolvedDependency[];
  reports: AdapterReport[];
  /** Directories holding a manifest that were skipped by the path policy. */
  skipped: string[];
}

/** Build, vendor and cache directories: never a shipping manifest. */
const VENDOR_DIRS = new Set([
  'node_modules',
  'vendor',
  'dist',
  'build',
  'out',
  'coverage',
  '.next',
  '.nuxt',
  '.venv',
  'venv',
  '__pycache__',
  '.tox',
  '.mypy_cache',
  '.pytest_cache',
  'target',
  'site-packages',
  'bower_components',
  'third_party',
  'third-party',
  'external',
  'deps',
  'jspm_packages',
  '.yarn',
  '.pnpm-store',
  '.cache',
  'tmp',
  'temp',
]);

/**
 * Test, example, documentation, fixture and non-shipping tooling directories:
 * not the shipped program. `website/` and `site/` are conventionally the docs
 * or marketing site, `android/` and `ios/` hold Fastlane and CocoaPods tooling
 * in a cross-platform repository, and `experimental/` and `benchmark/` hold
 * code the repository does not ship.
 */
const TEST_DIRS = new Set([
  'test',
  'tests',
  '__tests__',
  'spec',
  'specs',
  '__specs__',
  'testdata',
  'test-data',
  'fixtures',
  '__fixtures__',
  'testing',
  'test_old',
  'test-ca',
  'e2e',
  'cypress',
  'playwright',
  'integration-tests',
  'unit-tests',
  'example',
  'examples',
  'sample',
  'samples',
  'demo',
  'demos',
  'tutorial',
  'tutorials',
  'playground',
  'sandbox',
  'quickstart',
  'cookbook',
  'template',
  'templates',
  'boilerplate',
  'starter',
  'starters',
  'showcase',
  'reference',
  'doc',
  'docs',
  'documentation',
  'wiki',
  'guide',
  'guides',
  'manual',
  'experimental',
  'experiments',
  'website',
  'site',
  'android',
  'ios',
  'fastlane',
  'benchmark',
  'benchmarks',
]);

const TEST_DIR_PART = /(?:^|[-_.])(?:test|tests|spec|specs|fixtures?|testing|examples?|samples?|demos?|docs?|benchmarks?)(?:$|[-_.])/;

const MANIFEST_FILES = new Set([
  'package.json',
  'package-lock.json',
  'npm-shrinkwrap.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'poetry.lock',
  'Pipfile.lock',
  'pyproject.toml',
  'Pipfile',
  'go.mod',
  'Cargo.lock',
  'pom.xml',
  'gradle.lockfile',
  'Gemfile.lock',
  'composer.lock',
]);

const REQUIREMENTS_FILE = /^requirements.*\.txt$/i;

function isManifestFile(name: string): boolean {
  return MANIFEST_FILES.has(name) || REQUIREMENTS_FILE.test(name);
}

/** True when a manifest sits anywhere below `dir`, so a skipped directory is reported only when it held one. */
async function holdsManifest(dir: string, depth: number, maxDepth: number): Promise<boolean> {
  if (depth > maxDepth) return false;
  let entries;
  try {
    entries = await readdir(dir, { withFileTypes: true });
  } catch {
    return false;
  }
  if (entries.some((entry) => entry.isFile() && isManifestFile(entry.name))) return true;
  for (const entry of entries) {
    if (!entry.isDirectory()) continue;
    const lower = entry.name.toLowerCase();
    if (entry.name.startsWith('.') || VENDOR_DIRS.has(lower)) continue;
    if (await holdsManifest(join(dir, entry.name), depth + 1, maxDepth)) return true;
  }
  return false;
}

async function discoverDirectories(
  root: string,
  options: ManifestDiscoveryOptions,
): Promise<{ dirs: string[]; skipped: string[] }> {
  const maxDepth = options.maxDepth ?? 8;
  const includeTests = options.includeTests === true;
  const dirs: string[] = [];
  const skipped: string[] = [];
  const queue: Array<{ path: string; rel: string; depth: number }> = [{ path: root, rel: '', depth: 0 }];

  while (queue.length > 0) {
    const current = queue.shift() as { path: string; rel: string; depth: number };
    let entries;
    try {
      entries = await readdir(current.path, { withFileTypes: true });
    } catch {
      continue;
    }
    if (entries.some((entry) => entry.isFile() && isManifestFile(entry.name))) dirs.push(current.rel);
    if (current.depth >= maxDepth) continue;

    for (const entry of entries) {
      if (!entry.isDirectory()) continue;
      const name = entry.name;
      const lower = name.toLowerCase();
      if (name.startsWith('.') || VENDOR_DIRS.has(lower)) continue;
      const rel = current.rel === '' ? name : `${current.rel}/${name}`;
      if (!includeTests && (TEST_DIRS.has(lower) || TEST_DIR_PART.test(lower))) {
        if (await holdsManifest(join(current.path, name), current.depth + 1, maxDepth)) skipped.push(rel);
        continue;
      }
      queue.push({ path: join(current.path, name), rel, depth: current.depth + 1 });
    }
  }
  return { dirs, skipped };
}

/**
 * Runs every requested adapter and merges their output.
 *
 * An adapter that throws is reported as having read nothing and failing, with the
 * error in its reason — never as an ecosystem with no packages, because those two
 * look identical in a findings list and mean opposite things.
 */
export async function readManifests(
  root: string,
  ecosystems: readonly Ecosystem[] = ECOSYSTEMS,
  options: ManifestDiscoveryOptions = {},
): Promise<ManifestReadResult> {
  const { dirs, skipped } = await discoverDirectories(root, options);
  const targets = dirs.length > 0 ? dirs : [''];
  const packages: PackageRef[] = [];
  const unresolved: UnresolvedDependency[] = [];
  const reports: AdapterReport[] = [];
  const seen = new Map<string, number>();
  const unresolvedSeen = new Set<string>();

  for (const ecosystem of ecosystems) {
    const adapter = ADAPTERS[ecosystem];
    const merged: AdapterReport = { ecosystem, files: [], packages: 0, unresolved: 0, reason: null };
    let failed = false;

    for (const rel of targets) {
      const dir = rel === '' ? root : join(root, rel);
      let output: AdapterOutput;
      try {
        output = await adapter(dir);
      } catch (error) {
        merged.reason = `the ${ecosystem} adapter failed: ${error instanceof Error ? error.message : String(error)}`;
        merged.failed = true;
        failed = true;
        continue;
      }
      const prefix = rel === '' ? '' : `${rel}/`;
      for (const file of output.report.files) merged.files.push(`${prefix}${file}`);
      for (const pkg of output.packages) {
        const key = `${pkg.ecosystem}\u0000${pkg.name}\u0000${pkg.version ?? ''}`;
        const located = { ...pkg, origin: { ...pkg.origin, file: `${prefix}${pkg.origin.file}` } };
        const existing = seen.get(key);
        if (existing !== undefined) {
          // The same package version can sit in a development-only lockfile and
          // in a shipped one. The first occurrence must not hide the runtime
          // one: a runtime appearance keeps the package judged.
          if (packages[existing]?.scope === 'development' && located.scope !== 'development') {
            packages[existing] = located;
          }
          continue;
        }
        seen.set(key, packages.length);
        packages.push(located);
      }
      for (const entry of output.unresolved) {
        const origin = { ...entry.origin, file: `${prefix}${entry.origin.file}` };
        const key = `${entry.ecosystem}\u0000${entry.name ?? ''}\u0000${entry.declaration}\u0000${origin.file}`;
        if (unresolvedSeen.has(key)) continue;
        unresolvedSeen.add(key);
        unresolved.push({ ...entry, origin });
      }
      if (output.report.reason !== null && merged.reason === null) merged.reason = output.report.reason;
    }

    merged.packages = packages.filter((pkg) => pkg.ecosystem === ecosystem).length;
    merged.unresolved = unresolved.filter((entry) => entry.ecosystem === ecosystem).length;
    if (merged.files.length > 0) merged.reason = null;
    if (failed) merged.failed = true;
    reports.push(merged);
  }

  return { packages, unresolved, reports, skipped };
}
