/**
 * The adapter registry: one reader per ecosystem, and one place that decides
 * what a scan of a directory yields when several lockfiles describe the same
 * package.
 */

import { ECOSYSTEMS, type Ecosystem } from '../ecosystems.js';
import type { AdapterOutput, AdapterReport, PackageRef, UnresolvedDependency } from '../types.js';
import { readCargo } from './cargo.js';
import { readGo } from './go.js';
import { readNpm } from './npm.js';
import { readPypi } from './pypi.js';

export type Adapter = (root: string) => Promise<AdapterOutput>;

export const ADAPTERS: Record<Ecosystem, Adapter> = {
  npm: readNpm,
  PyPI: readPypi,
  Go: readGo,
  'crates.io': readCargo,
};

export interface ManifestReadResult {
  packages: PackageRef[];
  unresolved: UnresolvedDependency[];
  reports: AdapterReport[];
}

/**
 * Runs every requested adapter and merges their output.
 *
 * An adapter that throws is reported as having read nothing and failing, with the
 * error in its reason — never as an ecosystem with no packages, because those two
 * look identical in a findings list and mean opposite things.
 */
export async function readManifests(root: string, ecosystems: readonly Ecosystem[] = ECOSYSTEMS): Promise<ManifestReadResult> {
  const packages: PackageRef[] = [];
  const unresolved: UnresolvedDependency[] = [];
  const reports: AdapterReport[] = [];
  const seen = new Set<string>();

  for (const ecosystem of ecosystems) {
    const adapter = ADAPTERS[ecosystem];
    let output: AdapterOutput;
    try {
      output = await adapter(root);
    } catch (error) {
      reports.push({
        ecosystem,
        files: [],
        packages: 0,
        unresolved: 0,
        reason: `the ${ecosystem} adapter failed: ${error instanceof Error ? error.message : String(error)}`,
        failed: true,
      });
      continue;
    }

    for (const pkg of output.packages) {
      const key = `${pkg.ecosystem}\u0000${pkg.name}\u0000${pkg.version ?? ''}`;
      if (seen.has(key)) continue;
      seen.add(key);
      packages.push(pkg);
    }
    unresolved.push(...output.unresolved);
    reports.push(output.report);
  }

  return { packages, unresolved, reports };
}
