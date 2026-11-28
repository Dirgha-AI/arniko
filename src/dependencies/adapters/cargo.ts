/**
 * Rust: `Cargo.lock`.
 *
 * Cargo writes one `[[package]]` table per crate in the resolved graph, with a
 * `source` that says where it came from. A crate with no `source` is a path or
 * workspace member, which has no registry identity and therefore no advisory;
 * it is reported as such so the count of registry crates stays checkable.
 */

import { asString, readOptional, scanTomlTables } from './common.js';
import type { AdapterOutput, PackageRef, UnresolvedDependency } from '../types.js';

const REGISTRY_SOURCE = /^registry\+/;

export async function readCargo(root: string): Promise<AdapterOutput> {
  const packages: PackageRef[] = [];
  const unresolved: UnresolvedDependency[] = [];
  const files: string[] = [];

  const text = await readOptional(`${root}/Cargo.lock`);
  if (text !== null) {
    files.push('Cargo.lock');
    const seen = new Set<string>();

    for (const table of scanTomlTables(text, ['package'])) {
      const name = asString(table.values.name);
      const version = asString(table.values.version);
      const source = asString(table.values.source);

      if (!name) {
        unresolved.push({
          ecosystem: 'crates.io',
          name: null,
          declaration: '[[package]]',
          reason: 'malformed_entry',
          detail: 'a Cargo.lock package entry has no name',
          origin: { file: 'Cargo.lock', locator: '[[package]]' },
        });
        continue;
      }
      if (!version) {
        unresolved.push({
          ecosystem: 'crates.io',
          name,
          declaration: name,
          reason: 'missing_version',
          detail: `${name} has no version in Cargo.lock`,
          origin: { file: 'Cargo.lock', locator: name },
        });
        continue;
      }
      if (!source) {
        unresolved.push({
          ecosystem: 'crates.io',
          name,
          declaration: `${name} ${version}`,
          reason: 'non_registry_source',
          detail: `${name} ${version} is a path or workspace member with no registry source, so it has no advisory identity`,
          origin: { file: 'Cargo.lock', locator: `[[package]] ${name} ${version}` },
        });
        continue;
      }
      if (!REGISTRY_SOURCE.test(source)) {
        unresolved.push({
          ecosystem: 'crates.io',
          name,
          declaration: `${name} ${version}`,
          reason: 'non_registry_source',
          detail: `${name} ${version} comes from ${source}, which is not a registry crates.io can be matched against`,
          origin: { file: 'Cargo.lock', locator: `[[package]] ${name} ${version}` },
        });
        continue;
      }

      const key = `${name}@${version}`;
      if (seen.has(key)) continue;
      seen.add(key);
      packages.push({
        ecosystem: 'crates.io',
        name,
        version,
        purl: `pkg:cargo/${name}@${version}`,
        scope: 'runtime',
        origin: { file: 'Cargo.lock', locator: `[[package]] ${name} ${version}` },
      });
    }
  }

  const toolchain = await readOptional(`${root}/rust-toolchain.toml`);
  if (toolchain !== null) files.push('rust-toolchain.toml');

  return {
    packages,
    unresolved,
    report: {
      ecosystem: 'crates.io',
      files,
      packages: packages.length,
      unresolved: unresolved.length,
      reason: files.length === 0 ? 'no Cargo.lock in the scanned directory' : null,
    },
  };
}
