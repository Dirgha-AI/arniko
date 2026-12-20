/**
 * Reading an installed bundle, strictly from its own directory.
 *
 * An air-gapped install has no registry to fall back on, so every resource a
 * scan needs must be named by the signed manifest and present on disk. This
 * module is the only reader: it resolves each path under the bundle root,
 * refuses one that escapes it, and checks the bytes against the digest the
 * manifest recorded. A missing or altered rule pack is an error that names the
 * path, never a silent fallback to an empty rule set.
 *
 * The environment block is how the existing CLI settings receive those paths:
 * `OPENGREP_RULES` for the SAST packs, `ARNIKO_SECRET_PACK` for the credential
 * pack, `ARNIKO_FEED_CACHE` for the exploit feeds and `ARNIKO_ADVISORY_DB` for
 * the offline dependency scan.
 */

import { existsSync, readFileSync, statSync } from 'node:fs';
import { join, resolve, sep } from 'node:path';
import { parseManifest, sha256Hex } from './manifest.js';
import { BundleError, MANIFEST_NAME, type BundleIssue, type BundleManifest } from './types.js';

export interface ResolvedBundle {
  root: string;
  manifest: BundleManifest;
  /** Absolute rule paths, under the root. */
  rules: string[];
  /** Absolute advisory database paths, under the root. */
  databases: string[];
  /** Absolute credential-pack path, or null when the bundle carries none. */
  secretsPack: string | null;
  /** Absolute feed cache directory, or null. */
  feeds: string | null;
  /** Absolute SBOM path, or null. */
  sbom: string | null;
}

/** The environment variables the rest of the CLI already reads, set from the bundle. */
export function bundleEnvironment(resolved: ResolvedBundle): Record<string, string> {
  const env: Record<string, string> = {};
  if (resolved.rules.length > 0) env['OPENGREP_RULES'] = resolved.rules.join(',');
  if (resolved.secretsPack !== null) env['ARNIKO_SECRET_PACK'] = resolved.secretsPack;
  if (resolved.feeds !== null) env['ARNIKO_FEED_CACHE'] = resolved.feeds;
  if (resolved.databases.length > 0) env['ARNIKO_ADVISORY_DB'] = resolved.databases[0] as string;
  return env;
}

/** A shell block an operator can `source` in the air-gapped shell. */
export function renderBundleEnvironment(env: Record<string, string>): string {
  const quote = (value: string): string => `'${value.replaceAll("'", `'\\''`)}'`;
  return `${Object.entries(env)
    .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0))
    .map(([name, value]) => `export ${name}=${quote(value)}`)
    .join('\n')}\n`;
}

function under(root: string, path: string): string {
  const absolute = resolve(root, path);
  if (absolute !== root && !absolute.startsWith(root + sep)) {
    throw new BundleError(`${path} resolves outside the bundle root ${root}`);
  }
  return absolute;
}

/**
 * Resolve every resource the manifest names, and prove the bytes are the ones
 * that were signed.
 *
 * The signature is checked when the bundle is installed (`installBundle`); on
 * every later use this re-checks the manifest's digests, which is what catches a
 * file changed after install. A tampered manifest is caught too, because it no
 * longer matches its own signature and the caller installed only a verified one.
 */
export function resolveBundleResources(rootInput: string): ResolvedBundle {
  const root = resolve(rootInput);
  let stat: ReturnType<typeof statSync>;
  try {
    stat = statSync(root);
  } catch {
    throw new BundleError(`the bundle root ${root} is not there`);
  }
  if (!stat.isDirectory()) throw new BundleError(`the bundle root ${root} is not a directory`);

  const manifestPath = join(root, MANIFEST_NAME);
  if (!existsSync(manifestPath)) {
    throw new BundleError(`${manifestPath} is not there, so ${root} is not an installed bundle`, [
      { code: 'manifest_missing', path: MANIFEST_NAME, message: 'the bundle root has no manifest.json' },
    ]);
  }
  const manifest = parseManifest(readFileSync(manifestPath));
  const issues: BundleIssue[] = [];

  const check = (path: string, field: string): string => {
    const absolute = under(root, path);
    if (!existsSync(absolute)) {
      issues.push({ code: 'resource_missing', path, message: `${field} names it and the bundle does not hold it` });
      return absolute;
    }
    const covered = manifest.files.filter((file) => file.path === path || file.path.startsWith(`${path}/`));
    if (covered.length === 0) {
      issues.push({ code: 'resource_missing', path, message: `${field} names it and no manifest file is under it` });
      return absolute;
    }
    for (const file of covered) {
      const filePath = under(root, file.path);
      try {
        const data = readFileSync(filePath);
        const digest = sha256Hex(data);
        if (digest !== file.sha256 || data.length !== file.size) {
          issues.push({
            code: 'file_hash_mismatch',
            path: file.path,
            message: `the manifest recorded ${file.size} bytes at sha256:${file.sha256} and the bundle holds ${data.length} at sha256:${digest}`,
          });
        }
      } catch (error) {
        issues.push({ code: 'resource_missing', path: file.path, message: `it could not be read: ${error instanceof Error ? error.message : String(error)}` });
      }
    }
    return absolute;
  };

  const rules = manifest.resources.rules.map((path) => check(path, 'resources.rules'));
  const databases = manifest.resources.databases.map((path) => check(path, 'resources.databases'));
  const secretsPack = manifest.resources.secretsPack === null ? null : check(manifest.resources.secretsPack, 'resources.secretsPack');
  const feeds = manifest.resources.feeds === null ? null : check(manifest.resources.feeds, 'resources.feeds');
  const sbom = manifest.resources.sbom === null ? null : check(manifest.resources.sbom, 'resources.sbom');

  if (issues.length > 0) {
    throw new BundleError(`the bundle at ${root} is not usable:\n${issues.map((issue) => `${issue.code} ${issue.path ?? ''}: ${issue.message}`).join('\n')}`, issues);
  }

  // Every manifest file must be present, not only the ones a resource names:
  // an archive missing an asset is still an incomplete install, and the manifest
  // is the only list of what complete means.
  for (const file of manifest.files) {
    if (!existsSync(under(root, file.path))) {
      issues.push({ code: 'file_missing', path: file.path, message: 'the manifest lists it and the bundle does not hold it' });
    }
  }
  if (issues.length > 0) {
    throw new BundleError(`the bundle at ${root} is not usable:\n${issues.map((issue) => `${issue.code} ${issue.path ?? ''}: ${issue.message}`).join('\n')}`, issues);
  }

  return { root, manifest, rules, databases, secretsPack, feeds, sbom };
}
