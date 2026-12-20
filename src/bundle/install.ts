/**
 * Installing a bundle: verify first, then write, then rename.
 *
 * The archive is checked whole before a byte reaches the destination. The files
 * are written into a staging directory beside it and the directory is renamed
 * into place, so an interrupted install leaves either the old tree or nothing,
 * never a half-written bundle whose manifest describes files that are not
 * there. The permission bits come from the signed manifest, not from the tar
 * header, so an archive cannot make a data file executable.
 */

import { existsSync, mkdirSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import { randomUUID } from 'node:crypto';
import { bundleEnvironment, renderBundleEnvironment, resolveBundleResources, type ResolvedBundle } from './resources.js';
import { describeIssues, BundleError, type BundleManifest } from './types.js';
import { verifyBundle, type VerifyBundleOptions } from './verify.js';

export interface InstallBundleOptions extends VerifyBundleOptions {
  /** The directory the bundle becomes. */
  dest: string;
  /** Replace an existing directory. Off by default, and the old tree is kept until the rename. */
  force?: boolean;
}

export interface InstallBundleResult {
  dir: string;
  manifest: BundleManifest;
  resources: ResolvedBundle;
  environment: Record<string, string>;
}

/**
 * Install one archive.
 *
 * Throws a `BundleError` carrying every verification issue when the bundle is
 * refused. Nothing is written in that case.
 */
export function installBundle(archive: Buffer, options: InstallBundleOptions): InstallBundleResult {
  const dest = resolve(options.dest);
  const verification = verifyBundle(archive, { trustedKeys: options.trustedKeys });
  if (!verification.ok || verification.manifest === null) {
    throw new BundleError(`the bundle was refused:\n${describeIssues(verification.issues)}`, verification.issues);
  }
  if (existsSync(dest) && !options.force) {
    throw new BundleError(`${dest} already exists; pass --force to replace it`);
  }

  const staging = join(dirname(dest), `.${basename(dest)}.staging-${randomUUID()}`);
  mkdirSync(staging, { recursive: true });
  try {
    const manifest = verification.manifest;
    const byPath = new Map(manifest.files.map((file) => [file.path, file]));
    for (const [path, data] of verification.entries) {
      const target = join(staging, path);
      mkdirSync(dirname(target), { recursive: true });
      const mode = byPath.get(path)?.mode ?? 0o644;
      writeFileSync(target, data, { mode });
    }
    // A directory that has just been installed is verified by its own manifest
    // from then on: the signature and signer key stay beside it for an auditor,
    // and `resolveBundleResources` re-checks every digest on each use.
    if (existsSync(dest)) rmSync(dest, { recursive: true, force: true });
    renameSync(staging, dest);
  } catch (error) {
    rmSync(staging, { recursive: true, force: true });
    throw error;
  }

  const resources = resolveBundleResources(dest);
  const environment = bundleEnvironment(resources);
  writeFileSync(join(dest, 'bundle.env'), renderBundleEnvironment(environment), { mode: 0o644 });
  return { dir: dest, manifest: resources.manifest, resources, environment };
}
