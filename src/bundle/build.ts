/**
 * Building the archive: inputs in, one signed bundle out.
 *
 * Every source is copied byte for byte, hashed as it is copied, and written into
 * a sorted archive. Nothing is transformed on the way in. A bundle that rewrote
 * a rule file would be a bundle whose manifest describes something other than
 * what the scanner reads.
 *
 * The manifest is signed over its exact bytes, and the signature and signer key
 * travel beside it. `createdAt` is null unless the caller sets it, so two builds
 * of the same inputs produce the same archive and an operator can diff them.
 */

import { lstatSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import { writeArchive, normaliseEntryPath, type ArchiveEntry } from './archive.js';
import { publicKeyHex, signBytes } from './keys.js';
import { emptyResources, manifestBytes, sha256Hex } from './manifest.js';
import {
  BUNDLE_FORMAT,
  MANIFEST_NAME,
  SIGNATURE_NAME,
  SIGNER_KEY_NAME,
  BundleError,
  type BundleFile,
  type BundleFileKind,
  type BundleManifest,
} from './types.js';

/** One thing to put in the bundle: a file or a directory and where it lands. */
export interface BundleSource {
  source: string;
  /** Bundle path. Defaults to a kind-specific directory plus the source's name. */
  path?: string;
}

export interface BuildBundleOptions {
  /** The archive to write. */
  out: string;
  privateKey: import('node:crypto').KeyObject;
  arnikoVersion: string;
  /** Arbitrary binary assets: scanner binaries, wasm, completions. */
  assets?: BundleSource[];
  /** Rule packs, applied by the engines that read them. */
  rules?: BundleSource[];
  /** Advisory database files, read by the offline dependency scan. */
  databases?: BundleSource[];
  /** The exploit-feed cache directory. */
  feeds?: BundleSource;
  /** The credential pack the in-process secret scanner reads. */
  secretsPack?: BundleSource;
  /** The SBOM that describes the bundle. */
  sbom?: BundleSource;
  /** ISO-8601, or null for a reproducible build. Defaults to null. */
  createdAt?: string | null;
  /** Gzip the tar. On by default. */
  gzip?: boolean;
}

export interface BuildBundleResult {
  archive: string;
  bytes: number;
  manifest: BundleManifest;
}

interface Collected {
  path: string;
  kind: BundleFileKind;
  data: Buffer;
  mode: number;
}

function collect(source: string, bundlePathInput: string, kind: BundleFileKind, out: Collected[]): void {
  const bundlePath = normaliseEntryPath(bundlePathInput);
  const absolute = resolve(source);
  let stat: ReturnType<typeof lstatSync>;
  try {
    stat = lstatSync(absolute);
  } catch {
    throw new BundleError(`the bundle input ${source} is not there`);
  }
  if (stat.isSymbolicLink()) {
    throw new BundleError(`${source} is a symbolic link; a bundle carries the bytes it names, not a link to them`);
  }
  if (stat.isDirectory()) {
    const names = readdirSync(absolute).sort();
    if (names.length === 0) {
      throw new BundleError(`${source} is an empty directory, so it would add no file to the bundle`);
    }
    for (const name of names) collect(join(absolute, name), `${bundlePath}/${name}`, kind, out);
    return;
  }
  if (!stat.isFile()) {
    throw new BundleError(`${source} is neither a file nor a directory`);
  }
  out.push({ path: bundlePath, kind, data: readFileSync(absolute), mode: stat.mode & 0o777 });
}

function defaultPath(prefix: string, source: string): string {
  return `${prefix}/${basename(resolve(source))}`;
}

/**
 * Build one bundle.
 *
 * The archive is written whole or not at all: the caller gets a path only after
 * the signature and the manifest are in it.
 */
export function buildBundle(options: BuildBundleOptions): BuildBundleResult {
  const collected: Collected[] = [];
  const resources = emptyResources();

  for (const asset of options.assets ?? []) {
    collect(asset.source, asset.path ?? defaultPath('assets', asset.source), 'asset', collected);
  }
  for (const rule of options.rules ?? []) {
    const path = normaliseEntryPath(rule.path ?? defaultPath('rules', rule.source));
    collect(rule.source, path, 'rules', collected);
    resources.rules.push(path);
  }
  for (const database of options.databases ?? []) {
    const path = normaliseEntryPath(database.path ?? defaultPath('databases', database.source));
    collect(database.source, path, 'database', collected);
    resources.databases.push(path);
  }
  if (options.feeds) {
    const path = normaliseEntryPath(options.feeds.path ?? 'feeds');
    collect(options.feeds.source, path, 'feeds', collected);
    resources.feeds = path;
  }
  if (options.secretsPack) {
    const path = normaliseEntryPath(options.secretsPack.path ?? defaultPath('rules/secrets', options.secretsPack.source));
    collect(options.secretsPack.source, path, 'rules', collected);
    resources.secretsPack = path;
  }
  if (options.sbom) {
    const path = normaliseEntryPath(options.sbom.path ?? defaultPath('sbom', options.sbom.source));
    collect(options.sbom.source, path, 'sbom', collected);
    resources.sbom = path;
  }

  if (collected.length === 0) {
    throw new BundleError('the bundle would be empty; name at least one rule, database, feed, SBOM or asset');
  }

  const byPath = new Map<string, Collected>();
  for (const entry of collected) {
    if (entry.path === MANIFEST_NAME || entry.path === SIGNATURE_NAME || entry.path === SIGNER_KEY_NAME) {
      throw new BundleError(`${entry.path} is reserved for the manifest and its signature`);
    }
    const previous = byPath.get(entry.path);
    if (previous !== undefined) {
      throw new BundleError(`${entry.path} would be written twice, from two different inputs`);
    }
    byPath.set(entry.path, entry);
  }

  const files: BundleFile[] = [...byPath.values()]
    .sort((left, right) => (left.path < right.path ? -1 : left.path > right.path ? 1 : 0))
    .map((entry) => ({ path: entry.path, kind: entry.kind, size: entry.data.length, sha256: sha256Hex(entry.data), mode: entry.mode }));

  const manifest: BundleManifest = {
    format: BUNDLE_FORMAT,
    arnikoVersion: options.arnikoVersion,
    createdAt: options.createdAt ?? null,
    resources: {
      rules: [...new Set(resources.rules)].sort(),
      databases: [...new Set(resources.databases)].sort(),
      secretsPack: resources.secretsPack,
      feeds: resources.feeds,
      sbom: resources.sbom,
    },
    files,
  };

  const bytes = manifestBytes(manifest);
  const signature = signBytes(bytes, options.privateKey);
  const entries: ArchiveEntry[] = [...byPath.values()].map((entry) => ({ path: entry.path, data: entry.data, mode: entry.mode }));
  entries.push({ path: MANIFEST_NAME, data: bytes });
  entries.push({ path: SIGNATURE_NAME, data: Buffer.from(`${signature.toString('base64')}\n`, 'utf8') });
  entries.push({ path: SIGNER_KEY_NAME, data: Buffer.from(`${publicKeyHex(options.privateKey)}\n`, 'utf8') });

  const archive = writeArchive(entries, options.gzip === false ? { gzip: false } : {});
  mkdirSync(dirname(resolve(options.out)), { recursive: true });
  writeFileSync(options.out, archive);
  return { archive: options.out, bytes: archive.length, manifest };
}
