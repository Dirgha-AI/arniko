/**
 * The parity corpus pinned by content: `benchmark/parity/manifest.json`.
 *
 * Every file under `cases/` is listed with its SHA-256. The manifest is checked
 * in both directions before anything scans: a listed file whose bytes changed,
 * a listed file that is gone, and a file on disk that nobody listed are all
 * problems. A corpus that silently gained or lost a file would move the
 * benchmark's numbers without moving its labels, which is the drift this
 * exists to stop.
 *
 * The digest is over the sorted (path, hash) pairs, so it changes when a
 * fixture changes and not when a checkout's mtimes do.
 */

import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import type { ManifestFile, ManifestLoad, ParityManifest } from './types.js';

export const MANIFEST_FILE = 'manifest.json';
const MANIFEST_SCHEMA = 'arniko.parity-manifest/1';
const CASES_DIRECTORY = 'cases';
const SHA256 = /^[0-9a-f]{64}$/;

export function sha256(bytes: Buffer | string): string {
  return createHash('sha256').update(bytes).digest('hex');
}

/** Every file under a directory, as paths relative to it, sorted, with `/` separators. */
export function walkFiles(root: string): string[] {
  const out: string[] = [];
  const walk = (directory: string): void => {
    for (const entry of readdirSync(directory, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const full = join(directory, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.isFile()) out.push(relative(root, full).split(sep).join('/'));
    }
  };
  walk(root);
  return out.sort();
}

/** The digest of a manifest's file list: order-independent, content-addressed. */
export function manifestDigest(files: ManifestFile[]): string {
  const canonical = [...files].sort((a, b) => a.path.localeCompare(b.path)).map((entry) => `${entry.path}\0${entry.sha256}\n`).join('');
  return `sha256:${sha256(canonical)}`;
}

function readManifestJson(root: string): { manifest: ParityManifest | null; problems: string[] } {
  const file = join(root, MANIFEST_FILE);
  if (!existsSync(file)) return { manifest: null, problems: [`${MANIFEST_FILE}: missing`] };
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(file, 'utf8'));
  } catch (error) {
    return { manifest: null, problems: [`${MANIFEST_FILE}: not JSON: ${error instanceof Error ? error.message : String(error)}`] };
  }
  const problems: string[] = [];
  const manifest = raw as Partial<ParityManifest>;
  if (manifest.schema !== MANIFEST_SCHEMA) problems.push(`${MANIFEST_FILE}: schema must be '${MANIFEST_SCHEMA}'`);
  if (typeof manifest.corpus !== 'string' || manifest.corpus === '') problems.push(`${MANIFEST_FILE}: corpus must be a non-empty string`);
  if (typeof manifest.version !== 'string' || manifest.version === '') problems.push(`${MANIFEST_FILE}: version must be a non-empty string`);
  if (!Array.isArray(manifest.files)) {
    problems.push(`${MANIFEST_FILE}: files must be an array`);
    return { manifest: null, problems };
  }
  const seen = new Set<string>();
  for (const [index, entry] of manifest.files.entries()) {
    if (!entry || typeof entry.path !== 'string' || typeof entry.sha256 !== 'string') {
      problems.push(`${MANIFEST_FILE}: files[${index}] must hold path and sha256 strings`);
      continue;
    }
    if (entry.path.startsWith('/') || entry.path.split('/').includes('..') || entry.path.includes('\\')) {
      problems.push(`${MANIFEST_FILE}: files[${index}] path '${entry.path}' must be relative and stay inside the corpus`);
    }
    if (!SHA256.test(entry.sha256)) problems.push(`${MANIFEST_FILE}: files[${index}] ('${entry.path}') sha256 is not a lowercase hex digest`);
    if (seen.has(entry.path)) problems.push(`${MANIFEST_FILE}: '${entry.path}' is listed twice`);
    seen.add(entry.path);
  }
  return { manifest: problems.length === 0 ? (manifest as ParityManifest) : null, problems };
}

/** The files the manifest is responsible for: everything under `cases/`. */
function corpusFiles(root: string): string[] {
  const cases = join(root, CASES_DIRECTORY);
  if (!existsSync(cases)) return [];
  return walkFiles(cases).map((path) => `${CASES_DIRECTORY}/${path}`);
}

/**
 * Reads and verifies the manifest against the corpus on disk.
 *
 * `problems` is everything wrong at once, and `files` is only meaningful when
 * it is empty; a caller that scores a corpus with a bad manifest has scored
 * something other than what its labels describe.
 */
export function loadManifest(root: string): ManifestLoad {
  const { manifest, problems } = readManifestJson(root);
  if (!manifest) {
    return { manifest: { schema: MANIFEST_SCHEMA, corpus: '', version: '', files: [] }, digest: '', problems };
  }

  const onDisk = corpusFiles(root);
  const listed = new Map(manifest.files.map((entry) => [entry.path, entry.sha256]));
  for (const path of onDisk) {
    const digest = listed.get(path);
    if (digest === undefined) {
      problems.push(`${path}: on disk but not in ${MANIFEST_FILE}; run --write-manifest after adding a fixture`);
      continue;
    }
    let actual: string;
    try {
      actual = sha256(readFileSync(join(root, path)));
    } catch (error) {
      problems.push(`${path}: unreadable: ${error instanceof Error ? error.message : String(error)}`);
      continue;
    }
    if (actual !== digest) problems.push(`${path}: sha256 is ${actual}, the manifest says ${digest}`);
  }
  for (const path of listed.keys()) {
    if (!onDisk.includes(path)) problems.push(`${path}: in ${MANIFEST_FILE} but not on disk`);
  }

  return { manifest, digest: manifestDigest(manifest.files), problems };
}

/**
 * Rewrites the manifest from the corpus on disk.
 *
 * Metadata the file carries about the corpus itself is preserved; only the file
 * list is regenerated, so this cannot rename the corpus by accident.
 */
export function writeManifest(root: string): ParityManifest {
  const file = join(root, MANIFEST_FILE);
  const existing = existsSync(file) ? (JSON.parse(readFileSync(file, 'utf8')) as Partial<ParityManifest>) : {};
  const manifest: ParityManifest = {
    schema: MANIFEST_SCHEMA,
    corpus: typeof existing.corpus === 'string' && existing.corpus !== '' ? existing.corpus : 'arniko-parity',
    version: typeof existing.version === 'string' && existing.version !== '' ? existing.version : '1.0.0',
    files: corpusFiles(root).map((path) => ({ path, sha256: sha256(readFileSync(join(root, path))) })),
  };
  writeFileSync(file, `${JSON.stringify(manifest, null, 2)}\n`);
  return manifest;
}

/** True when a path is a directory, without throwing on a missing one. */
export function isDirectory(path: string): boolean {
  try {
    return statSync(path).isDirectory();
  } catch {
    return false;
  }
}
