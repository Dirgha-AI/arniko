/**
 * The manifest: the signed list of what a bundle carries.
 *
 * `manifest.json` is canonical JSON plus one newline, so the bytes that were
 * signed are the bytes on disk and a verifier never re-serialises before
 * checking. Every field is validated on read: a manifest with a duplicate path,
 * a digest that is not a SHA-256, or a resource that is not among the files is
 * refused, because a lenient reader is how a bundle gets to describe itself as
 * something it is not.
 */

import { createHash } from 'node:crypto';
import { canonicalJson } from '../contract/canonical.js';
import { normaliseEntryPath } from './archive.js';
import {
  BUNDLE_FILE_KINDS,
  BUNDLE_FORMAT,
  BundleError,
  type BundleFile,
  type BundleFileKind,
  type BundleManifest,
  type BundleResourcePaths,
} from './types.js';

/** Lowercase hex SHA-256 of exact bytes. */
export function sha256Hex(data: Buffer | string): string {
  return createHash('sha256').update(data).digest('hex');
}

/** The exact bytes written to `manifest.json` and signed. */
export function manifestBytes(manifest: BundleManifest): Buffer {
  return Buffer.from(`${canonicalJson(manifest)}\n`, 'utf8');
}

/** An empty resource block, for a bundle that carries no resource of a kind. */
export function emptyResources(): BundleResourcePaths {
  return { rules: [], databases: [], secretsPack: null, feeds: null, sbom: null };
}

function requireString(value: unknown, field: string, issues: string[]): string | null {
  if (typeof value !== 'string' || value === '') {
    issues.push(`${field} must be a non-empty string`);
    return null;
  }
  return value;
}

function requirePath(value: unknown, field: string, issues: string[]): string | null {
  if (typeof value !== 'string' || value === '') {
    issues.push(`${field} must be a non-empty path`);
    return null;
  }
  try {
    return normaliseEntryPath(value);
  } catch (error) {
    issues.push(`${field} '${value}' is not a safe bundle path: ${error instanceof Error ? error.message : String(error)}`);
    return null;
  }
}

function readFile(value: unknown, index: number, issues: string[]): BundleFile | null {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    issues.push(`files[${index}] is not an object`);
    return null;
  }
  const record = value as Record<string, unknown>;
  const path = requirePath(record['path'], `files[${index}].path`, issues);
  const kind = record['kind'];
  if (typeof kind !== 'string' || !(BUNDLE_FILE_KINDS as readonly string[]).includes(kind)) {
    issues.push(`files[${index}].kind '${String(kind)}' is not one of ${BUNDLE_FILE_KINDS.join(', ')}`);
  }
  const size = record['size'];
  if (typeof size !== 'number' || !Number.isSafeInteger(size) || size < 0) {
    issues.push(`files[${index}].size must be a non-negative integer`);
  }
  const sha256 = record['sha256'];
  if (typeof sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(sha256)) {
    issues.push(`files[${index}].sha256 must be 64 lowercase hex characters`);
  }
  const mode = record['mode'] ?? 0o644;
  if (typeof mode !== 'number' || !Number.isInteger(mode) || mode < 0 || mode > 0o777) {
    issues.push(`files[${index}].mode must be an integer between 0 and 0o777`);
  }
  if (path === null || typeof kind !== 'string' || typeof size !== 'number' || typeof sha256 !== 'string' || typeof mode !== 'number') {
    return null;
  }
  return { path, kind: kind as BundleFileKind, size, sha256, mode };
}

function readResourceList(value: unknown, field: string, issues: string[]): string[] {
  if (value === undefined) return [];
  if (!Array.isArray(value)) {
    issues.push(`${field} must be a list`);
    return [];
  }
  const paths: string[] = [];
  for (const [index, entry] of value.entries()) {
    const path = requirePath(entry, `${field}[${index}]`, issues);
    if (path !== null && !paths.includes(path)) paths.push(path);
  }
  return paths;
}

function readResourcePath(value: unknown, field: string, issues: string[]): string | null {
  if (value === undefined || value === null) return null;
  return requirePath(value, field, issues);
}

/**
 * Parse and validate manifest bytes.
 *
 * Throws a `BundleError` that names every field that is wrong. An unknown
 * `format` is refused before the rest is read, because a newer format may give
 * an old field a new meaning.
 */
export function parseManifest(bytes: Buffer): BundleManifest {
  let raw: unknown;
  try {
    raw = JSON.parse(bytes.toString('utf8'));
  } catch (error) {
    throw new BundleError(`the manifest is not JSON: ${error instanceof Error ? error.message : String(error)}`, [
      { code: 'manifest_invalid', message: 'manifest.json does not parse' },
    ]);
  }
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new BundleError('the manifest is not an object', [{ code: 'manifest_invalid', message: 'manifest.json is not an object' }]);
  }
  const record = raw as Record<string, unknown>;
  const format = record['format'];
  if (typeof format !== 'string') {
    throw new BundleError('the manifest has no format', [{ code: 'manifest_invalid', message: 'format is missing' }]);
  }
  if (format !== BUNDLE_FORMAT) {
    throw new BundleError(`this build reads ${BUNDLE_FORMAT}, and the bundle says ${format}`, [
      { code: 'format_unsupported', message: `format ${format} is not ${BUNDLE_FORMAT}` },
    ]);
  }

  const issues: string[] = [];
  const arnikoVersion = requireString(record['arnikoVersion'], 'arnikoVersion', issues) ?? '0.0.0';
  const createdAtRaw = record['createdAt'];
  let createdAt: string | null = null;
  if (createdAtRaw !== null && createdAtRaw !== undefined) {
    if (typeof createdAtRaw !== 'string' || Number.isNaN(Date.parse(createdAtRaw))) {
      issues.push('createdAt must be an ISO-8601 string or null');
    } else {
      createdAt = createdAtRaw;
    }
  }

  const filesRaw = record['files'];
  const files: BundleFile[] = [];
  if (!Array.isArray(filesRaw) || filesRaw.length === 0) {
    issues.push('files must be a non-empty list');
  } else {
    const seen = new Set<string>();
    for (const [index, value] of filesRaw.entries()) {
      const file = readFile(value, index, issues);
      if (file === null) continue;
      if (seen.has(file.path)) issues.push(`files names ${file.path} twice`);
      seen.add(file.path);
      files.push(file);
    }
    for (let index = 1; index < files.length; index += 1) {
      if ((files[index - 1]?.path ?? '') > (files[index]?.path ?? '')) {
        issues.push('files is not sorted by path');
        break;
      }
    }
  }

  const resourcesRaw = record['resources'];
  const resources = emptyResources();
  if (resourcesRaw !== undefined) {
    if (typeof resourcesRaw !== 'object' || resourcesRaw === null || Array.isArray(resourcesRaw)) {
      issues.push('resources must be an object');
    } else {
      const block = resourcesRaw as Record<string, unknown>;
      resources.rules = readResourceList(block['rules'], 'resources.rules', issues);
      resources.databases = readResourceList(block['databases'], 'resources.databases', issues);
      resources.secretsPack = readResourcePath(block['secretsPack'], 'resources.secretsPack', issues);
      resources.feeds = readResourcePath(block['feeds'], 'resources.feeds', issues);
      resources.sbom = readResourcePath(block['sbom'], 'resources.sbom', issues);
    }
  }

  const known = (path: string): boolean => files.some((file) => file.path === path || file.path.startsWith(`${path}/`));
  for (const resource of [
    ...resources.rules,
    ...resources.databases,
    ...(resources.secretsPack === null ? [] : [resources.secretsPack]),
    ...(resources.feeds === null ? [] : [resources.feeds]),
    ...(resources.sbom === null ? [] : [resources.sbom]),
  ]) {
    if (!known(resource)) issues.push(`resource ${resource} is not one of the manifest's files`);
  }

  if (issues.length > 0) {
    throw new BundleError(`the manifest is invalid:\n${issues.join('\n')}`, issues.map((message) => ({ code: 'manifest_invalid' as const, message })));
  }
  return { format: BUNDLE_FORMAT, arnikoVersion, createdAt, resources, files };
}
