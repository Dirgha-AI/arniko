/**
 * Finding the files worth reading.
 *
 * A deployment context is small: a handful of manifests, maybe a compose file,
 * the Dockerfiles that build the images. The walk therefore skips the
 * directories that never hold them (`node_modules`, build output, caches) and
 * caps depth, then reads only files that can be one of those three things.
 *
 * A file that is too large, cannot be read, or is a Helm template that has not
 * been rendered is reported in `skipped` rather than dropped: an unread manifest
 * is a reason the answer is incomplete, and the caller must be able to say so.
 */

import type { Dirent } from 'node:fs';
import { readdir, readFile, stat } from 'node:fs/promises';
import { basename, join, relative, sep } from 'node:path';
import { isComposeFile } from './compose.js';
import { isDockerfile } from './dockerfile.js';
import type { SkippedFile } from './types.js';

const IGNORED_DIRECTORIES = new Set([
  'node_modules',
  '.git',
  '.hg',
  '.svn',
  'dist',
  'build',
  'out',
  'coverage',
  'target',
  'vendor',
  '.venv',
  'venv',
  '__pycache__',
  '.next',
  '.nuxt',
  '.svelte-kit',
  '.turbo',
  '.cache',
  '.terraform',
  '.gradle',
  '.idea',
  '.vscode',
  'tmp',
  'bin',
  'obj',
]);

const MAX_DEPTH = 10;
const MAX_FILE_BYTES = 1024 * 1024;
const MAX_JSON_BYTES = 256 * 1024;

/** A JSON file is only read for Kubernetes when its name suggests Kubernetes. */
const KUBERNETES_JSON = /(k8s|kubernetes|manifest|deployment|statefulset|daemonset|ingress|service)[\w.-]*\.json$/i;

export interface TextFile {
  manifest: string;
  text: string;
}

export interface Discovered {
  root: string;
  yaml: TextFile[];
  compose: TextFile[];
  dockerfiles: TextFile[];
  /** Every directory under the root, keyed by its name, valued by relative paths, sorted. */
  directories: Map<string, string[]>;
  /** Name and directory of every package.json found, used to match images to code. */
  packages: Array<{ name: string; path: string }>;
  skipped: SkippedFile[];
  warnings: string[];
}

export async function discover(root: string): Promise<Discovered> {
  const { files, directories } = await walk(root);
  const discovered: Discovered = {
    root,
    yaml: [],
    compose: [],
    dockerfiles: [],
    directories: new Map(),
    packages: [],
    skipped: [],
    warnings: [],
  };

  for (const directory of directories) {
    const name = basename(directory).toLowerCase();
    const existing = discovered.directories.get(name) ?? [];
    existing.push(directory);
    discovered.directories.set(name, existing);
  }
  for (const paths of discovered.directories.values()) paths.sort();

  for (const manifest of files.sort()) {
    const name = basename(manifest);
    if (isComposeFile(manifest)) {
      const text = await read(manifest, root, discovered.skipped, MAX_FILE_BYTES);
      if (text !== null) discovered.compose.push({ manifest, text });
      continue;
    }
    if (isDockerfile(manifest)) {
      const text = await read(manifest, root, discovered.skipped, MAX_FILE_BYTES);
      if (text !== null) discovered.dockerfiles.push({ manifest, text });
      continue;
    }
    if (name === 'package.json') {
      const text = await read(manifest, root, discovered.skipped, MAX_JSON_BYTES);
      if (text !== null) {
        const parsed = safeJson(text);
        const packageName = parsed && typeof parsed['name'] === 'string' ? parsed['name'] : null;
        if (packageName) {
          discovered.packages.push({ name: packageName, path: directoryOf(manifest) });
        }
      }
      continue;
    }
    if (/\.ya?ml$/i.test(name)) {
      const text = await read(manifest, root, discovered.skipped, MAX_FILE_BYTES);
      if (text !== null) discovered.yaml.push({ manifest, text });
      continue;
    }
    if (KUBERNETES_JSON.test(name)) {
      const text = await read(manifest, root, discovered.skipped, MAX_JSON_BYTES);
      if (text !== null && text.includes('"apiVersion"')) discovered.yaml.push({ manifest, text });
    }
  }

  discovered.packages.sort((left, right) => left.name.localeCompare(right.name));
  return discovered;
}

async function walk(root: string): Promise<{ files: string[]; directories: string[] }> {
  const files: string[] = [];
  const directories: string[] = [''];

  const visit = async (directory: string, depth: number): Promise<void> => {
    if (depth > MAX_DEPTH) return;
    let entries: Dirent[];
    try {
      entries = await readdir(join(root, directory), { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const path = directory === '' ? entry.name : `${directory}/${entry.name}`;
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        if (IGNORED_DIRECTORIES.has(entry.name.toLowerCase())) continue;
        directories.push(path);
        await visit(path, depth + 1);
        continue;
      }
      if (entry.isFile()) files.push(path);
    }
  };

  await visit('', 0);
  return { files, directories };
}

async function read(
  manifest: string,
  root: string,
  skipped: SkippedFile[],
  limit: number
): Promise<string | null> {
  const absolute = join(root, manifest);
  try {
    const info = await stat(absolute);
    if (info.size > limit) {
      skipped.push({ manifest, reason: `larger than ${Math.round(limit / 1024)} KiB, so it was not read` });
      return null;
    }
    const text = await readFile(absolute, 'utf8');
    if (text.includes('{{') && /(^|\n)\s*kind:/.test(text)) {
      skipped.push({
        manifest,
        reason: 'contains template placeholders ({{ … }}), so it is a Helm or Kustomize source rather than a deployed manifest; render it first',
      });
      return null;
    }
    return text;
  } catch (error) {
    skipped.push({ manifest, reason: `could not be read: ${error instanceof Error ? error.message : String(error)}` });
    return null;
  }
}

function safeJson(text: string): Record<string, unknown> | null {
  try {
    const value = JSON.parse(text);
    return typeof value === 'object' && value !== null ? (value as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

export function directoryOf(path: string): string {
  const index = path.lastIndexOf('/');
  return index === -1 ? '' : path.slice(0, index);
}

/** A path relative to the root, in the form the walker produces. */
export function toRelative(root: string, absolute: string): string {
  return relative(root, absolute).split(sep).join('/');
}
