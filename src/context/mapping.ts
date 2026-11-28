/**
 * Which source code a deployed service runs.
 *
 * Three ways to join, strongest first:
 *
 * 1. An explicit mapping file, `arniko-context.json` at the analysed root, whose
 *    `serviceMap` states the directory for a service. The user's statement wins.
 * 2. The image repository: `ghcr.io/acme/orders-api:1.4` names `orders-api`,
 *    which is matched against package names and directory names in the tree.
 * 3. A directory convention: the service name appears as a directory name
 *    (`services/api`, `src/api`, `apps/api`).
 *
 * When none applies the answer is `null` — no service claims the code — rather
 * than the nearest-looking directory. A guessed join would attribute one
 * service's exposure to another service's findings, which is worse than unknown.
 */

import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import type { AnalysedFile, CodeMapping, EntryPointHint, ServiceRecord } from './types.js';

export const MAPPING_FILE = 'arniko-context.json';

export interface MappingIndex {
  /** Service key as written in the mapping file, to every directory it names. */
  explicit: Map<string, { paths: string[]; line: number }>;
  packages: Array<{ name: string; path: string }>;
  directories: Map<string, string[]>;
  /** Compose service id to the build context it is built from. */
  buildContexts: Map<string, string>;
  /** HTTP entry points from the code graph, when the caller supplied them. */
  entryPoints: EntryPointHint[];
}

export interface MappingLoad {
  index: MappingIndex;
  analysed: AnalysedFile[];
  warnings: string[];
}

export async function loadMappingFile(
  root: string,
  packages: Array<{ name: string; path: string }>,
  directories: Map<string, string[]>,
  builds: Array<{ serviceId: string; context: string }> = [],
  entryPoints: EntryPointHint[] = []
): Promise<MappingLoad> {
  const buildContexts = new Map<string, string>();
  for (const build of builds) buildContexts.set(build.serviceId, build.context);
  const index: MappingIndex = { explicit: new Map(), packages, directories, buildContexts, entryPoints };
  const warnings: string[] = [];
  const analysed: AnalysedFile[] = [];

  let text: string;
  try {
    text = await readFile(join(root, MAPPING_FILE), 'utf8');
  } catch {
    return { index, analysed, warnings };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (error) {
    warnings.push(
      `${MAPPING_FILE} is not valid JSON (${error instanceof Error ? error.message : String(error)}), so no explicit mapping was used.`
    );
    return { index, analysed, warnings };
  }

  const serviceMap = (parsed as { serviceMap?: unknown } | null)?.serviceMap;
  if (!serviceMap || typeof serviceMap !== 'object') {
    warnings.push(`${MAPPING_FILE} has no \`serviceMap\` object, so no explicit mapping was used.`);
    return { index, analysed, warnings };
  }

  const lineOf = (key: string): number => {
    const lines = text.split(/\r?\n/);
    const needle = `"${key}"`;
    const found = lines.findIndex((line) => line.includes(needle));
    return found === -1 ? 1 : found + 1;
  };

  for (const [key, value] of Object.entries(serviceMap as Record<string, unknown>)) {
    const candidates = (Array.isArray(value) ? value : [value]).filter(
      (entry): entry is string => typeof entry === 'string' && entry.length > 0
    );
    if (candidates.length === 0) {
      warnings.push(`${MAPPING_FILE}: the entry for "${key}" is not a path, so it was ignored.`);
      continue;
    }
    // Every path is kept: a mapping may name the module and the package inside
    // it, and a finding can live under either.
    index.explicit.set(key, { paths: candidates.map(repositoryPath), line: lineOf(key) });
  }

  analysed.push({ manifest: MAPPING_FILE, kind: 'mapping' });
  return { index, analysed, warnings };
}

export function mapServiceToCode(service: ServiceRecord, index: MappingIndex): CodeMapping | null {
  const mapped = match(service, index);
  if (!mapped) return null;
  return { ...mapped, entryPoints: entryPointsUnder(mapped.paths, index.entryPoints) };
}

type Match = Omit<CodeMapping, 'entryPoints'>;

function match(service: ServiceRecord, index: MappingIndex): Match | null {
  const explicit = explicitMatch(service, index);
  if (explicit) return explicit;

  const context = index.buildContexts.get(service.id);
  if (context !== undefined) {
    return {
      path: context,
      paths: [context],
      method: 'build-context',
      reason: `the compose file builds this service from ${context === '' ? 'the repository root' : context}`,
    };
  }

  for (const image of service.images) {
    const repository = repositoryName(image);
    if (!repository) continue;

    const byPackage = packageMatch(repository, index);
    if (byPackage) {
      return {
        path: byPackage.path,
        paths: [byPackage.path],
        method: 'image-repository',
        reason: `image ${image} names repository "${repository}", which matches package "${byPackage.name}" in ${byPackage.path || 'the repository root'}`,
      };
    }

    const byDirectory = directoryMatch(repository, index);
    if (byDirectory) {
      return {
        path: byDirectory,
        paths: [byDirectory],
        method: 'image-repository',
        reason: `image ${image} names repository "${repository}", which matches directory ${byDirectory}`,
      };
    }
  }

  const byConvention = directoryMatch(service.name, index);
  if (byConvention) {
    return {
      path: byConvention,
      paths: [byConvention],
      method: 'directory-convention',
      reason: `service name "${service.name}" matches directory ${byConvention}`,
    };
  }

  return null;
}

function explicitMatch(service: ServiceRecord, index: MappingIndex): Match | null {
  const keys = [service.id, `${service.source}/${service.name}`, service.name];
  for (const key of keys) {
    const entry = index.explicit.get(key);
    if (!entry) continue;
    return {
      path: entry.paths[0] ?? '',
      paths: entry.paths,
      method: 'mapping-file',
      reason: `${MAPPING_FILE}:${entry.line} maps "${key}" to ${entry.paths.map((path) => (path === '' ? 'the repository root' : path)).join(', ')}`,
    };
  }
  return null;
}

function packageMatch(repository: string, index: MappingIndex): { name: string; path: string } | null {
  const target = normalise(repository);
  const found = index.packages.find((entry) => {
    const packageName = entry.name.includes('/') ? (entry.name.split('/').pop() ?? entry.name) : entry.name;
    return normalise(packageName) === target;
  });
  return found ?? null;
}

function directoryMatch(name: string, index: MappingIndex): string | null {
  const candidates = index.directories.get(normalise(name));
  if (!candidates || candidates.length === 0) return null;
  const ranked = [...candidates].sort((left, right) => {
    // Two directories with the same name are told apart by which one serves
    // traffic, when the graph says: `services/api` that answers HTTP beats
    // `lib/api` that does not.
    const leftServed = hasEntryPoint(left, index.entryPoints);
    const rightServed = hasEntryPoint(right, index.entryPoints);
    if (leftServed !== rightServed) return leftServed ? -1 : 1;
    const leftDepth = left.split('/').length;
    const rightDepth = right.split('/').length;
    if (leftDepth !== rightDepth) return leftDepth - rightDepth;
    return left.localeCompare(right);
  });
  return ranked[0] ?? null;
}

/** Files under `paths` where the graph found an HTTP entry point. */
function entryPointsUnder(paths: string[], entryPoints: EntryPointHint[]): string[] {
  if (entryPoints.length === 0) return [];
  const found = entryPoints
    .filter((entry) => entry.kind === 'http')
    .map((entry) => entry.file)
    .filter((file) => paths.some((path) => path === '' || file === path || file.startsWith(`${path}/`)));
  return [...new Set(found)].sort().slice(0, 10);
}

function hasEntryPoint(path: string, entryPoints: EntryPointHint[]): boolean {
  if (entryPoints.length === 0) return false;
  return entryPoints.some(
    (entry) => entry.kind === 'http' && (entry.file === path || entry.file.startsWith(`${path}/`))
  );
}

/** A mapping entry as a repository-relative directory, with `.` meaning the root. */
function repositoryPath(candidate: string): string {
  const trimmed = candidate.replace(/^\.\//, '').replace(/\/$/, '');
  return trimmed === '.' ? '' : trimmed;
}

/** `ghcr.io/acme/orders-api:1.4.2@sha256:…` becomes `orders-api`. */
export function repositoryName(image: string): string | null {
  const withoutDigest = image.split('@')[0] ?? image;
  const withoutTag = withoutDigest.replace(/:[^/:]+$/, '');
  const segments = withoutTag.split('/').filter((segment) => segment.length > 0);
  const last = segments.pop();
  if (!last) return null;
  if (last === 'library' || last === '') return null;
  return last;
}

function normalise(value: string): string {
  return value.toLowerCase().replace(/[_.]/g, '-');
}
