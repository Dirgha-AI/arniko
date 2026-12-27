/**
 * Ruby, PHP and .NET.
 *
 * Each of these ecosystems has one lockfile that states resolved versions:
 * `Gemfile.lock`, `composer.lock` and NuGet's `packages.lock.json`. The readers
 * are grouped here because none of them needs more than a section walk, and
 * keeping them together makes the difference between them visible: Ruby's
 * lockfile records no digests at all, Composer's records a dist checksum, and
 * NuGet records a content hash.
 */

import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { purlFor } from './purl.js';
import type { ResolverResult, SbomHash, SbomPackage, UnresolvedPackage } from './types.js';

/** `Gemfile.lock`: `specs:` at four spaces, dependencies of a gem at six. */
export async function resolveGem(root: string, present: Set<string>): Promise<ResolverResult> {
  if (!present.has('Gemfile.lock')) return { packages: [], unresolved: [], sources: [] };
  const file = 'Gemfile.lock';
  let text: string;
  try {
    text = await readFile(join(root, file), 'utf8');
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    return { packages: [], unresolved: [], sources: [{ file, ecosystem: 'gem', status: 'unreadable', packages: 0, detail }] };
  }

  const versions = new Map<string, string>();
  const dependencies = new Map<string, string[]>();
  const unresolved: UnresolvedPackage[] = [];
  let inSpecs = false;
  let current: string | null = null;

  for (const raw of text.split('\n')) {
    const indent = raw.length - raw.trimStart().length;
    const line = raw.trim();
    if (/^specs:$/.test(line)) {
      inSpecs = true;
      current = null;
      continue;
    }
    if (indent === 0 && line !== '') {
      inSpecs = false;
      current = null;
      continue;
    }
    if (!inSpecs || line === '') continue;
    if (indent === 4) {
      const match = /^([^\s(]+)\s+\(([^)]+)\)$/.exec(line);
      if (!match?.[1] || !match[2]) {
        const nameOnly = /^([^\s(]+)/.exec(line)?.[1];
        if (nameOnly) {
          unresolved.push({
            name: nameOnly,
            ecosystem: 'gem',
            source: file,
            reason: 'no_version',
            detail: `Gemfile.lock lists ${nameOnly} with no version`,
          });
        }
        continue;
      }
      current = match[1];
      versions.set(match[1], match[2]);
      if (!dependencies.has(match[1])) dependencies.set(match[1], []);
      continue;
    }
    if (indent === 6 && current) {
      const match = /^([^\s(]+)(?:\s+\(([^)]+)\))?$/.exec(line);
      if (!match?.[1]) continue;
      const target = versions.get(match[1]);
      const list = dependencies.get(current) ?? [];
      if (target) list.push(match[1]);
      dependencies.set(current, list);
    }
  }

  const packages: SbomPackage[] = [...versions.entries()].map(([name, version]) => ({
    name,
    version,
    purl: purlFor('gem', name, version),
    ecosystem: 'gem',
    licences: [],
    hashes: [],
    scope: 'required',
    dependsOn: [...new Set((dependencies.get(name) ?? []).map((dependency) => {
      const target = versions.get(dependency);
      return target ? purlFor('gem', dependency, target) : null;
    }).filter(Boolean) as string[])].sort(),
    source: file,
    foundBy: 'gem:gemfile-lock',
  }));

  const direct: string[] = [];
  const dependencyBlock = /^DEPENDENCIES\n([\s\S]*?)(?:\n\n|\n[A-Z])/.exec(text);
  for (const line of (dependencyBlock?.[1] ?? '').split('\n')) {
    const match = /^\s{2}([^\s(!]+)/.exec(line);
    const version = match?.[1] ? versions.get(match[1]) : undefined;
    if (match?.[1] && version) direct.push(purlFor('gem', match[1], version));
  }

  return {
    packages: packages.sort((a, b) => a.purl.localeCompare(b.purl)),
    unresolved,
    direct: [...new Set(direct)].sort(),
    sources: [{ file, ecosystem: 'gem', status: 'read', packages: packages.length }],
    warnings: ['Gemfile.lock records no checksums, so no Ruby package carries a digest'],
  };
}

interface ComposerLockPackage {
  name?: string;
  version?: string;
  require?: Record<string, string>;
  dist?: { shasum?: string };
}

export async function resolveComposer(root: string, present: Set<string>): Promise<ResolverResult> {
  if (!present.has('composer.lock')) return { packages: [], unresolved: [], sources: [] };
  const file = 'composer.lock';
  let lock: { packages?: ComposerLockPackage[]; 'packages-dev'?: ComposerLockPackage[] };
  try {
    lock = JSON.parse(await readFile(join(root, file), 'utf8')) as typeof lock;
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    return { packages: [], unresolved: [], sources: [{ file, ecosystem: 'composer', status: 'unreadable', packages: 0, detail }] };
  }

  const all = [...(lock.packages ?? []), ...(lock['packages-dev'] ?? [])];
  const versionOf = new Map<string, string>();
  for (const entry of all) {
    if (entry.name && entry.version) versionOf.set(entry.name.toLowerCase(), entry.version.replace(/^v/, ''));
  }

  const packages: SbomPackage[] = [];
  const unresolved: UnresolvedPackage[] = [];
  for (const entry of all) {
    if (!entry.name) continue;
    const version = entry.version?.replace(/^v/, '');
    if (!version) {
      unresolved.push({
        name: entry.name,
        ecosystem: 'composer',
        source: file,
        reason: 'no_version',
        detail: `composer.lock has an entry for ${entry.name} with no version`,
      });
      continue;
    }
    const dependsOn = new Set<string>();
    for (const dependency of Object.keys(entry.require ?? {})) {
      if (dependency === 'php' || dependency.startsWith('ext-') || dependency.startsWith('lib-')) continue;
      const target = versionOf.get(dependency.toLowerCase());
      if (!target) continue;
      const purl = purlFor('composer', dependency, target);
      if (purl !== purlFor('composer', entry.name, version)) dependsOn.add(purl);
    }
    const shasum = entry.dist?.shasum && /^[0-9a-f]{40}$/i.test(entry.dist.shasum) ? entry.dist.shasum.toLowerCase() : null;
    packages.push({
      name: entry.name,
      version,
      purl: purlFor('composer', entry.name, version),
      ecosystem: 'composer',
      licences: [],
      hashes: shasum ? [{ alg: 'SHA-1', content: shasum }] : [],
      scope: (lock['packages-dev'] ?? []).includes(entry) ? 'excluded' : 'required',
      dependsOn: [...dependsOn].sort(),
      source: file,
      foundBy: 'composer:composer-lock',
    });
  }

  const direct: string[] = [];
  try {
    const manifest = JSON.parse(await readFile(join(root, 'composer.json'), 'utf8')) as { require?: Record<string, string> };
    for (const name of Object.keys(manifest.require ?? {})) {
      if (name === 'php' || name.startsWith('ext-') || name.startsWith('lib-')) continue;
      const version = versionOf.get(name.toLowerCase());
      if (version) direct.push(purlFor('composer', name, version));
    }
  } catch {
    // composer.json is optional: the lockfile states the graph either way.
  }

  return {
    packages: packages.sort((a, b) => a.purl.localeCompare(b.purl)),
    unresolved,
    direct: [...new Set(direct)].sort(),
    sources: [{ file, ecosystem: 'composer', status: 'read', packages: packages.length }],
  };
}

interface NugetLockDependency {
  type?: string;
  resolved?: string;
  contentHash?: string;
  dependencies?: Record<string, string>;
}

interface NugetLock {
  version?: number;
  dependencies?: Record<string, Record<string, NugetLockDependency>>;
}

export async function resolveNuget(root: string, present: Set<string>): Promise<ResolverResult> {
  if (!present.has('packages.lock.json')) return { packages: [], unresolved: [], sources: [] };
  const file = 'packages.lock.json';
  let lock: NugetLock;
  try {
    lock = JSON.parse(await readFile(join(root, file), 'utf8')) as NugetLock;
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    return { packages: [], unresolved: [], sources: [{ file, ecosystem: 'nuget', status: 'unreadable', packages: 0, detail }] };
  }

  const packages: SbomPackage[] = [];
  const unresolved: UnresolvedPackage[] = [];
  const seen = new Set<string>();
  const direct: string[] = [];

  // One section per target framework, and a package can appear in several.
  for (const section of Object.values(lock.dependencies ?? {})) {
    for (const [name, entry] of Object.entries(section)) {
      if (!entry.resolved) {
        unresolved.push({
          name,
          ecosystem: 'nuget',
          source: file,
          reason: 'no_version',
          detail: `packages.lock.json has ${name} with no resolved version`,
        });
        continue;
      }
      const purl = purlFor('nuget', name, entry.resolved);
      if (entry.type === 'Direct') direct.push(purl);
      if (seen.has(purl)) continue;
      seen.add(purl);
      const dependsOn = new Set<string>();
      for (const [dependency, version] of Object.entries(entry.dependencies ?? {})) {
        const exact = /^\[?([0-9][0-9A-Za-z.+-]*)\]?$/.exec(version.trim());
        if (!exact?.[1]) continue;
        const depPurl = purlFor('nuget', dependency, exact[1]);
        if (depPurl !== purl) dependsOn.add(depPurl);
      }
      const hash: SbomHash[] =
        entry.contentHash && /^[A-Za-z0-9+/=]+$/.test(entry.contentHash)
          ? [{ alg: 'SHA-512', content: Buffer.from(entry.contentHash, 'base64').toString('hex') }]
          : [];
      packages.push({
        name,
        version: entry.resolved,
        purl,
        ecosystem: 'nuget',
        licences: [],
        hashes: hash.filter((value) => /^[0-9a-f]+$/.test(value.content)),
        scope: entry.type === 'Direct' ? 'required' : 'required',
        dependsOn: [...dependsOn].sort(),
        source: file,
        foundBy: 'nuget:packages-lock',
      });
    }
  }

  return {
    packages: packages.sort((a, b) => a.purl.localeCompare(b.purl)),
    unresolved,
    direct: [...new Set(direct)].sort(),
    sources: [{ file, ecosystem: 'nuget', status: 'read', packages: packages.length }],
  };
}
