/**
 * Java: Maven and Gradle.
 *
 * A `pom.xml` states the project's direct dependencies and their versions. It
 * does not state the resolved tree — Maven computes that from its own rules and
 * the parents it inherits — so an SBOM read from a `pom.xml` alone has direct
 * edges only, and says so. `gradle.lockfile` is the one Gradle artifact that
 * states resolved versions without running a build.
 *
 * Property placeholders (`${revision}`, `${project.version}`) are substituted
 * from the project's own properties and parent, and anything still unresolved
 * becomes an `unpinned_version` entry rather than a literal `${revision}` in a
 * document a consumer would take as a version.
 */

import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { XMLParser } from 'fast-xml-parser';
import { purlFor } from './purl.js';
import type { ResolverResult, SbomPackage, UnresolvedPackage } from './types.js';

export interface JavaOptions {
  root: string;
  present: Set<string>;
}

export async function resolveJava(options: JavaOptions): Promise<ResolverResult> {
  const { root, present } = options;
  const results: ResolverResult[] = [];
  if (present.has('pom.xml')) results.push(await resolvePom(root));
  if (present.has('gradle.lockfile')) results.push(await resolveGradleLock(root));
  if (results.length === 0) return { packages: [], unresolved: [], sources: [] };
  return merge(results, 'maven');
}

interface PomDependency {
  groupId?: string;
  artifactId?: string;
  version?: string;
  scope?: string;
  optional?: string | boolean;
}

interface Pom {
  project?: {
    groupId?: string;
    artifactId?: string;
    version?: string;
    parent?: { groupId?: string; artifactId?: string; version?: string };
    properties?: Record<string, unknown>;
    dependencies?: { dependency?: PomDependency | PomDependency[] };
    dependencyManagement?: { dependencies?: { dependency?: PomDependency | PomDependency[] } };
    modules?: { module?: string | string[] };
  };
}

const parser = new XMLParser({
  ignoreAttributes: false,
  attributeNamePrefix: '@_',
  trimValues: true,
  parseTagValue: false,
});

async function resolvePom(root: string): Promise<ResolverResult> {
  const file = 'pom.xml';
  let pom: Pom;
  try {
    pom = parser.parse(await readFile(join(root, file), 'utf8')) as Pom;
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    return { packages: [], unresolved: [], sources: [{ file, ecosystem: 'maven', status: 'unreadable', packages: 0, detail }] };
  }
  const project = pom.project;
  if (!project) {
    return { packages: [], unresolved: [], sources: [{ file, ecosystem: 'maven', status: 'unreadable', packages: 0, detail: 'no <project> element' }] };
  }

  const properties: Record<string, string> = {};
  for (const [key, value] of Object.entries(project.properties ?? {})) {
    if (typeof value === 'string' || typeof value === 'number') properties[key] = String(value);
  }
  // A parent's version is the project's when the project declares none.
  if (project.parent?.version) properties['project.version'] = project.parent.version;
  if (project.version) properties['project.version'] = project.version;
  if (project.groupId) properties['project.groupId'] = project.groupId;
  if (project.artifactId) properties['project.artifactId'] = project.artifactId;
  if (project.parent?.groupId) properties['project.parent.groupId'] = project.parent.groupId;
  if (project.parent?.version) properties['project.parent.version'] = project.parent.version;

  const substitute = (value: string | undefined): string | undefined => {
    if (!value) return value;
    let current = value;
    for (let pass = 0; pass < 5; pass++) {
      const next = current.replace(/\$\{([^}]+)\}/g, (whole, name: string) => properties[name] ?? whole);
      if (next === current) break;
      current = next;
    }
    return current;
  };

  const dependencies = asArray(project.dependencies?.dependency);
  const packages: SbomPackage[] = [];
  const unresolved: UnresolvedPackage[] = [];

  for (const dependency of dependencies) {
    const groupId = substitute(dependency.groupId);
    const artifactId = substitute(dependency.artifactId);
    if (!groupId || !artifactId) continue;
    const rawVersion = substitute(dependency.version);
    const scope = dependency.scope;
    if (!rawVersion || rawVersion.includes('${')) {
      unresolved.push({
        name: `${groupId}:${artifactId}`,
        ecosystem: 'maven',
        source: file,
        reason: 'unpinned_version',
        detail: rawVersion
          ? `version "${rawVersion}" is a property this pom does not define`
          : 'the pom declares no version and no dependencyManagement entry supplies one; `mvn dependency:tree` would',
      });
      continue;
    }
    if (/^[[(]/.test(rawVersion)) {
      unresolved.push({
        name: `${groupId}:${artifactId}`,
        ecosystem: 'maven',
        source: file,
        reason: 'unpinned_version',
        detail: `version "${rawVersion}" is a range; Maven picks the concrete version at resolve time`,
      });
      continue;
    }
    packages.push({
      name: artifactId,
      version: rawVersion,
      purl: purlFor('maven', artifactId, rawVersion, groupId),
      ecosystem: 'maven',
      licences: [],
      hashes: [],
      scope: scope === 'test' || scope === 'provided' ? 'excluded' : dependency.optional === 'true' || dependency.optional === true ? 'optional' : 'required',
      dependsOn: [],
      source: file,
      foundBy: 'maven:pom',
    });
  }

  const deduped = dedupe(packages);
  const result: ResolverResult = {
    packages: deduped,
    unresolved,
    direct: deduped.filter((pkg) => pkg.scope !== 'excluded').map((pkg) => pkg.purl).sort(),
    sources: [{ file, ecosystem: 'maven', status: 'read', packages: deduped.length }],
    warnings: [
      'a pom.xml states direct dependencies only; the transitive tree needs `mvn dependency:tree`, so this document has no transitive edges',
    ],
  };
  const name = substitute(project.artifactId);
  const version = substitute(project.version) ?? substitute(project.parent?.version);
  if (name && version && !version.includes('${')) {
    result.root = {
      name: `${substitute(project.groupId) ?? substitute(project.parent?.groupId) ?? ''}:${name}`,
      version,
      purl: purlFor('maven', name, version, substitute(project.groupId) ?? substitute(project.parent?.groupId) ?? ''),
      ecosystem: 'maven',
    };
  }
  return result;
}

/**
 * `gradle.lockfile`, written by Gradle's dependency locking:
 *
 * ```
 * com.google.guava:guava:32.1.3-jre=compileClasspath,runtimeClasspath
 * empty=annotationProcessor
 * ```
 */
async function resolveGradleLock(root: string): Promise<ResolverResult> {
  const file = 'gradle.lockfile';
  let text: string;
  try {
    text = await readFile(join(root, file), 'utf8');
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    return { packages: [], unresolved: [], sources: [{ file, ecosystem: 'maven', status: 'unreadable', packages: 0, detail }] };
  }
  const packages: SbomPackage[] = [];
  const unresolved: UnresolvedPackage[] = [];
  for (const line of text.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const coordinate = trimmed.split('=')[0] ?? '';
    if (coordinate === 'empty') continue;
    const parts = coordinate.split(':');
    if (parts.length < 3) {
      if (parts.length === 2 && parts[0] && parts[1]) {
        unresolved.push({
          name: `${parts[0]}:${parts[1]}`,
          ecosystem: 'maven',
          source: file,
          reason: 'no_version',
          detail: `gradle.lockfile lists ${parts[0]}:${parts[1]} with no version`,
        });
      }
      continue;
    }
    const [groupId, artifactId, version] = parts as [string, string, string];
    if (!version || version.includes('{')) {
      unresolved.push({
        name: `${groupId}:${artifactId}`,
        ecosystem: 'maven',
        source: file,
        reason: 'no_version',
        detail: `gradle.lockfile lists ${groupId}:${artifactId} with no resolved version`,
      });
      continue;
    }
    packages.push({
      name: artifactId,
      version,
      purl: purlFor('maven', artifactId, version, groupId),
      ecosystem: 'maven',
      licences: [],
      hashes: [],
      scope: 'required',
      dependsOn: [],
      source: file,
      foundBy: 'maven:gradle-lock',
    });
  }
  const deduped = dedupe(packages);
  return {
    packages: deduped,
    unresolved,
    sources: [{ file, ecosystem: 'maven', status: 'read', packages: deduped.length }],
    warnings: ['gradle.lockfile lists resolved coordinates without their edges, so this document has no transitive edges'],
  };
}

function asArray<T>(value: T | T[] | undefined): T[] {
  if (value === undefined || value === null) return [];
  return Array.isArray(value) ? value : [value];
}

function dedupe(packages: SbomPackage[]): SbomPackage[] {
  const byPurl = new Map<string, SbomPackage>();
  for (const pkg of packages) if (!byPurl.has(pkg.purl)) byPurl.set(pkg.purl, pkg);
  return [...byPurl.values()].sort((a, b) => a.purl.localeCompare(b.purl));
}

export function merge(results: ResolverResult[], ecosystem: SbomPackage['ecosystem']): ResolverResult {
  const packages = dedupe(results.flatMap((result) => result.packages));
  const unresolved = results.flatMap((result) => result.unresolved);
  const sources = results.flatMap((result) => result.sources);
  const warnings = results.flatMap((result) => result.warnings ?? []);
  const root = results.find((result) => result.root)?.root;
  const direct = [...new Set(results.flatMap((result) => result.direct ?? []))].sort();
  void ecosystem;
  return { packages, unresolved, direct, sources, warnings, ...(root ? { root } : {}) };
}
