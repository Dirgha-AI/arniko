/**
 * Python, from the four files a Python project actually ships.
 *
 * The lockfile wins when there is one: `poetry.lock` and `Pipfile.lock` both
 * state exact versions and hashes, while `pyproject.toml` and `requirements.txt`
 * usually state ranges. A range is not a version, so it becomes an unresolved
 * entry naming the constraint rather than a guessed 1.0.0.
 *
 * `requirements.txt` is followed one level through `-r` includes, because a
 * project that splits its dependencies still ships them.
 */

import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { parse as parseToml } from 'smol-toml';
import { purlFor } from './purl.js';
import type { ResolverResult, SbomHash, SbomPackage, UnresolvedPackage } from './types.js';

export interface PythonOptions {
  root: string;
  present: Set<string>;
}

export async function resolvePython(options: PythonOptions): Promise<ResolverResult> {
  const { root, present } = options;
  if (present.has('poetry.lock')) return resolvePoetry(root, present.has('pyproject.toml'));
  if (present.has('Pipfile.lock')) return resolvePipfile(root);
  if (present.has('requirements.txt')) return resolveRequirements(root, 'requirements.txt', 0);
  if (present.has('pyproject.toml')) return resolvePyproject(root);
  if (present.has('Pipfile')) return resolvePipfileManifest(root);
  return { packages: [], unresolved: [], sources: [] };
}

function hashFrom(algorithm: string, digest: string): SbomHash | null {
  const normalised = algorithm.toLowerCase().replace(/^sha(\d+)$/, 'sha$1');
  const alg =
    normalised === 'sha256' ? 'SHA-256' : normalised === 'sha512' ? 'SHA-512' : normalised === 'sha384' ? 'SHA-384' : normalised === 'sha1' ? 'SHA-1' : null;
  if (!alg) return null;
  // `sha256:base64` (poetry, requirements) and bare hex (some lockfiles).
  const content = /^[0-9a-f]+$/i.test(digest) ? digest.toLowerCase() : Buffer.from(digest, 'base64').toString('hex');
  if (!/^[0-9a-f]+$/.test(content)) return null;
  return { alg, content };
}

interface PoetryPackage {
  name?: string;
  version?: string;
  optional?: boolean;
  files?: Array<{ file?: string; hash?: string }>;
  dependencies?: Record<string, unknown>;
}

/**
 * `poetry.lock`.
 *
 * Every package's `files` list holds one hash per built artifact. The document
 * records the first, because a component carries the digest of what was
 * resolved and the artifacts of one version share a name and version.
 */
async function resolvePoetry(root: string, hasManifest: boolean): Promise<ResolverResult> {
  const file = 'poetry.lock';
  let lock: { package?: PoetryPackage[] };
  try {
    lock = parseToml(await readFile(join(root, file), 'utf8')) as { package?: PoetryPackage[] };
  } catch (error) {
    return unreadable(file, 'pypi', error);
  }
  const packages: SbomPackage[] = [];
  const unresolved: UnresolvedPackage[] = [];

  for (const entry of lock.package ?? []) {
    if (!entry.name) continue;
    if (!entry.version) {
      unresolved.push({
        name: entry.name,
        ecosystem: 'pypi',
        source: file,
        reason: 'no_version',
        detail: `poetry.lock has an entry for ${entry.name} with no version field`,
      });
      continue;
    }
    const dependsOn = new Set<string>();
    for (const [name, constraint] of Object.entries(entry.dependencies ?? {})) {
      const version = pinnedVersionOf(constraint);
      if (version) dependsOn.add(purlFor('pypi', name, version));
    }
    const firstHash = entry.files?.find((artifact) => artifact.hash)?.hash;
    const hashes = firstHash ? ([hashFrom('sha256', firstHash.replace(/^sha256:/, ''))].filter(Boolean) as SbomHash[]) : [];
    packages.push({
      name: entry.name,
      version: entry.version,
      purl: purlFor('pypi', entry.name, entry.version),
      ecosystem: 'pypi',
      licences: [],
      hashes,
      scope: entry.optional ? 'optional' : 'required',
      dependsOn: [...dependsOn].sort(),
      source: file,
      foundBy: 'pypi:poetry-lock',
    });
  }

  const result = finish(file, 'pypi', packages, unresolved);
  if (hasManifest) result.root = await pythonRoot(root, 'pyproject.toml');
  return result;
}

/**
 * Poetry's dependency entries are either a string constraint or a table with
 * `version`/`optional` keys. Only an exact pin is a version an SBOM can record.
 */
function pinnedVersionOf(constraint: unknown): string | null {
  if (typeof constraint === 'string') return exactPin(constraint);
  if (constraint && typeof constraint === 'object') {
    const version = (constraint as { version?: unknown }).version;
    if (typeof version === 'string') return exactPin(version);
  }
  return null;
}

/** `2.1.0`, `==2.1.0` and `=2.1.0` are pins; `>=2`, `^2.1` and `*` are not. */
function exactPin(text: string): string | null {
  const cleaned = text.trim().replace(/^[=]{1,2}\s*/, '');
  if (!/^\d[0-9A-Za-z.+!-]*$/.test(cleaned)) return null;
  if (cleaned.includes('*')) return null;
  return cleaned;
}

interface PipfileLockEntry {
  version?: string;
  hashes?: string[];
  markers?: string;
  index?: string;
}

async function resolvePipfile(root: string): Promise<ResolverResult> {
  const file = 'Pipfile.lock';
  let lock: { default?: Record<string, PipfileLockEntry>; develop?: Record<string, PipfileLockEntry> };
  try {
    lock = JSON.parse(await readFile(join(root, file), 'utf8')) as typeof lock;
  } catch (error) {
    return unreadable(file, 'pypi', error);
  }
  const packages: SbomPackage[] = [];
  const unresolved: UnresolvedPackage[] = [];
  const sections: Array<[Record<string, PipfileLockEntry> | undefined, SbomPackage['scope']]> = [
    [lock.default, 'required'],
    [lock.develop, 'excluded'],
  ];
  for (const [section, scope] of sections) {
    for (const [name, entry] of Object.entries(section ?? {})) {
      const version = entry.version ? exactPin(entry.version) : null;
      if (!version) {
        unresolved.push({
          name,
          ecosystem: 'pypi',
          source: file,
          reason: entry.version ? 'unpinned_version' : 'no_version',
          detail: entry.version ? `${name} is locked to ${entry.version}, which is not an exact version` : `${name} has no version in Pipfile.lock`,
        });
        continue;
      }
      const hash = entry.hashes?.[0];
      packages.push({
        name,
        version,
        purl: purlFor('pypi', name, version),
        ecosystem: 'pypi',
        licences: [],
        hashes: hash ? ([hashFrom('sha256', hash.replace(/^sha256:/, ''))].filter(Boolean) as SbomHash[]) : [],
        scope,
        dependsOn: [],
        source: file,
        foundBy: 'pypi:pipfile-lock',
      });
    }
  }
  return finish(file, 'pypi', packages, unresolved);
}

/**
 * `requirements.txt`.
 *
 * Only `name==version` is a component. `>=`, `~=` and a bare name are ranges, so
 * they are recorded as unresolved with the constraint quoted, which is what lets
 * a reader see why a dependency is missing from the document.
 */
async function resolveRequirements(root: string, file: string, depth: number): Promise<ResolverResult> {
  let text: string;
  try {
    text = await readFile(join(root, file), 'utf8');
  } catch (error) {
    return unreadable(file, 'pypi', error);
  }

  const packages: SbomPackage[] = [];
  const unresolved: UnresolvedPackage[] = [];
  const sources: ResolverResult['sources'] = [];
  let included: ResolverResult | null = null;

  const lines = text.split('\n');
  for (let index = 0; index < lines.length; index++) {
    const rawLine = (lines[index] ?? '').replace(/\\$/, '').trim();
    if (!rawLine || rawLine.startsWith('#')) continue;
    if (/^(--index-url|--extra-index-url|-i\b|--trusted-host|--no-binary|--only-binary|--pre\b)/.test(rawLine)) continue;

    const include = /^(?:-r|--requirement)\s+(\S+)$/.exec(rawLine);
    if (include?.[1]) {
      if (depth < 1) {
        const nested = await resolveRequirements(root, include[1], depth + 1);
        if (included) {
          included.packages.push(...nested.packages);
          included.unresolved.push(...nested.unresolved);
          included.sources.push(...nested.sources);
        } else {
          included = nested;
        }
      }
      continue;
    }
    if (/^(-e|--editable)\s/.test(rawLine)) continue;

    const spec = /^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(.*)$/.exec(rawLine);
    if (!spec?.[1]) continue;
    const name = spec[1];
    const rest = (spec[3] ?? '').split(';')[0]?.trim() ?? '';

    if (!rest) {
      unresolved.push({
        name,
        ecosystem: 'pypi',
        source: file,
        reason: 'unpinned_version',
        detail: `${file} names ${name} with no version constraint, so the version depends on the index at install time`,
      });
      continue;
    }
    const pin = /^==\s*([0-9][0-9A-Za-z.+!-]*)/.exec(rest);
    if (!pin?.[1]) {
      unresolved.push({
        name,
        ecosystem: 'pypi',
        source: file,
        reason: 'unpinned_version',
        detail: `${file} constrains ${name} with "${rest}", which does not name an installed version; a hash-pinned lockfile would`,
      });
      continue;
    }
    // `--hash=` continuations sit on the following lines.
    const hashes: SbomHash[] = [];
    let lookahead = index + 1;
    while (lookahead < lines.length) {
      const follow = (lines[lookahead] ?? '').trim();
      if (!follow.startsWith('--hash')) break;
      const hash = /--hash=(\w+):(\S+)/.exec(follow);
      if (hash?.[1] && hash[2]) {
        const parsed = hashFrom(hash[1], hash[2]);
        if (parsed) hashes.push(parsed);
      }
      lookahead += 1;
    }
    packages.push({
      name,
      version: pin[1],
      purl: purlFor('pypi', name, pin[1]),
      ecosystem: 'pypi',
      licences: [],
      hashes: hashes.slice(0, 1),
      scope: 'required',
      dependsOn: [],
      source: file,
      foundBy: 'pypi:requirements',
    });
  }

  sources.push({ file, ecosystem: 'pypi', status: 'read', packages: packages.length });
  const merged = finish(file, 'pypi', packages, unresolved);
  if (included) {
    const nested = included as ResolverResult;
    merged.packages = dedupe([...merged.packages, ...nested.packages]);
    merged.unresolved.push(...nested.unresolved);
    merged.sources.push(...nested.sources);
    merged.sources[0] = { ...merged.sources[0]!, packages: merged.packages.length };
  }
  return merged;
}

/** Pyproject with no lockfile beside it: direct dependencies, exact pins only. */
async function resolvePyproject(root: string): Promise<ResolverResult> {
  const file = 'pyproject.toml';
  let doc: Record<string, unknown>;
  try {
    doc = parseToml(await readFile(join(root, file), 'utf8')) as Record<string, unknown>;
  } catch (error) {
    return unreadable(file, 'pypi', error);
  }
  const packages: SbomPackage[] = [];
  const unresolved: UnresolvedPackage[] = [];

  // TOML keeps the hyphenated key (`optional-dependencies`, PEP 621); the
  // camelCase spelling is kept as a fallback for hand-written fixtures.
  const project = doc.project as
    | { dependencies?: unknown; optionalDependencies?: Record<string, unknown>; 'optional-dependencies'?: Record<string, unknown> }
    | undefined;
  const requirements: Array<[string, SbomPackage['scope']]> = [];
  for (const entry of (project?.dependencies as string[] | undefined) ?? []) requirements.push([entry, 'required']);
  for (const entry of Object.values(project?.['optional-dependencies'] ?? project?.optionalDependencies ?? {})) {
    if (Array.isArray(entry)) for (const item of entry) requirements.push([String(item), 'optional']);
  }
  const poetry = (doc.tool as { poetry?: { dependencies?: Record<string, unknown>; 'dev-dependencies'?: Record<string, unknown> } } | undefined)?.poetry;
  for (const [name, constraint] of Object.entries(poetry?.dependencies ?? {})) {
    if (name.toLowerCase() === 'python') continue;
    requirements.push([`${name}${constraint === '*' ? '' : String(typeof constraint === 'string' ? constraint : '')}`, 'required']);
  }
  for (const [name, constraint] of Object.entries(poetry?.['dev-dependencies'] ?? {})) {
    requirements.push([`${name}${String(typeof constraint === 'string' ? constraint : '')}`, 'excluded']);
  }

  for (const [requirement, scope] of requirements) {
    const match = /^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(.*)$/.exec(requirement.trim());
    if (!match?.[1]) continue;
    const name = match[1];
    const version = exactPin((match[3] ?? '').split(';')[0] ?? '');
    if (!version) {
      unresolved.push({
        name,
        ecosystem: 'pypi',
        source: file,
        reason: 'unpinned_version',
        detail: `${file} declares ${requirement.trim()}; with no lockfile beside it the installed version is unknown`,
      });
      continue;
    }
    packages.push({
      name,
      version,
      purl: purlFor('pypi', name, version),
      ecosystem: 'pypi',
      licences: [],
      hashes: [],
      scope,
      dependsOn: [],
      source: file,
      foundBy: 'pypi:pyproject',
    });
  }

  const result = finish(file, 'pypi', packages, unresolved);
  result.root = await pythonRoot(root, file);
  if (packages.length > 0 && unresolved.length === 0) {
    result.warnings = ['pyproject.toml pins versions but states no hashes; no component carries a digest'];
  }
  return result;
}

/** `Pipfile` with no lockfile: `[packages]` names and constraints only. */
async function resolvePipfileManifest(root: string): Promise<ResolverResult> {
  const file = 'Pipfile';
  let doc: { packages?: Record<string, unknown>; 'dev-packages'?: Record<string, unknown> };
  try {
    doc = parseToml(await readFile(join(root, file), 'utf8')) as typeof doc;
  } catch (error) {
    return unreadable(file, 'pypi', error);
  }
  const packages: SbomPackage[] = [];
  const unresolved: UnresolvedPackage[] = [];
  const sections: Array<[Record<string, unknown> | undefined, SbomPackage['scope']]> = [
    [doc.packages, 'required'],
    [doc['dev-packages'], 'excluded'],
  ];
  for (const [section, scope] of sections) {
    for (const [name, constraint] of Object.entries(section ?? {})) {
      const version = typeof constraint === 'string' ? exactPin(constraint) : null;
      if (!version) {
        unresolved.push({
          name,
          ecosystem: 'pypi',
          source: file,
          reason: 'unpinned_version',
          detail: `${file} declares ${name} without an exact version; Pipfile.lock would state it`,
        });
        continue;
      }
      packages.push({
        name,
        version,
        purl: purlFor('pypi', name, version),
        ecosystem: 'pypi',
        licences: [],
        hashes: [],
        scope,
        dependsOn: [],
        source: file,
        foundBy: 'pypi:pipfile',
      });
    }
  }
  return finish(file, 'pypi', packages, unresolved);
}

async function pythonRoot(root: string, file: string): Promise<ResolverResult['root']> {
  try {
    const text = await readFile(join(root, file), 'utf8');
    if (file === 'pyproject.toml') {
      const doc = parseToml(text) as { project?: { name?: string; version?: string }; tool?: { poetry?: { name?: string; version?: string } } };
      const name = doc.project?.name ?? doc.tool?.poetry?.name;
      const version = doc.project?.version ?? doc.tool?.poetry?.version;
      if (name && version) return { name, version, purl: purlFor('pypi', name, version), ecosystem: 'pypi' };
      if (name) return { name, version: 'unknown', ecosystem: 'pypi' };
    }
  } catch {
    // The root identity is a convenience; the source list already reports the file.
  }
  return undefined;
}

function finish(
  file: string,
  ecosystem: 'pypi',
  packages: SbomPackage[],
  unresolved: UnresolvedPackage[],
): ResolverResult {
  const deduped = dedupe(packages);
  return {
    packages: deduped,
    unresolved,
    // Every entry in a Python lockfile is a requirement of the project unless it
    // is in a develop section, and those are marked `excluded` at parse time.
    direct: deduped.filter((pkg) => pkg.scope !== 'excluded').map((pkg) => pkg.purl).sort(),
    sources: [{ file, ecosystem, status: 'read', packages: deduped.length }],
  };
}

function dedupe(packages: SbomPackage[]): SbomPackage[] {
  const byPurl = new Map<string, SbomPackage>();
  for (const pkg of packages) if (!byPurl.has(pkg.purl)) byPurl.set(pkg.purl, pkg);
  return [...byPurl.values()].sort((a, b) => a.purl.localeCompare(b.purl));
}

function unreadable(file: string, ecosystem: 'pypi', error: unknown): ResolverResult {
  const detail = error instanceof Error ? error.message : String(error);
  return { packages: [], unresolved: [], sources: [{ file, ecosystem, status: 'unreadable', packages: 0, detail }] };
}
