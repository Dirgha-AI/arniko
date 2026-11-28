/**
 * CycloneDX 1.5 SBOM generation from a pnpm lockfile.
 *
 * Every value in the document is copied from evidence on disk:
 *
 * - component versions and dependency edges come from `pnpm-lock.yaml`;
 * - component hashes are the `resolution.integrity` values recorded in that
 *   lockfile (the digest of the published tarball), base64-decoded to the hex
 *   form CycloneDX requires - not a hash derived from the component name;
 * - licences are the `license` value of each package's own installed
 *   `package.json`, passed through verbatim. A package whose metadata states no
 *   licence is emitted without a licence rather than with a guess.
 *
 * There is no network access and no registry lookup: the document describes the
 * tree that is installed in the project directory.
 */

import { createHash } from 'node:crypto';
import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { parseAllDocuments } from 'yaml';

export const CYCLONEDX_SPEC_VERSION = '1.5' as const;

export interface CycloneDxLicense {
  license: { name: string };
}

export interface CycloneDxHash {
  alg: 'SHA-1' | 'SHA-256' | 'SHA-384' | 'SHA-512';
  content: string;
}

export interface SbomComponent {
  type: 'library';
  'bom-ref': string;
  name: string;
  version: string;
  purl: string;
  scope?: 'required' | 'optional' | 'excluded';
  hashes?: CycloneDxHash[];
  licenses?: CycloneDxLicense[];
}

export interface CycloneDxDocument {
  bomFormat: 'CycloneDX';
  specVersion: typeof CYCLONEDX_SPEC_VERSION;
  serialNumber: string;
  version: number;
  metadata: {
    timestamp: string;
    tools: { components: Array<{ type: 'application'; name: string; version: string }> };
    component: {
      type: 'application';
      'bom-ref': string;
      name: string;
      version: string;
      purl: string;
      licenses?: CycloneDxLicense[];
    };
  };
  components: SbomComponent[];
  dependencies: Array<{ ref: string; dependsOn: string[] }>;
}

export interface SbomStats {
  components: number;
  withHashes: number;
  licencesResolved: number;
  licencesUnresolved: number;
}

export interface SbomResult {
  document: CycloneDxDocument;
  stats: SbomStats;
  /** Facts a reader should know before trusting the document, such as unread licences. */
  warnings: string[];
}

export interface SbomOptions {
  /** Directory holding `package.json`, `pnpm-lock.yaml`, and `node_modules`. */
  projectPath?: string;
  /** Overrides the document timestamp; tests pin it for a reproducible document. */
  timestamp?: Date;
  /** Version of the generating tool recorded in `metadata.tools`. */
  toolVersion?: string;
}

interface PackageManifest {
  name?: string;
  version?: string;
  license?: unknown;
  licenses?: unknown;
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
}

interface LockRef {
  specifier?: string;
  version: string;
}

interface LockImporter {
  dependencies?: Record<string, LockRef>;
  devDependencies?: Record<string, LockRef>;
  optionalDependencies?: Record<string, LockRef>;
}

interface LockSnapshot {
  dependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
}

interface LockPackage {
  resolution?: { integrity?: string; tarball?: string; directory?: string };
}

interface Lockfile {
  importers: Record<string, LockImporter>;
  packages: Record<string, LockPackage>;
  snapshots: Record<string, LockSnapshot>;
}

interface DependencyRef {
  /** Key into `snapshots`: `name@version(suffix)` in the canonical package name. */
  key: string;
  /** The package's real name, which differs from the dependency's name for an alias. */
  name: string;
  version: string;
}

interface ResolvedComponent {
  name: string;
  version: string;
  ref: string;
  integrity?: string;
  scope: 'required' | 'optional' | 'excluded';
  dependsOn: Set<string>;
}

const HASH_ALGORITHMS: Record<string, CycloneDxHash['alg']> = {
  sha1: 'SHA-1',
  sha256: 'SHA-256',
  sha384: 'SHA-384',
  sha512: 'SHA-512',
};

export class SBOMGenerator {
  async generate(options: SbomOptions = {}): Promise<SbomResult> {
    const projectPath = options.projectPath ?? process.cwd();
    const manifest = await readJson<PackageManifest>(join(projectPath, 'package.json'));
    if (!manifest?.name || !manifest.version) {
      throw new Error(`No package.json with a name and version in ${projectPath}`);
    }

    const lock = await readLockfile(projectPath);
    const importer = lock.importers['.'];
    if (!importer) {
      throw new Error(`pnpm-lock.yaml in ${projectPath} has no root importer`);
    }

    const direct = {
      required: toEntries(importer.dependencies),
      optional: toEntries(importer.optionalDependencies),
      dev: toEntries(importer.devDependencies),
    };

    // Each seed class is walked separately: a package that is reachable from a
    // required dependency stays required even when an optional dependency (or an
    // alias of one) points at the same package.
    const required = walkSnapshots(direct.required, lock.snapshots);
    const optional = walkSnapshots(direct.optional, lock.snapshots);
    const development = walkSnapshots(direct.dev, lock.snapshots);

    const licences = await readInstalledLicences(projectPath);
    const warnings: string[] = [];
    if (licences.size === 0) {
      warnings.push(
        `no installed packages found under ${join(projectPath, 'node_modules')}; licences are reported as unread rather than guessed`,
      );
    }

    const rootRef = npmPurl(manifest.name, manifest.version);
    const components = new Map<string, ResolvedComponent>();

    for (const [key] of required.entries) {
      addComponent(components, key, 'required', lock.packages);
    }
    for (const [key] of optional.entries) {
      if (required.keys.has(key)) continue;
      addComponent(components, key, 'optional', lock.packages);
    }
    for (const [key] of development.entries) {
      if (required.keys.has(key) || optional.keys.has(key)) continue;
      addComponent(components, key, 'excluded', lock.packages);
    }

    const reachable = new Map<string, LockSnapshot>();
    for (const collection of [required, optional, development]) {
      for (const [key, snapshot] of collection.entries) reachable.set(key, snapshot);
    }

    for (const [key, snapshot] of reachable) {
      const parsed = splitLockKey(key);
      if (!parsed) continue;
      const component = components.get(npmPurl(parsed.name, plainVersion(parsed.version)));
      if (!component) continue;
      for (const [name, version] of Object.entries({
        ...(snapshot.dependencies ?? {}),
        ...(snapshot.optionalDependencies ?? {}),
      })) {
        const child = resolveDependency(name, version);
        const ref = npmPurl(child.name, child.version);
        if (ref !== rootRef) component.dependsOn.add(ref);
      }
    }

    let licencesResolved = 0;
    let licencesUnresolved = 0;
    let notInstalled = 0;
    const emitted: SbomComponent[] = [];

    for (const component of [...components.values()].sort((a, b) => a.ref.localeCompare(b.ref))) {
      const key = `${component.name}@${component.version}`;
      const licence = licences.get(key) ?? null;
      if (licence) licencesResolved++;
      else {
        licencesUnresolved++;
        if (!licences.has(key)) notInstalled++;
      }

      const entry: SbomComponent = {
        type: 'library',
        'bom-ref': component.ref,
        name: component.name,
        version: component.version,
        purl: component.ref,
        scope: component.scope,
      };

      const hash = component.integrity ? hashFromIntegrity(component.integrity) : null;
      if (hash) entry.hashes = [hash];
      if (licence) entry.licenses = [{ license: { name: licence } }];

      emitted.push(entry);
    }

    if (notInstalled > 0) {
      warnings.push(
        `${notInstalled} of ${emitted.length} components are not installed for this platform, so their package.json could not be read; their licence is unknown and none is emitted`,
      );
    }
    if (licencesUnresolved - notInstalled > 0) {
      warnings.push(
        `${licencesUnresolved - notInstalled} components state no licence in their package.json; none is emitted rather than a guess`,
      );
    }
    const withoutHashes = emitted.length - emitted.filter((c) => c.hashes).length;
    if (withoutHashes > 0) {
      warnings.push(`${withoutHashes} components have no integrity hash in the lockfile`);
    }

    const timestamp = options.timestamp ?? new Date();
    const dependencies = [
      {
        ref: rootRef,
        dependsOn: [
          ...new Set([...direct.required, ...direct.optional, ...direct.dev].map((dependency) => npmPurl(dependency.name, dependency.version))),
        ].sort(),
      },
      ...[...components.values()]
        .sort((a, b) => a.ref.localeCompare(b.ref))
        .map((component) => ({ ref: component.ref, dependsOn: [...component.dependsOn].sort() })),
    ];

    const rootLicence = licenceFromManifest(manifest);
    const document: CycloneDxDocument = {
      bomFormat: 'CycloneDX',
      specVersion: CYCLONEDX_SPEC_VERSION,
      serialNumber: serialNumberFor(emitted),
      version: 1,
      metadata: {
        timestamp: timestamp.toISOString(),
        tools: {
          components: [{ type: 'application', name: 'arniko', version: options.toolVersion ?? '0.0.0' }],
        },
        component: {
          type: 'application',
          'bom-ref': rootRef,
          name: manifest.name,
          version: manifest.version,
          purl: rootRef,
          ...(rootLicence ? { licenses: [{ license: { name: rootLicence } }] } : {}),
        },
      },
      components: emitted,
      dependencies,
    };

    return {
      document,
      stats: {
        components: emitted.length,
        withHashes: emitted.length - withoutHashes,
        licencesResolved,
        licencesUnresolved,
      },
      warnings,
    };
  }
}

/** `pkg:npm/name@version`, percent-encoding the `@` of a scoped package. */
export function npmPurl(name: string, version: string): string {
  const encoded = name.startsWith('@') ? `%40${name.slice(1)}` : name;
  return `pkg:npm/${encoded}@${version}`;
}

function splitLockKey(key: string): { name: string; version: string } | null {
  const at = key.indexOf('@', 1);
  if (at <= 0) return null;
  return { name: key.slice(0, at), version: key.slice(at + 1) };
}

/** Drops the peer-resolution suffix pnpm appends: `1.0.0(peer@2.0.0)`. */
function plainVersion(version: string): string {
  const [base] = version.split('(');
  return base ?? version;
}

const PACKAGE_NAME = /^(@[a-z0-9._~-]+\/)?[a-z0-9._~-]+$/i;

/**
 * Resolves a dependency entry to its snapshot key and canonical identity.
 *
 * An aliased dependency (`compat: npm:wrap-ansi@7.0.0`) is recorded with the
 * version `wrap-ansi@7.0.0`, so the dependency name is not part of the key and
 * the alias must be unwrapped here or the package and its subtree are lost.
 */
function resolveDependency(name: string, version: string): DependencyRef {
  const aliased = splitLockKey(version);
  if (aliased && PACKAGE_NAME.test(aliased.name) && /^\d/.test(aliased.version)) {
    return { key: version, name: aliased.name, version: plainVersion(aliased.version) };
  }
  return { key: `${name}@${version}`, name, version: plainVersion(version) };
}

function toEntries(deps: Record<string, LockRef> | undefined): DependencyRef[] {
  return Object.entries(deps ?? {})
    .filter(([, ref]) => typeof ref?.version === 'string' && ref.version !== '')
    .map(([name, ref]) => resolveDependency(name, ref.version));
}

function walkSnapshots(
  seeds: DependencyRef[],
  snapshots: Record<string, LockSnapshot>,
): { keys: Set<string>; entries: Array<[string, LockSnapshot]> } {
  const keys = new Set<string>();
  const entries: Array<[string, LockSnapshot]> = [];
  const queue = seeds.map((seed) => seed.key);

  while (queue.length > 0) {
    const key = queue.shift();
    if (key === undefined || keys.has(key)) continue;
    const snapshot = snapshots[key];
    if (!snapshot) continue;
    keys.add(key);
    entries.push([key, snapshot]);
    for (const [name, version] of Object.entries({
      ...(snapshot.dependencies ?? {}),
      ...(snapshot.optionalDependencies ?? {}),
    })) {
      const childKey = resolveDependency(name, version).key;
      if (!keys.has(childKey)) queue.push(childKey);
    }
  }

  return { keys, entries };
}

function addComponent(
  components: Map<string, ResolvedComponent>,
  key: string,
  scope: ResolvedComponent['scope'],
  packages: Record<string, LockPackage>,
): void {
  const parsed = splitLockKey(key);
  if (!parsed) return;
  const version = plainVersion(parsed.version);
  if (version.startsWith('link:') || version.startsWith('file:')) return;

  const ref = npmPurl(parsed.name, version);
  if (components.has(ref)) return;

  components.set(ref, {
    name: parsed.name,
    version,
    ref,
    integrity: packages[`${parsed.name}@${version}`]?.resolution?.integrity,
    scope,
    dependsOn: new Set<string>(),
  });
}

/**
 * Turns an SSRI integrity value into a CycloneDX hash: the algorithm comes from
 * the lockfile's own prefix and the digest is the decoded bytes, hex-encoded.
 */
function hashFromIntegrity(integrity: string): CycloneDxHash | null {
  const match = /^(sha1|sha256|sha384|sha512)-([A-Za-z0-9+/]+={0,2})$/.exec(integrity);
  if (!match?.[1] || !match[2]) return null;
  const alg = HASH_ALGORITHMS[match[1]];
  if (!alg) return null;
  const content = Buffer.from(match[2], 'base64').toString('hex');
  if (content.length < 32) return null;
  return { alg, content };
}

function licenceFromManifest(manifest: PackageManifest): string | null {
  const raw = manifest.license;
  if (typeof raw === 'string' && raw.trim() !== '') return raw.trim();
  if (raw && typeof raw === 'object') {
    const type = (raw as { type?: unknown }).type;
    if (typeof type === 'string' && type.trim() !== '') return type.trim();
  }
  if (Array.isArray(manifest.licenses)) {
    const types = manifest.licenses
      .map((entry) => (typeof entry === 'string' ? entry : (entry as { type?: unknown })?.type))
      .filter((type): type is string => typeof type === 'string' && type.trim() !== '');
    if (types.length > 0) return types.join(' OR ');
  }
  return null;
}

/**
 * The serial is a UUID derived from the component set, so regenerating an
 * unchanged tree with a pinned timestamp produces the same document instead of
 * a fresh identifier on every run.
 */
function serialNumberFor(components: SbomComponent[]): string {
  const digest = createHash('sha256')
    .update(components.map((c) => `${c['bom-ref']}#${c.hashes?.[0]?.content ?? ''}`).join('\n'))
    .digest('hex');
  const variant = ((parseInt(digest.slice(16, 18), 16) & 0x3f) | 0x80).toString(16).padStart(2, '0');
  return `urn:uuid:${digest.slice(0, 8)}-${digest.slice(8, 12)}-5${digest.slice(13, 16)}-${variant}${digest.slice(18, 20)}-${digest.slice(20, 32)}`;
}

async function readLockfile(projectPath: string): Promise<Lockfile> {
  const lockPath = join(projectPath, 'pnpm-lock.yaml');
  let text: string;
  try {
    text = await readFile(lockPath, 'utf8');
  } catch {
    throw new Error(`No pnpm-lock.yaml in ${projectPath}: an SBOM needs a lockfile to describe`);
  }

  const documents = parseAllDocuments(text).map((document) => document.toJS() as Partial<Lockfile> | null);
  // A project with no dependencies still has a root importer, written as an
  // empty mapping (or with only peer/config metadata), and no graph keys at all.
  const candidates = documents.filter((document) => document?.importers?.['.'] !== undefined);
  const lock = candidates[candidates.length - 1];
  if (!lock?.importers) {
    throw new Error(`Could not read the project importer from ${lockPath}`);
  }
  const importer = lock.importers['.'];
  const declaresDependencies = Boolean(
    importer && (importer.dependencies || importer.devDependencies || importer.optionalDependencies),
  );
  if (declaresDependencies && (!lock.packages || !lock.snapshots)) {
    throw new Error(`${lockPath} declares dependencies but has no dependency graph`);
  }

  return {
    importers: lock.importers,
    packages: lock.packages ?? {},
    snapshots: lock.snapshots ?? {},
  };
}

/**
 * Licence strings for installed packages, keyed `name@version`, taken from each
 * package's own `package.json`. Both the pnpm virtual store and a hoisted
 * `node_modules` layout are read, so the result does not depend on the manager.
 */
async function readInstalledLicences(projectPath: string): Promise<Map<string, string | null>> {
  const index = new Map<string, string | null>();
  await collectLicences(join(projectPath, 'node_modules'), index);

  const store = join(projectPath, 'node_modules', '.pnpm');
  for (const entry of await safeReaddir(store)) {
    await collectLicences(join(store, entry, 'node_modules'), index);
  }

  return index;
}

async function collectLicences(nodeModulesPath: string, index: Map<string, string | null>): Promise<void> {
  for (const entry of await safeReaddir(nodeModulesPath)) {
    if (entry.startsWith('.')) continue;
    const directories = entry.startsWith('@')
      ? (await safeReaddir(join(nodeModulesPath, entry))).map((name) => join(nodeModulesPath, entry, name))
      : [join(nodeModulesPath, entry)];

    for (const directory of directories) {
      const manifest = await readJson<PackageManifest>(join(directory, 'package.json'));
      if (!manifest?.name || !manifest.version) continue;
      const key = `${manifest.name}@${manifest.version}`;
      if (index.has(key)) continue;
      index.set(key, licenceFromManifest(manifest));
    }
  }
}

async function readJson<T>(path: string): Promise<T | null> {
  try {
    return JSON.parse(await readFile(path, 'utf8')) as T;
  } catch {
    return null;
  }
}

async function safeReaddir(path: string): Promise<string[]> {
  try {
    return await readdir(path);
  } catch {
    return [];
  }
}
