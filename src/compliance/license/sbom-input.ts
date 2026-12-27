/**
 * The component data the licence analysis reads, from either source Arniko
 * already has: the SBOM inventory it builds from a tree, or an SBOM document a
 * pipeline wrote earlier.
 *
 * A component is `{name, version, purl, ecosystem, licences, scope, source}`.
 * The two properties that matter:
 *
 * - **The licence strings are the manifest's, verbatim.** Nothing is normalized
 *   here; the SPDX reader does that, and the report keeps the original beside
 *   the normalized form.
 * - **Dev-only is `excluded` and nothing else.** The SBOM emitters write a
 *   package's scope as `required`, `optional` or `excluded`, where `excluded`
 *   is the dev/test/provided set that does not ship. A resolver that cannot tell
 *   marks everything required, and the licence gate then judges it as runtime,
 *   which is the conservative reading.
 *
 * A document that cannot be read is a `LicenseSourceError`, never an empty
 * inventory: an empty SBOM would report a tree with no licence obligations.
 */

import { readFile } from 'node:fs/promises';
import { basename } from 'node:path';
import type { SbomInventory } from '../sbom/types.js';

export type LicenseScope = 'runtime' | 'dev';

export interface LicenseComponentInput {
  name: string;
  version: string;
  purl: string;
  ecosystem: string;
  /** Declared licences as written. Empty when the tree states none. */
  licences: string[];
  scope: LicenseScope;
  /** The file the entry was read from. */
  source: string;
}

export interface LicenseUnresolved {
  name: string;
  version?: string;
  ecosystem: string;
  source: string;
  reason: string;
  detail: string;
}

export interface LicenseInput {
  root: { name: string; version: string };
  components: LicenseComponentInput[];
  /** Dependencies the source mentions but could not pin, so no component exists for them. */
  unresolved: LicenseUnresolved[];
  /** Sources that could not be read at all. Their components are absent. */
  unreadable: Array<{ file: string; detail: string }>;
  warnings: string[];
}

/** A source the licence analysis cannot read. The gate exits 2 on it. */
export class LicenseSourceError extends Error {
  readonly exitCode = 2;

  constructor(message: string) {
    super(message);
    this.name = 'LicenseSourceError';
  }
}

function message(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export function fromInventory(inventory: SbomInventory): LicenseInput {
  return {
    root: { name: inventory.root.name, version: inventory.root.version },
    components: inventory.packages.map((pkg) => ({
      name: pkg.name,
      version: pkg.version,
      purl: pkg.purl,
      ecosystem: pkg.ecosystem,
      licences: pkg.licences,
      scope: pkg.scope === 'excluded' ? 'dev' : 'runtime',
      source: pkg.source,
    })),
    unresolved: inventory.unresolved.map((entry) => ({
      name: entry.name,
      ...(entry.version === undefined ? {} : { version: entry.version }),
      ecosystem: entry.ecosystem,
      source: entry.source,
      reason: entry.reason,
      detail: entry.detail,
    })),
    unreadable: inventory.sources
      .filter((source) => source.status === 'unreadable')
      .map((source) => ({ file: source.file, detail: source.detail ?? 'the source could not be read' })),
    warnings: inventory.warnings,
  };
}

type JsonRecord = Record<string, unknown>;

function asRecord(value: unknown): JsonRecord | null {
  return typeof value === 'object' && value !== null && !Array.isArray(value) ? (value as JsonRecord) : null;
}

function asString(value: unknown): string | null {
  return typeof value === 'string' && value.trim() !== '' ? value.trim() : null;
}

function asArray(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function ecosystemOf(purl: string): string {
  return /^pkg:([^/]+)\//.exec(purl)?.[1] ?? 'generic';
}

/**
 * One entry per purl.
 *
 * A CycloneDX document from a monorepo can name the same package twice, once per
 * workspace. The union of their licences is the honest answer, and a scope is
 * runtime when any copy of it is: a dev copy does not make the shipped one a dev
 * dependency.
 */
function mergeComponents(components: LicenseComponentInput[]): LicenseComponentInput[] {
  const byPurl = new Map<string, LicenseComponentInput>();
  for (const component of components) {
    const existing = byPurl.get(component.purl);
    if (!existing) {
      byPurl.set(component.purl, { ...component, licences: [...new Set(component.licences)] });
      continue;
    }
    existing.licences = [...new Set([...existing.licences, ...component.licences])];
    if (component.scope === 'runtime') existing.scope = 'runtime';
  }
  return [...byPurl.values()].sort((a, b) => a.purl.localeCompare(b.purl));
}

function fromCycloneDx(document: JsonRecord, file: string): LicenseInput {
  const metadata = asRecord(document.metadata);
  const rootComponent = asRecord(metadata?.component);
  const rootPurl = rootComponent ? asString(rootComponent.purl) : null;
  const root = {
    name: (rootComponent ? asString(rootComponent.name) : null) ?? basename(file).replace(/\.(cdx|cyclonedx)?\.?json$/i, ''),
    version: (rootComponent ? asString(rootComponent.version) : null) ?? 'unknown',
  };

  const components: LicenseComponentInput[] = [];
  const warnings: string[] = [];
  for (const [index, raw] of asArray(document.components).entries()) {
    const component = asRecord(raw);
    if (!component) {
      warnings.push(`components[${index}] is not an object and was not read`);
      continue;
    }
    const name = asString(component.name);
    const version = asString(component.version);
    if (!name || !version) {
      warnings.push(`components[${index}] has no name or version and was not read`);
      continue;
    }
    const purl = asString(component.purl) ?? `pkg:generic/${encodeURIComponent(name)}@${encodeURIComponent(version)}`;
    // The project itself is metadata.component; counting it would make the
    // product's own licence a dependency finding.
    if (rootPurl !== null && purl === rootPurl) continue;
    components.push({
      name,
      version,
      purl,
      ecosystem: ecosystemOf(purl),
      licences: cycloneDxLicences(component.licenses),
      scope: component.scope === 'excluded' ? 'dev' : 'runtime',
      source: file,
    });
  }

  return { root, components: mergeComponents(components), unresolved: [], unreadable: [], warnings };
}

/** `{license: {id|name}}` and `{expression}` are both legal CycloneDX entries. */
function cycloneDxLicences(raw: unknown): string[] {
  const out: string[] = [];
  for (const entry of asArray(raw)) {
    const record = asRecord(entry);
    if (!record) continue;
    const expression = asString(record.expression);
    if (expression) {
      out.push(expression);
      continue;
    }
    const license = asRecord(record.license);
    const id = license ? (asString(license.id) ?? asString(license.name)) : null;
    if (id) out.push(id);
  }
  return [...new Set(out)];
}

function fromSpdx(document: JsonRecord, file: string): LicenseInput {
  const packages = asArray(document.packages).map(asRecord);
  const described = new Set<string>();
  for (const raw of asArray(document.relationships)) {
    const relationship = asRecord(raw);
    if (!relationship || relationship.relationshipType !== 'DESCRIBES') continue;
    const target = asString(relationship.relatedSpdxElement);
    if (target) described.add(target);
  }

  const rootEntry = packages.find((pkg) => pkg !== null && described.has(asString(pkg.SPDXID) ?? ''));
  const root = {
    name: (rootEntry ? asString(rootEntry.name) : null) ?? basename(file).replace(/\.spdx\.json$/i, ''),
    version: (rootEntry ? asString(rootEntry.versionInfo) : null) ?? 'unknown',
  };

  const components: LicenseComponentInput[] = [];
  const warnings: string[] = [];
  for (const [index, pkg] of packages.entries()) {
    if (!pkg) {
      warnings.push(`packages[${index}] is not an object and was not read`);
      continue;
    }
    const id = asString(pkg.SPDXID);
    if (id !== null && described.has(id)) continue;
    const name = asString(pkg.name);
    const version = asString(pkg.versionInfo);
    if (!name || !version) {
      warnings.push(`packages[${index}] has no name or version and was not read`);
      continue;
    }
    const purl = spdxPurl(pkg) ?? `pkg:generic/${encodeURIComponent(name)}@${encodeURIComponent(version)}`;
    const declared = asString(pkg.licenseDeclared);
    const licences =
      declared === null || declared === 'NOASSERTION' || declared === 'NONE' ? [] : [declared];
    components.push({
      name,
      version,
      purl,
      ecosystem: ecosystemOf(purl),
      licences,
      // SPDX 2.3 has no scope field in the package section that survives our
      // emitter, so nothing is claimed about dev-only and everything is runtime.
      scope: 'runtime',
      source: file,
    });
  }

  if (components.length > 0) {
    warnings.push(
      'an SPDX document carries no dev/runtime split, so every component in it is judged as runtime; use the CycloneDX document or a live tree to separate dev dependencies',
    );
  }

  return { root, components: mergeComponents(components), unresolved: [], unreadable: [], warnings };
}

function spdxPurl(pkg: JsonRecord): string | null {
  for (const raw of asArray(pkg.externalRefs)) {
    const ref = asRecord(raw);
    if (ref && ref.referenceType === 'purl') return asString(ref.referenceLocator);
  }
  return null;
}

/** An SBOM document in either format the product writes. */
export function fromSbomDocument(document: unknown, file: string): LicenseInput {
  const record = asRecord(document);
  if (!record) throw new LicenseSourceError(`${file}: the document is not a JSON object`);
  if (record.bomFormat === 'CycloneDX') return fromCycloneDx(record, file);
  if (typeof record.spdxVersion === 'string') return fromSpdx(record, file);
  throw new LicenseSourceError(
    `${file}: neither a CycloneDX document (no bomFormat) nor an SPDX document (no spdxVersion)`,
  );
}

export async function readSbomFile(path: string): Promise<LicenseInput> {
  let text: string;
  try {
    text = await readFile(path, 'utf8');
  } catch (error) {
    throw new LicenseSourceError(`${path} could not be read: ${message(error)}`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (error) {
    throw new LicenseSourceError(`${path} is not JSON: ${message(error)}`);
  }
  return fromSbomDocument(parsed, path);
}
