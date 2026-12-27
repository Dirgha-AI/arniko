/**
 * Reading an SBOM back into the same inventory shape the emitters render.
 *
 * CycloneDX 1.6 and SPDX 2.3 describe the same components in different shapes:
 * CycloneDX keys components by `bom-ref` and puts the graph in `dependencies`,
 * while SPDX gives every package an `SPDXID`, a root package tied to the
 * document by `DESCRIBES`, and `DEPENDS_ON` relationships between those ids.
 * Both are read here into one inventory so a document written by Arniko — or
 * by another tool — can be validated, compared or matched without a second
 * model of what an SBOM is.
 *
 * No network is used and no field is invented: an ecosystem comes from the
 * package URL or an explicit `arniko:ecosystem` property, and a document that
 * cannot identify one is refused with the component named.
 */

import { inventoryCoverage } from './coverage.js';
import { ECOSYSTEMS, type Ecosystem, type SbomHash, type SbomInventory, type SbomPackage, type SbomSource, type UnresolvedPackage, type UnresolvedReason } from './types.js';
import { formatIssues, validateCycloneDxDocument, validateSpdxDocument } from './validate.js';

export type SbomFormat = 'cyclonedx' | 'spdx';

export interface IngestedSbom extends SbomInventory {
  format: SbomFormat;
  specVersion: string;
}

const PURL_ECOSYSTEM: Record<string, Ecosystem> = {
  npm: 'npm',
  pypi: 'pypi',
  golang: 'golang',
  maven: 'maven',
  cargo: 'cargo',
  gem: 'gem',
  composer: 'composer',
  nuget: 'nuget',
};

const UNRESOLVED_REASONS = new Set<UnresolvedReason>([
  'unpinned_version',
  'no_version',
  'no_lockfile',
  'unreadable_source',
  'licence_unread',
]);

const CDX_TO_HASH: Record<string, SbomHash['alg']> = {
  'SHA-1': 'SHA-1',
  'SHA-256': 'SHA-256',
  'SHA-384': 'SHA-384',
  'SHA-512': 'SHA-512',
};

const SPDX_TO_HASH: Record<string, SbomHash['alg']> = {
  SHA1: 'SHA-1',
  SHA256: 'SHA-256',
  SHA384: 'SHA-384',
  SHA512: 'SHA-512',
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function str(value: unknown): string | null {
  return typeof value === 'string' && value.trim() !== '' ? value.trim() : null;
}

function isEcosystem(value: unknown): value is Ecosystem {
  return typeof value === 'string' && (ECOSYSTEMS as readonly string[]).includes(value);
}

interface ParsedPurl {
  type: string;
  name: string;
  version: string;
  ecosystem: Ecosystem | null;
}

function parsePurl(purl: string): ParsedPurl | null {
  if (!purl.startsWith('pkg:')) return null;
  let rest = purl.slice(4);
  const subpath = rest.indexOf('#');
  if (subpath >= 0) rest = rest.slice(0, subpath);
  const qualifiers = rest.indexOf('?');
  if (qualifiers >= 0) rest = rest.slice(0, qualifiers);
  const slash = rest.indexOf('/');
  if (slash <= 0) return null;
  const type = rest.slice(0, slash).toLowerCase();
  const tail = rest.slice(slash + 1);
  const at = tail.lastIndexOf('@');
  if (at <= 0) return null;
  let name = tail.slice(0, at);
  let version = tail.slice(at + 1);
  try {
    name = decodeURIComponent(name);
    version = decodeURIComponent(version);
  } catch {
    // Keep the literal spelling when a percent escape is malformed; the
    // validator has already accepted the purl prefix and the caller will see
    // exactly what the document carried.
  }
  return { type, name, version, ecosystem: PURL_ECOSYSTEM[type] ?? null };
}

/** Detects the format from the document's own discriminator fields. */
export function detectSbomFormat(value: unknown): SbomFormat {
  if (!isRecord(value)) throw new Error('SBOM must be a JSON object');
  if (value.bomFormat === 'CycloneDX') return 'cyclonedx';
  if (typeof value.spdxVersion === 'string' && value.spdxVersion.startsWith('SPDX-')) return 'spdx';
  throw new Error('unrecognised SBOM format: expected bomFormat "CycloneDX" or an spdxVersion field');
}

/**
 * Parses a JSON string or an already-parsed object, validates it structurally,
 * and returns the inventory it describes. Throws on malformed or invalid input.
 */
export function ingestSbom(input: string | unknown): IngestedSbom {
  let value: unknown;
  if (typeof input === 'string') {
    try {
      value = JSON.parse(input);
    } catch (error) {
      throw new Error(`SBOM is not valid JSON: ${error instanceof Error ? error.message : String(error)}`);
    }
  } else {
    value = input;
  }

  const format = detectSbomFormat(value);
  if (format === 'cyclonedx') {
    const issues = validateCycloneDxDocument(value);
    if (issues.length > 0) throw new Error(formatIssues('CycloneDX 1.6', issues));
    return parseCycloneDx(value as Record<string, unknown>);
  }
  const issues = validateSpdxDocument(value);
  if (issues.length > 0) throw new Error(formatIssues('SPDX 2.3', issues));
  return parseSpdx(value as Record<string, unknown>);
}

export function parseCycloneDx(document: Record<string, unknown>): IngestedSbom {
  const metadata = document.metadata as Record<string, unknown>;
  const rootComponent = metadata.component as Record<string, unknown>;
  const rootProperties = propertyMap(rootComponent.properties);
  const rootBomRef = str(rootComponent['bom-ref']) ?? '';
  const rootPurl = str(rootComponent.purl) ?? (rootBomRef.startsWith('pkg:') ? rootBomRef : null);
  const rootParsed = rootPurl ? parsePurl(rootPurl) : null;
  const rootEcosystem = isEcosystem(rootProperties.get('arniko:ecosystem'))
    ? (rootProperties.get('arniko:ecosystem') as Ecosystem)
    : (rootParsed?.ecosystem ?? undefined);

  const components = Array.isArray(document.components) ? (document.components as unknown[]) : [];
  const knownPurls = new Set<string>();
  const bomRefToPurl = new Map<string, string>();
  const purlToBomRef = new Map<string, string>();

  const packages: SbomPackage[] = [];
  for (const raw of components) {
    if (!isRecord(raw)) continue;
    const name = str(raw.name) ?? '';
    const version = str(raw.version) ?? '';
    const purl = str(raw.purl) ?? '';
    const parsed = parsePurl(purl);
    const properties = propertyMap(raw.properties);
    const declared = properties.get('arniko:ecosystem');
    const ecosystem = isEcosystem(declared) ? declared : parsed?.ecosystem;
    if (!ecosystem) {
      throw new Error(`component ${name}${version ? `@${version}` : ''} has no recognised ecosystem in its purl or properties`);
    }
    const bomRef = str(raw['bom-ref']) ?? purl;
    knownPurls.add(purl);
    bomRefToPurl.set(bomRef, purl);
    purlToBomRef.set(purl, bomRef);

    const hashes: SbomHash[] = [];
    if (Array.isArray(raw.hashes)) {
      for (const hash of raw.hashes) {
        if (!isRecord(hash)) continue;
        const alg = CDX_TO_HASH[str(hash.alg) ?? ''];
        const content = str(hash.content);
        if (alg && content) hashes.push({ alg, content: content.toLowerCase() });
      }
    }

    const licences: string[] = [];
    if (Array.isArray(raw.licenses)) {
      for (const license of raw.licenses) {
        if (!isRecord(license)) continue;
        if (isRecord(license.license)) {
          const value = str(license.license.name) ?? str(license.license.id);
          if (value) licences.push(value);
        } else {
          const expression = str(license.expression);
          if (expression) licences.push(expression);
        }
      }
    }

    const scope = raw.scope === 'optional' || raw.scope === 'excluded' ? raw.scope : 'required';
    packages.push({
      name,
      version,
      purl,
      ecosystem,
      licences,
      hashes,
      scope,
      dependsOn: [],
      source: properties.get('arniko:source') ?? 'cyclonedx',
      foundBy: properties.get('arniko:foundBy') ?? 'cyclonedx',
    });
  }

  const dependencyEdges = new Map<string, string[]>();
  if (Array.isArray(document.dependencies)) {
    for (const dependency of document.dependencies) {
      if (!isRecord(dependency)) continue;
      const ref = str(dependency.ref);
      if (!ref) continue;
      const targets = Array.isArray(dependency.dependsOn)
        ? dependency.dependsOn.filter((target): target is string => typeof target === 'string')
        : [];
      dependencyEdges.set(ref, targets);
    }
  }

  const translateTargets = (ref: string): string[] => {
    const targets = dependencyEdges.get(ref) ?? [];
    const purls: string[] = [];
    for (const target of targets) {
      const purl = bomRefToPurl.get(target) ?? (knownPurls.has(target) ? target : null);
      if (purl) purls.push(purl);
    }
    return [...new Set(purls)].sort();
  };

  for (const pkg of packages) {
    const bomRef = purlToBomRef.get(pkg.purl) ?? pkg.purl;
    pkg.dependsOn = translateTargets(bomRef);
  }

  const direct = [...new Set(translateTargets(rootBomRef))].sort();

  const unresolved: UnresolvedPackage[] = [];
  const sources: SbomSource[] = [];
  const warnings: string[] = [];
  const metadataProperties = Array.isArray(metadata.properties) ? metadata.properties : [];
  for (const property of metadataProperties) {
    if (!isRecord(property)) continue;
    const name = str(property.name);
    const value = typeof property.value === 'string' ? property.value : '';
    if (!name) continue;
    if (name.startsWith('arniko:unresolved:')) {
      const ecosystem = name.slice('arniko:unresolved:'.length);
      const parsed = parseUnresolvedValue(value);
      if (isEcosystem(ecosystem) && parsed) {
        unresolved.push({
          name: parsed.name,
          ...(parsed.version ? { version: parsed.version } : {}),
          ecosystem,
          source: 'cyclonedx',
          reason: parsed.reason,
          detail: parsed.detail,
        });
      }
      continue;
    }
    if (name === 'arniko:source') {
      const parsed = parseSourceValue(value);
      if (parsed && isEcosystem(parsed.ecosystem)) {
        sources.push({
          file: parsed.file,
          ecosystem: parsed.ecosystem,
          status: parsed.status,
          packages: parsed.packages,
          ...(parsed.detail ? { detail: parsed.detail } : {}),
        });
      }
      continue;
    }
    if (name === 'arniko:warning' && value) warnings.push(value);
  }

  const sortedPackages = packages.sort((a, b) => a.purl.localeCompare(b.purl));
  const sortedSources = sources.sort((a, b) => a.file.localeCompare(b.file));
  return {
    format: 'cyclonedx',
    specVersion: str(document.specVersion) ?? '',
    root: {
      name: str(rootComponent.name) ?? '',
      version: str(rootComponent.version) ?? '',
      ...(rootPurl ? { purl: rootPurl } : {}),
      ...(rootEcosystem ? { ecosystem: rootEcosystem } : {}),
    },
    direct,
    packages: sortedPackages,
    unresolved,
    sources: sortedSources,
    warnings,
    coverage: inventoryCoverage({ sources: sortedSources, packages: sortedPackages, unresolved }),
  };
}

export function parseSpdx(document: Record<string, unknown>): IngestedSbom {
  const rawPackages = Array.isArray(document.packages) ? (document.packages as unknown[]) : [];
  const packagesById = new Map<string, Record<string, unknown>>();
  const purlById = new Map<string, string>();
  for (const raw of rawPackages) {
    if (!isRecord(raw)) continue;
    const id = str(raw.SPDXID);
    if (!id) continue;
    packagesById.set(id, raw);
    const purl = purlFromSpdx(raw);
    if (purl) purlById.set(id, purl);
  }

  const relationships = Array.isArray(document.relationships) ? (document.relationships as unknown[]) : [];
  let rootId: string | null = null;
  const edges = new Map<string, string[]>();
  for (const relationship of relationships) {
    if (!isRecord(relationship)) continue;
    const from = str(relationship.spdxElementId);
    const to = str(relationship.relatedSpdxElement);
    const type = str(relationship.relationshipType);
    if (!from || !to || !type) continue;
    if (from === 'SPDXRef-DOCUMENT' && type === 'DESCRIBES') {
      if (!rootId) rootId = to;
      continue;
    }
    if (type !== 'DEPENDS_ON') continue;
    const list = edges.get(from) ?? [];
    list.push(to);
    edges.set(from, list);
  }
  if (!rootId) throw new Error('SPDX document has no DESCRIBES relationship naming its root package');
  const rootRaw = packagesById.get(rootId);
  if (!rootRaw) throw new Error(`SPDX root package ${rootId} is not in packages`);

  const rootPurl = purlById.get(rootId) ?? null;
  const rootParsed = rootPurl ? parsePurl(rootPurl) : null;

  const packages: SbomPackage[] = [];
  for (const [id, raw] of packagesById) {
    if (id === rootId) continue;
    const name = str(raw.name) ?? '';
    const version = str(raw.versionInfo) ?? '';
    const purl = purlById.get(id);
    if (!purl) {
      throw new Error(`SPDX package ${name}${version ? `@${version}` : ''} has no purl externalRef, so its ecosystem cannot be read`);
    }
    const parsed = parsePurl(purl);
    const ecosystem = parsed?.ecosystem;
    if (!ecosystem) {
      throw new Error(`SPDX package ${name}${version ? `@${version}` : ''} has a purl with an unrecognised ecosystem type`);
    }

    const hashes: SbomHash[] = [];
    if (Array.isArray(raw.checksums)) {
      for (const checksum of raw.checksums) {
        if (!isRecord(checksum)) continue;
        const alg = SPDX_TO_HASH[str(checksum.algorithm) ?? ''];
        const value = str(checksum.checksumValue);
        if (alg && value) hashes.push({ alg, content: value.toLowerCase() });
      }
    }

    const declared = str(raw.licenseDeclared);
    const licences = declared && declared !== 'NOASSERTION' && declared !== 'NONE' ? [declared] : [];
    const dependsOn = (edges.get(id) ?? [])
      .map((target) => purlById.get(target) ?? null)
      .filter((target): target is string => target !== null && target !== purl);

    packages.push({
      name,
      version,
      purl,
      ecosystem,
      licences,
      hashes,
      scope: 'required',
      dependsOn: [...new Set(dependsOn)].sort(),
      source: 'spdx',
      foundBy: 'spdx',
    });
  }

  const direct = [...new Set((edges.get(rootId) ?? []).map((target) => purlById.get(target) ?? null).filter((purl): purl is string => purl !== null))].sort();

  const unresolved: UnresolvedPackage[] = [];
  const sources: SbomSource[] = [];
  const annotations = Array.isArray(document.annotations) ? document.annotations : [];
  for (const annotation of annotations) {
    if (!isRecord(annotation)) continue;
    const comment = typeof annotation.comment === 'string' ? annotation.comment : '';
    const unresolvedMatch = /^unresolved (\S+) package (.*) from (.*?): ([a-z_]+) — (.*)$/.exec(comment);
    if (unresolvedMatch?.[1] && unresolvedMatch[2] !== undefined && unresolvedMatch[3] !== undefined && unresolvedMatch[4] && unresolvedMatch[5] !== undefined) {
      const ecosystem = unresolvedMatch[1];
      if (!isEcosystem(ecosystem)) continue;
      const reason = UNRESOLVED_REASONS.has(unresolvedMatch[4] as UnresolvedReason) ? (unresolvedMatch[4] as UnresolvedReason) : 'no_version';
      const { name, version } = splitNameVersion(unresolvedMatch[2]);
      unresolved.push({
        name,
        ...(version ? { version } : {}),
        ecosystem,
        source: unresolvedMatch[3],
        reason,
        detail: unresolvedMatch[5],
      });
      continue;
    }
    const sourceMatch = /^unreadable (\S+) source (\S+): (.*)$/.exec(comment);
    if (sourceMatch?.[1] && sourceMatch[2] && sourceMatch[3] !== undefined && isEcosystem(sourceMatch[1])) {
      sources.push({
        file: sourceMatch[2],
        ecosystem: sourceMatch[1],
        status: 'unreadable',
        packages: 0,
        detail: sourceMatch[3],
      });
    }
  }

  const sortedPackages = packages.sort((a, b) => a.purl.localeCompare(b.purl));
  const sortedSources = sources.sort((a, b) => a.file.localeCompare(b.file));
  return {
    format: 'spdx',
    specVersion: str(document.spdxVersion) ?? '',
    root: {
      name: str(rootRaw.name) ?? '',
      version: str(rootRaw.versionInfo) ?? '',
      ...(rootPurl ? { purl: rootPurl } : {}),
      ...(rootParsed?.ecosystem ? { ecosystem: rootParsed.ecosystem } : {}),
    },
    direct,
    packages: sortedPackages,
    unresolved,
    sources: sortedSources,
    warnings: [],
    coverage: inventoryCoverage({ sources: sortedSources, packages: sortedPackages, unresolved }),
  };
}

function propertyMap(value: unknown): Map<string, string> {
  const map = new Map<string, string>();
  if (!Array.isArray(value)) return map;
  for (const property of value) {
    if (!isRecord(property)) continue;
    const name = str(property.name);
    if (name && typeof property.value === 'string') map.set(name, property.value);
  }
  return map;
}

function purlFromSpdx(raw: Record<string, unknown>): string | null {
  if (!Array.isArray(raw.externalRefs)) return null;
  for (const ref of raw.externalRefs) {
    if (!isRecord(ref)) continue;
    const locator = str(ref.referenceLocator);
    if (str(ref.referenceType) === 'purl' && locator?.startsWith('pkg:')) return locator;
    if (locator?.startsWith('pkg:')) return locator;
  }
  return null;
}

function splitNameVersion(value: string): { name: string; version?: string } {
  const at = value.lastIndexOf('@');
  if (at > 0) return { name: value.slice(0, at), version: value.slice(at + 1) };
  return { name: value };
}

function parseUnresolvedValue(value: string): { name: string; version?: string; reason: UnresolvedReason; detail: string } | null {
  const match = /^(.*) — ([a-z_]+): (.*)$/.exec(value);
  if (!match?.[1] || !match[2] || match[3] === undefined) return null;
  const reason = UNRESOLVED_REASONS.has(match[2] as UnresolvedReason) ? (match[2] as UnresolvedReason) : null;
  if (!reason) return null;
  const { name, version } = splitNameVersion(match[1]);
  return { name, ...(version ? { version } : {}), reason, detail: match[3] };
}

function parseSourceValue(value: string): { file: string; ecosystem: string; status: 'read' | 'unreadable'; packages: number; detail?: string } | null {
  const match = /^(.*?) \(([^)]+)\) (read|unreadable): (\d+) packages(?: — (.*))?$/.exec(value);
  if (!match?.[1] || !match[2] || !match[3] || !match[4]) return null;
  return {
    file: match[1],
    ecosystem: match[2],
    status: match[3] as 'read' | 'unreadable',
    packages: Number(match[4]),
    ...(match[5] ? { detail: match[5] } : {}),
  };
}
