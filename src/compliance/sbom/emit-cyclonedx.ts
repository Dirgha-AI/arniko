/**
 * CycloneDX 1.6 emission.
 *
 * The document is a rendering of the inventory and nothing else: every name,
 * version, hash and licence in it came from a file the inventory read. Two
 * things are derived rather than read, and both are recorded in the document
 * itself so a reader does not have to trust this comment:
 *
 * - **The root's edges.** A manifest states what the project depends on; some
 *   lockfiles state the whole graph and some state nothing. The root therefore
 *   depends on every component no other component depends on, and a property
 *   says exactly that.
 * - **The serial number.** It is a UUID derived from the component list, so two
 *   documents of the same tree carry the same serial. `metadata.timestamp` is the
 *   one field that can differ, and the caller passes it.
 */

import { createHash } from 'node:crypto';
import { purlFor } from './purl.js';
import type { SbomInventory } from './types.js';

export const CYCLONEDX_SPEC_VERSION = '1.6' as const;

export interface CycloneDxHash {
  alg: 'SHA-1' | 'SHA-256' | 'SHA-384' | 'SHA-512';
  content: string;
}

export interface CycloneDxLicense {
  license: { name: string };
}

export interface CycloneDxProperty {
  name: string;
  value: string;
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
  properties?: CycloneDxProperty[];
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
      purl?: string;
      properties?: CycloneDxProperty[];
    };
    properties?: CycloneDxProperty[];
  };
  components: SbomComponent[];
  dependencies: Array<{ ref: string; dependsOn: string[] }>;
}

export interface EmitOptions {
  timestamp: Date;
  toolVersion?: string;
}

export function renderCycloneDx(inventory: SbomInventory, options: EmitOptions): CycloneDxDocument {
  const rootRef = inventory.root.purl ?? purlFor('generic', inventory.root.name, inventory.root.version);

  // The project's own package can appear in a lockfile (a workspace member).
  // It is already `metadata.component`; emitting it again as a library would
  // duplicate the root identity and its edge entry.
  const components: SbomComponent[] = inventory.packages.filter((pkg) => pkg.purl !== rootRef).map((pkg) => {
    const entry: SbomComponent = {
      type: 'library',
      'bom-ref': pkg.purl,
      name: pkg.name,
      version: pkg.version,
      purl: pkg.purl,
      scope: pkg.scope,
      properties: [
        { name: 'arniko:ecosystem', value: pkg.ecosystem },
        { name: 'arniko:source', value: pkg.source },
        { name: 'arniko:foundBy', value: pkg.foundBy },
      ],
    };
    if (pkg.hashes.length > 0) entry.hashes = pkg.hashes.map((hash) => ({ alg: hash.alg, content: hash.content }));
    if (pkg.licences.length > 0) entry.licenses = pkg.licences.map((name) => ({ license: { name } }));
    return entry;
  });

  const roots = rootDependencies(inventory);

  // A lockfile can list the project's own package (a workspace member), whose
  // purl equals the root's. CycloneDX wants one dependency entry per ref, so
  // merge edges by ref rather than writing a duplicate entry.
  const edgesByRef = new Map<string, Set<string>>();
  const addEdges = (ref: string, targets: readonly string[]): void => {
    const set = edgesByRef.get(ref) ?? new Set<string>();
    for (const target of targets) set.add(target);
    edgesByRef.set(ref, set);
  };
  addEdges(rootRef, roots.edges);
  for (const pkg of inventory.packages) {
    if (pkg.purl === rootRef) continue;
    addEdges(pkg.purl, pkg.dependsOn);
  }
  const dependencies = [...edgesByRef.entries()].map(([ref, targets]) => ({
    ref,
    dependsOn: [...targets].sort(),
  }));

  const coverage = inventory.coverage;
  const properties: CycloneDxProperty[] = [
    ...inventory.unresolved.map((entry) => ({
      name: `arniko:unresolved:${entry.ecosystem}`,
      value: `${entry.name}${entry.version ? `@${entry.version}` : ''} — ${entry.reason}: ${entry.detail}`,
    })),
    ...inventory.sources.map((source) => ({
      name: 'arniko:source',
      value: `${source.file} (${source.ecosystem}) ${source.status}: ${source.packages} packages${source.detail ? ` — ${source.detail}` : ''}`,
    })),
    { name: 'arniko:root-edges', value: roots.basis },
    { name: 'arniko:coverage:complete', value: String(coverage.complete) },
    { name: 'arniko:coverage:sources', value: `${coverage.sourcesRead} read, ${coverage.sourcesUnreadable} unreadable` },
    {
      name: 'arniko:coverage:packages',
      value: `${coverage.packages} packages, ${coverage.licencesUnknown} with unknown licence`,
    },
    { name: 'arniko:coverage:unresolved', value: String(coverage.unresolved) },
    ...coverage.gaps.map((gap) => ({ name: 'arniko:coverage:gap', value: gap })),
    ...inventory.warnings.map((warning) => ({ name: 'arniko:warning', value: warning })),
  ];

  return {
    bomFormat: 'CycloneDX',
    specVersion: CYCLONEDX_SPEC_VERSION,
    serialNumber: serialNumberFor(inventory),
    version: 1,
    metadata: {
      timestamp: options.timestamp.toISOString(),
      tools: { components: [{ type: 'application', name: 'arniko', version: options.toolVersion ?? '0.0.0' }] },
      component: {
        type: 'application',
        'bom-ref': rootRef,
        name: inventory.root.name,
        version: inventory.root.version,
        ...(inventory.root.purl ? { purl: inventory.root.purl } : {}),
        ...(inventory.root.ecosystem ? { properties: [{ name: 'arniko:ecosystem', value: inventory.root.ecosystem }] } : {}),
      },
      properties,
    },
    components,
    dependencies,
  };
}

/**
 * What the project depends on, and how that was decided.
 *
 * A manifest that names its dependencies is the answer, and most do. If none
 * does, the fallback is the graph's own roots — the components nothing else
 * depends on — and the document says which rule it used rather than leaving a
 * reader to assume the stronger one.
 */
export function rootDependencies(inventory: SbomInventory): { edges: string[]; basis: string } {
  if (inventory.direct.length > 0) {
    return {
      edges: [...inventory.direct].sort(),
      basis: 'declared: these are the purls the project manifests name as its own dependencies',
    };
  }
  const dependedOn = new Set<string>();
  for (const pkg of inventory.packages) for (const dependency of pkg.dependsOn) dependedOn.add(dependency);
  return {
    edges: inventory.packages.filter((pkg) => !dependedOn.has(pkg.purl)).map((pkg) => pkg.purl).sort(),
    basis: 'derived: no manifest named its own dependencies, so the root depends on every component no other component depends on',
  };
}

/**
 * A UUID that depends only on the component list.
 *
 * Two SBOMs of the same tree describing the same packages get the same serial,
 * which is what makes a diff of two documents meaningful.
 */
export function serialNumberFor(inventory: SbomInventory): string {
  const hash = createHash('sha256');
  hash.update(`${inventory.root.purl ?? inventory.root.name}@${inventory.root.version}\n`);
  for (const pkg of [...inventory.packages].sort((a, b) => a.purl.localeCompare(b.purl))) {
    hash.update(`${pkg.purl}\n`);
  }
  const hex = hash.digest('hex');
  const variant = ((Number.parseInt(hex.slice(16, 18), 16) & 0x3f) | 0x80).toString(16).padStart(2, '0');
  return `urn:uuid:${hex.slice(0, 8)}-${hex.slice(8, 12)}-5${hex.slice(13, 16)}-${variant}${hex.slice(18, 20)}-${hex.slice(20, 32)}`;
}
