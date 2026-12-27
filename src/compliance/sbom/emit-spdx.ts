/**
 * SPDX 2.3 emission, JSON.
 *
 * The shapes differ from CycloneDX in three ways that matter to a reader:
 *
 * - SPDX is flat. Every dependency is a `DEPENDS_ON` relationship between two
 *   `SPDXID`s, and one `DESCRIBES` relationship ties the document to the project.
 * - A package with no declared licence is `NOASSERTION`, which is SPDX's word for
 *   "not stated". Writing `NONE` would mean the tree states there is no licence.
 * - There is no place for a warning, so the unresolved list goes into document
 *   `annotations`, one per package, with the date taken from the caller. That
 *   keeps the document free of a clock read of its own.
 */

import { createHash } from 'node:crypto';
import { purlFor, spdxIdFor } from './purl.js';
import { rootDependencies, type EmitOptions } from './emit-cyclonedx.js';
import type { SbomInventory } from './types.js';

export interface SpdxChecksum {
  algorithm: 'SHA1' | 'SHA256' | 'SHA384' | 'SHA512';
  checksumValue: string;
}

export interface SpdxExternalRef {
  referenceCategory: 'PACKAGE-MANAGER' | 'OTHER';
  referenceType: 'purl';
  referenceLocator: string;
}

export interface SpdxPackage {
  SPDXID: string;
  name: string;
  versionInfo: string;
  downloadLocation: 'NOASSERTION';
  filesAnalyzed: false;
  licenseConcluded: string;
  licenseDeclared: string;
  copyrightText: 'NOASSERTION';
  externalRefs: SpdxExternalRef[];
  checksums?: SpdxChecksum[];
  primaryPackagePurpose?: 'LIBRARY';
  annotations?: SpdxAnnotation[];
}

export interface SpdxAnnotation {
  annotationDate: string;
  annotationType: 'OTHER';
  annotator: string;
  comment: string;
}

export interface SpdxRelationship {
  spdxElementId: string;
  relationshipType: 'DESCRIBES' | 'DEPENDS_ON';
  relatedSpdxElement: string;
}

export interface SpdxDocument {
  spdxVersion: 'SPDX-2.3';
  dataLicense: 'CC0-1.0';
  SPDXID: 'SPDXRef-DOCUMENT';
  name: string;
  documentNamespace: string;
  creationInfo: { created: string; creators: string[]; comment?: string };
  packages: SpdxPackage[];
  relationships: SpdxRelationship[];
  annotations?: SpdxAnnotation[];
}

const ALGORITHM: Record<string, SpdxChecksum['algorithm']> = {
  'SHA-1': 'SHA1',
  'SHA-256': 'SHA256',
  'SHA-384': 'SHA384',
  'SHA-512': 'SHA512',
};

export function renderSpdx(inventory: SbomInventory, options: EmitOptions): SpdxDocument {
  const created = options.timestamp.toISOString().replace(/\.\d{3}Z$/, 'Z');
  const taken = new Set<string>(['SPDXRef-DOCUMENT']);
  const rootPurl = inventory.root.purl ?? purlFor('generic', inventory.root.name, inventory.root.version);
  const rootId = spdxIdFor(rootPurl, taken);

  const idsByPurl = new Map<string, string>();
  // A workspace member can carry the same purl as the root package; it is
  // described once, as the root package, not duplicated with a second SPDXID.
  const packages: SpdxPackage[] = inventory.packages.filter((pkg) => pkg.purl !== rootPurl).map((pkg) => {
    const id = spdxIdFor(pkg.purl, taken);
    idsByPurl.set(pkg.purl, id);
    const entry: SpdxPackage = {
      SPDXID: id,
      name: pkg.name,
      versionInfo: pkg.version,
      downloadLocation: 'NOASSERTION',
      filesAnalyzed: false,
      // SPDX has no third value for a licence nobody stated, and `NONE` would
      // claim the tree says there is no licence. NOASSERTION is the honest word.
      licenseConcluded: 'NOASSERTION',
      licenseDeclared: pkg.licences.length > 0 ? pkg.licences.join(' AND ') : 'NOASSERTION',
      copyrightText: 'NOASSERTION',
      externalRefs: [{ referenceCategory: 'PACKAGE-MANAGER', referenceType: 'purl', referenceLocator: pkg.purl }],
      primaryPackagePurpose: 'LIBRARY',
      ...(pkg.hashes.length > 0
        ? {
            checksums: pkg.hashes.map((hash) => ({
              algorithm: ALGORITHM[hash.alg] ?? 'SHA256',
              checksumValue: hash.content.toLowerCase(),
            })),
          }
        : {}),
    };
    return entry;
  });

  const relationships: SpdxRelationship[] = [
    { spdxElementId: 'SPDXRef-DOCUMENT', relationshipType: 'DESCRIBES', relatedSpdxElement: rootId },
  ];
  const roots = new Set(rootDependencies(inventory).edges);
  for (const pkg of inventory.packages) {
    if (pkg.purl === rootPurl) continue;
    const from = idsByPurl.get(pkg.purl);
    if (!from) continue;
    if (roots.has(pkg.purl)) {
      relationships.push({ spdxElementId: rootId, relationshipType: 'DEPENDS_ON', relatedSpdxElement: from });
    }
    for (const dependency of [...pkg.dependsOn].sort()) {
      const to = idsByPurl.get(dependency);
      // An edge into a package the tree does not hold is not an edge in this
      // document; the unresolved list already says the tree does not hold it.
      if (!to) continue;
      relationships.push({ spdxElementId: from, relationshipType: 'DEPENDS_ON', relatedSpdxElement: to });
    }
  }

  // Both kinds of gap go in the document. CycloneDX already carried the
  // unreadable sources as metadata properties; without them here the two formats
  // disagreed about the same inventory, and an SPDX reader saw a complete bill of
  // materials for a tree whose lockfile never parsed.
  const annotations: SpdxAnnotation[] = [
    ...inventory.unresolved.map((entry) => ({
      annotationDate: created,
      annotationType: 'OTHER' as const,
      annotator: 'Tool: arniko',
      comment: `unresolved ${entry.ecosystem} package ${entry.name}${entry.version ? `@${entry.version}` : ''} from ${entry.source}: ${entry.reason} — ${entry.detail}`,
    })),
    ...inventory.sources
      .filter((source) => source.status === 'unreadable')
      .map((source) => ({
        annotationDate: created,
        annotationType: 'OTHER' as const,
        annotator: 'Tool: arniko',
        comment: `unreadable ${source.ecosystem} source ${source.file}: ${source.detail ?? 'the source could not be read, so its packages are not in this document'}`,
      })),
  ];

  // SPDX wants a URI that is unique to the document and resolvable. The site is
  // not delegated, so the namespace is on spdx.org's own document space, with the
  // inventory digest standing in for the identifier a UUID would carry — a UUID
  // would change between two builds of one tree.
  const namespace = `https://spdx.org/spdxdocs/${inventory.root.name}-${inventory.root.version}-${digest(inventory).replace(/^sha256:/, '')}`;
  const coverage = inventory.coverage;
  const comment = [
    `coverage: ${coverage.complete ? 'complete' : 'incomplete'}; ${coverage.sourcesRead} sources read, ${coverage.sourcesUnreadable} unreadable; ${coverage.packages} packages, ${coverage.licencesUnknown} with unknown licence; ${coverage.unresolved} unresolved`,
    ...coverage.gaps,
    ...inventory.warnings,
  ].join(' ');

  return {
    spdxVersion: 'SPDX-2.3',
    dataLicense: 'CC0-1.0',
    SPDXID: 'SPDXRef-DOCUMENT',
    name: `${inventory.root.name}-${inventory.root.version}`,
    documentNamespace: namespace,
    creationInfo: {
      created,
      creators: [`Tool: arniko-${options.toolVersion ?? '0.0.0'}`],
      comment,
    },
    packages: [rootPackage(inventory, rootId), ...packages],
    relationships,
    ...(annotations.length > 0 ? { annotations } : {}),
  };
}

function rootPackage(inventory: SbomInventory, rootId: string): SpdxPackage {
  return {
    SPDXID: rootId,
    name: inventory.root.name,
    versionInfo: inventory.root.version,
    downloadLocation: 'NOASSERTION',
    filesAnalyzed: false,
    licenseConcluded: 'NOASSERTION',
    licenseDeclared: 'NOASSERTION',
    copyrightText: 'NOASSERTION',
    externalRefs: [
      {
        referenceCategory: 'PACKAGE-MANAGER',
        referenceType: 'purl',
        referenceLocator: inventory.root.purl ?? purlFor('generic', inventory.root.name, inventory.root.version),
      },
    ],
    primaryPackagePurpose: 'LIBRARY',
  };
}

function digest(inventory: SbomInventory): string {
  const hash = createHash('sha256');
  hash.update(`${inventory.root.name}@${inventory.root.version}\n`);
  for (const pkg of inventory.packages) hash.update(`${pkg.purl}\n`);
  return hash.digest('hex');
}
