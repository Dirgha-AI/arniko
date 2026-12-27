/**
 * A5 SBOM slice: CycloneDX 1.6 and SPDX 2.3 emit/ingest, structural
 * validation, lockfile parser coverage and the no-network invariant.
 *
 * The official CycloneDX 1.6 JSON schema is run beside the in-process
 * structural validator, so a validator that accepts everything fails. Every
 * emitted document is read back through `ingestSbom` and compared with the
 * inventory it came from; every ecosystem with a committed fixture is covered.
 */

import { join } from 'node:path';
import { Spec, Validation } from '@cyclonedx/cyclonedx-library';
import { describe, expect, it } from 'vitest';
import {
  buildInventory,
  CYCLONEDX_SPEC_VERSION,
  detectSbomFormat,
  ingestSbom,
  RESOLVER_FILES,
  renderCycloneDx,
  renderSpdx,
  validateCycloneDxDocument,
  validateSpdxDocument,
  ECOSYSTEMS,
  type SbomInventory,
} from '../../src/compliance/sbom/index.js';
import { rootDependencies } from '../../src/compliance/sbom/emit-cyclonedx.js';

const FIXTURES = join(__dirname, '..', 'fixtures', 'sbom');
const PINNED = new Date('2026-01-02T03:04:05.000Z');
const validator = new Validation.JsonValidator(Spec.Version.v1dot6);
const strictValidator = new Validation.JsonStrictValidator(Spec.Version.v1dot6);

const ECOSYSTEM_FIXTURES: Array<{ ecosystem: string; fixture: string }> = [
  { ecosystem: 'npm', fixture: 'npm-package-lock' },
  { ecosystem: 'pypi', fixture: 'python-poetry' },
  { ecosystem: 'golang', fixture: 'go' },
  { ecosystem: 'maven', fixture: 'maven' },
  { ecosystem: 'cargo', fixture: 'cargo' },
  { ecosystem: 'gem', fixture: 'ruby' },
  { ecosystem: 'composer', fixture: 'php' },
  { ecosystem: 'nuget', fixture: 'dotnet' },
];

function sortedHashes(hashes: Array<{ alg: string; content: string }>) {
  return [...hashes].map((hash) => ({ alg: hash.alg, content: hash.content.toLowerCase() })).sort((a, b) => `${a.alg}:${a.content}`.localeCompare(`${b.alg}:${b.content}`));
}

function emittedPackages(inventory: SbomInventory) {
  return inventory.packages.filter((pkg) => !inventory.root.purl || pkg.purl !== inventory.root.purl);
}

function corePackages(inventory: SbomInventory) {
  return emittedPackages(inventory).map((pkg) => ({
    name: pkg.name,
    version: pkg.version,
    purl: pkg.purl,
    ecosystem: pkg.ecosystem,
    licences: [...pkg.licences].sort(),
    hashes: sortedHashes(pkg.hashes),
    dependsOn: [...pkg.dependsOn].sort(),
  }));
}

describe('CycloneDX 1.6 emission and schema validation', () => {
  it('emits CycloneDX 1.6 and validates against the published schema, normal and strict', async () => {
    const inventory = await buildInventory({ root: join(FIXTURES, 'npm-package-lock'), timestamp: PINNED });
    const document = renderCycloneDx(inventory, { timestamp: PINNED, toolVersion: '0.3.0' });
    expect(document.specVersion).toBe('1.6');
    expect(CYCLONEDX_SPEC_VERSION).toBe('1.6');
    const serialized = JSON.stringify(document);
    expect(await validator.validate(serialized)).toBeNull();
    expect(await strictValidator.validate(serialized)).toBeNull();
    expect(validateCycloneDxDocument(document)).toEqual([]);
  });

  it('the official validator and the structural validator both reject corrupted documents', async () => {
    const inventory = await buildInventory({ root: join(FIXTURES, 'npm-package-lock'), timestamp: PINNED });
    const document = renderCycloneDx(inventory, { timestamp: PINNED });

    const badHash = structuredClone(document);
    if (!badHash.components[0]?.hashes?.[0]) throw new Error('expected a hashed component');
    badHash.components[0].hashes[0].content = 'not-a-hex-digest';
    expect(await validator.validate(JSON.stringify(badHash))).not.toBeNull();
    expect(validateCycloneDxDocument(badHash).some((issue) => issue.path.includes('hashes'))).toBe(true);

    const dangling = structuredClone(document);
    dangling.dependencies[0]?.dependsOn.push('pkg:npm/does-not-exist@1.0.0');
    expect(validateCycloneDxDocument(dangling).some((issue) => issue.message.includes('unknown reference'))).toBe(true);

    const wrongVersion = { ...structuredClone(document), specVersion: '1.5' };
    expect(validateCycloneDxDocument(wrongVersion).some((issue) => issue.path === '$.specVersion')).toBe(true);

    const duplicate = structuredClone(document);
    if (duplicate.components[1]) duplicate.components[1]['bom-ref'] = duplicate.components[0]?.['bom-ref'] ?? '';
    expect(validateCycloneDxDocument(duplicate).some((issue) => issue.message.includes('duplicate reference'))).toBe(true);
  });
});

describe('SPDX 2.3 structural validation', () => {
  it('accepts the emitted document and rejects broken copies', async () => {
    const inventory = await buildInventory({ root: join(FIXTURES, 'cargo'), timestamp: PINNED });
    const document = renderSpdx(inventory, { timestamp: PINNED, toolVersion: '0.3.0' });
    expect(validateSpdxDocument(document)).toEqual([]);

    const wrongVersion = { ...structuredClone(document), spdxVersion: 'SPDX-2.2' };
    expect(validateSpdxDocument(wrongVersion).some((issue) => issue.path === '$.spdxVersion')).toBe(true);

    const dangling = structuredClone(document);
    dangling.relationships.push({
      spdxElementId: 'SPDXRef-DOCUMENT',
      relationshipType: 'DEPENDS_ON',
      relatedSpdxElement: 'SPDXRef-Package-missing',
    });
    expect(validateSpdxDocument(dangling).some((issue) => issue.message.includes('unknown SPDXID'))).toBe(true);

    const duplicate = structuredClone(document);
    if (duplicate.packages[1]) duplicate.packages[1].SPDXID = duplicate.packages[0]?.SPDXID ?? '';
    expect(validateSpdxDocument(duplicate).some((issue) => issue.message.includes('duplicate SPDXID'))).toBe(true);

    const noDescribes = structuredClone(document);
    noDescribes.relationships = noDescribes.relationships.filter((entry) => entry.relationshipType !== 'DESCRIBES');
    expect(validateSpdxDocument(noDescribes).some((issue) => issue.message.includes('DESCRIBES'))).toBe(true);

    const badChecksum = structuredClone(document);
    const checksum = badChecksum.packages.find((entry) => entry.checksums?.length)?.checksums?.[0];
    if (!checksum) throw new Error('expected a checksum');
    checksum.checksumValue = 'zz';
    expect(validateSpdxDocument(badChecksum).some((issue) => issue.path.includes('checksums'))).toBe(true);
  });
});

describe('emit → ingest round-trip across every ecosystem', () => {
  for (const { ecosystem, fixture } of ECOSYSTEM_FIXTURES) {
    it(`round-trips ${ecosystem} through CycloneDX 1.6`, async () => {
      const inventory = await buildInventory({ root: join(FIXTURES, fixture), timestamp: PINNED });
      const document = renderCycloneDx(inventory, { timestamp: PINNED, toolVersion: '0.3.0' });
      const ingested = ingestSbom(JSON.stringify(document));
      expect(detectSbomFormat(document)).toBe('cyclonedx');
      expect(ingested.format).toBe('cyclonedx');
      expect(ingested.specVersion).toBe('1.6');
      expect(ingested.root.name).toBe(inventory.root.name);
      expect(ingested.root.version).toBe(inventory.root.version);
      expect(corePackages(ingested)).toEqual(corePackages(inventory));
      expect(ingested.direct).toEqual([...rootDependencies(inventory).edges].sort());
      expect(ingested.packages.map((pkg) => pkg.scope)).toEqual(emittedPackages(inventory).map((pkg) => pkg.scope));
      expect(
        ingested.unresolved.map((entry) => `${entry.ecosystem}:${entry.name}@${entry.version ?? ''}:${entry.reason}:${entry.detail}`).sort(),
      ).toEqual(
        inventory.unresolved.map((entry) => `${entry.ecosystem}:${entry.name}@${entry.version ?? ''}:${entry.reason}:${entry.detail}`).sort(),
      );
      expect(
        ingested.sources.map((source) => `${source.file}:${source.ecosystem}:${source.status}:${source.packages}`).sort(),
      ).toEqual(
        inventory.sources.map((source) => `${source.file}:${source.ecosystem}:${source.status}:${source.packages}`).sort(),
      );
    });

    it(`round-trips ${ecosystem} through SPDX 2.3`, async () => {
      const inventory = await buildInventory({ root: join(FIXTURES, fixture), timestamp: PINNED });
      const document = renderSpdx(inventory, { timestamp: PINNED, toolVersion: '0.3.0' });
      const ingested = ingestSbom(JSON.stringify(document));
      expect(detectSbomFormat(document)).toBe('spdx');
      expect(ingested.format).toBe('spdx');
      expect(ingested.specVersion).toBe('SPDX-2.3');
      expect(ingested.root.name).toBe(inventory.root.name);
      expect(ingested.root.version).toBe(inventory.root.version);
      expect(corePackages(ingested)).toEqual(corePackages(inventory));
      expect(ingested.direct).toEqual([...rootDependencies(inventory).edges].sort());
      expect(
        ingested.unresolved.map((entry) => `${entry.ecosystem}:${entry.name}@${entry.version ?? ''}:${entry.reason}:${entry.detail}`).sort(),
      ).toEqual(
        inventory.unresolved.map((entry) => `${entry.ecosystem}:${entry.name}@${entry.version ?? ''}:${entry.reason}:${entry.detail}`).sort(),
      );
    });
  }

  it('preserves licences, hashes, scopes and dependency edges', async () => {
    const inventory: SbomInventory = {
      root: { name: 'demo', version: '1.0.0', purl: 'pkg:npm/demo@1.0.0', ecosystem: 'npm' },
      direct: ['pkg:npm/left-pad@1.3.0'],
      packages: [
        {
          name: 'left-pad',
          version: '1.3.0',
          purl: 'pkg:npm/left-pad@1.3.0',
          ecosystem: 'npm',
          licences: ['MIT'],
          hashes: [{ alg: 'SHA-256', content: 'a'.repeat(64) }],
          scope: 'required',
          dependsOn: ['pkg:npm/right-pad@1.0.0'],
          source: 'package-lock.json',
          foundBy: 'npm:package-lock',
        },
        {
          name: 'right-pad',
          version: '1.0.0',
          purl: 'pkg:npm/right-pad@1.0.0',
          ecosystem: 'npm',
          licences: ['Apache-2.0'],
          hashes: [{ alg: 'SHA-1', content: 'b'.repeat(40) }],
          scope: 'optional',
          dependsOn: [],
          source: 'package-lock.json',
          foundBy: 'npm:package-lock',
        },
      ],
      unresolved: [
        { name: 'unpinned', ecosystem: 'npm', source: 'package.json', reason: 'unpinned_version', detail: '^1.0.0' },
      ],
      sources: [{ file: 'package-lock.json', ecosystem: 'npm', status: 'read', packages: 2 }],
      warnings: [],
      coverage: {
        sourcesRead: 1,
        sourcesUnreadable: 0,
        packages: 2,
        unresolved: 1,
        licencesUnknown: 0,
        complete: false,
        gaps: ['1 dependency the tree names is unresolved and not in this document'],
      },
    };

    const cyclonedx = ingestSbom(JSON.stringify(renderCycloneDx(inventory, { timestamp: PINNED })));
    expect(corePackages(cyclonedx)).toEqual(corePackages(inventory));
    expect(cyclonedx.packages.map((pkg) => pkg.scope)).toEqual(emittedPackages(inventory).map((pkg) => pkg.scope));
    expect(cyclonedx.direct).toEqual(inventory.direct);
    expect(cyclonedx.unresolved[0]).toMatchObject({ name: 'unpinned', reason: 'unpinned_version', detail: '^1.0.0' });

    const spdx = ingestSbom(JSON.stringify(renderSpdx(inventory, { timestamp: PINNED })));
    expect(corePackages(spdx)).toEqual(corePackages(inventory));
    expect(spdx.direct).toEqual(inventory.direct);
    expect(spdx.unresolved[0]).toMatchObject({ name: 'unpinned', reason: 'unpinned_version', detail: '^1.0.0' });
  });

  it('refuses malformed or structurally invalid documents with the issues named', async () => {
    expect(() => ingestSbom('{not json')).toThrow(/not valid JSON/);
    expect(() => ingestSbom({ hello: 'world' })).toThrow(/unrecognised SBOM format/);

    const inventory = await buildInventory({ root: join(FIXTURES, 'go'), timestamp: PINNED });
    const cyclonedx = renderCycloneDx(inventory, { timestamp: PINNED });
    const broken = { ...structuredClone(cyclonedx), specVersion: '1.5' };
    expect(() => ingestSbom(broken)).toThrow(/invalid CycloneDX 1\.6 document/);

    const spdx = renderSpdx(inventory, { timestamp: PINNED });
    const brokenSpdx = { ...structuredClone(spdx), spdxVersion: 'SPDX-2.2' };
    expect(() => ingestSbom(brokenSpdx)).toThrow(/invalid SPDX 2\.3 document/);
  });
});

describe('lockfile parser coverage', () => {
  it('has a resolver file list and a resolving fixture for every ecosystem', async () => {
    const covered = new Set<string>();
    for (const ecosystem of ECOSYSTEMS) {
      expect(RESOLVER_FILES[ecosystem].length, `${ecosystem} names no lockfile or manifest`).toBeGreaterThan(0);
      const fixture = ECOSYSTEM_FIXTURES.find((entry) => entry.ecosystem === ecosystem);
      expect(fixture, `${ecosystem} has no fixture`).toBeDefined();
      const inventory = await buildInventory({ root: join(FIXTURES, fixture!.fixture), timestamp: PINNED });
      expect(inventory.sources.some((source) => source.status === 'read' && source.ecosystem === ecosystem)).toBe(true);
      expect(inventory.packages.length, `${ecosystem} fixture resolved no packages`).toBeGreaterThan(0);
      expect(inventory.packages.every((pkg) => pkg.ecosystem === ecosystem)).toBe(true);
      covered.add(ecosystem);
    }
    expect([...covered].sort()).toEqual([...ECOSYSTEMS].sort());
  });
});

describe('no network in the SBOM path', () => {
  it('builds, emits and ingests with fetch made unusable', async () => {
    const original = globalThis.fetch;
    let calls = 0;
    globalThis.fetch = (async () => {
      calls += 1;
      throw new Error('network access attempted during SBOM processing');
    }) as typeof fetch;
    try {
      const inventory = await buildInventory({ root: join(FIXTURES, 'npm-package-lock'), timestamp: PINNED });
      const cyclonedx = renderCycloneDx(inventory, { timestamp: PINNED });
      const spdx = renderSpdx(inventory, { timestamp: PINNED });
      expect(ingestSbom(JSON.stringify(cyclonedx)).packages.length).toBe(inventory.packages.length);
      expect(ingestSbom(JSON.stringify(spdx)).packages.length).toBe(inventory.packages.length);
      expect(calls).toBe(0);
    } finally {
      globalThis.fetch = original;
    }
  });
});
