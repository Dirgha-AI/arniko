/**
 * SBOM across ecosystems.
 *
 * The claim these tests exist for is narrow: the document is built from what the
 * tree says, and where the tree does not say something, the document names the
 * gap instead of filling it. Three consequences are asserted directly.
 *
 * 1. Every ecosystem with a committed fixture produces components whose name,
 *    version and purl come from the lockfile — and digests where the lockfile
 *    states them.
 * 2. A malformed lockfile produces a `sources` entry with `unreadable` and the
 *    parser's own message, and zero components. It does not produce a clean
 *    document.
 * 3. A dependency the manifest does not pin appears in `unresolved` with the
 *    constraint quoted, and does not appear in `components` at a guessed version.
 *
 * The document also has to be reproducible, so two builds of the same tree with
 * the same timestamp are compared byte for byte.
 */

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { Spec, Validation } from '@cyclonedx/cyclonedx-library';
import { describe, expect, it } from 'vitest';
import { buildInventory, renderCycloneDx, renderSpdx } from '../../src/compliance/sbom/index.js';

const FIXTURES = join(__dirname, '..', 'fixtures', 'sbom');
const PINNED = new Date('2026-01-02T03:04:05.000Z');

const validator = new Validation.JsonValidator(Spec.Version.v1dot6);

interface Expectation {
  fixture: string;
  ecosystem: string;
  root: { name: string; version: string };
  packages: Array<{ name: string; version: string; purl: string; hash?: string }>;
  hashes: boolean;
}

const CASES: Expectation[] = [
  {
    fixture: 'npm-package-lock',
    ecosystem: 'npm',
    root: { name: 'checkout-service', version: '1.4.2' },
    packages: [
      { name: 'express', version: '4.19.2', purl: 'pkg:npm/express@4.19.2', hash: 'SHA-512' },
      { name: 'body-parser', version: '1.20.2', purl: 'pkg:npm/body-parser@1.20.2' },
      { name: 'vitest', version: '2.1.1', purl: 'pkg:npm/vitest@2.1.1' },
    ],
    hashes: true,
  },
  {
    fixture: 'python-poetry',
    ecosystem: 'pypi',
    root: { name: 'ledger-api', version: '0.9.0' },
    packages: [
      { name: 'requests', version: '2.31.0', purl: 'pkg:pypi/requests@2.31.0', hash: 'SHA-256' },
      { name: 'certifi', version: '2024.2.2', purl: 'pkg:pypi/certifi@2024.2.2' },
      { name: 'idna', version: '3.6', purl: 'pkg:pypi/idna@3.6' },
    ],
    hashes: true,
  },
  {
    fixture: 'go',
    ecosystem: 'golang',
    root: { name: 'example.com/orders', version: 'unknown' },
    packages: [
      { name: 'github.com/gin-gonic/gin', version: 'v1.9.1', purl: 'pkg:golang/github.com/gin-gonic/gin@v1.9.1', hash: 'SHA-256' },
      { name: 'golang.org/x/text', version: 'v0.14.0', purl: 'pkg:golang/golang.org/x/text@v0.14.0' },
      { name: 'github.com/stretchr/testify', version: 'v1.9.0', purl: 'pkg:golang/github.com/stretchr/testify@v1.9.0' },
    ],
    hashes: true,
  },
  {
    fixture: 'maven',
    ecosystem: 'maven',
    root: { name: 'ai.dirgha:reporting', version: '2.1.0' },
    packages: [
      { name: 'jackson-databind', version: '2.17.1', purl: 'pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.17.1' },
      { name: 'junit-jupiter', version: '5.10.2', purl: 'pkg:maven/org.junit.jupiter/junit-jupiter@5.10.2' },
    ],
    hashes: false,
  },
  {
    fixture: 'cargo',
    ecosystem: 'cargo',
    root: { name: 'rule-engine', version: '0.3.1' },
    packages: [
      { name: 'serde', version: '1.0.203', purl: 'pkg:cargo/serde@1.0.203', hash: 'SHA-256' },
      { name: 'criterion', version: '0.5.1', purl: 'pkg:cargo/criterion@0.5.1' },
    ],
    hashes: true,
  },
  {
    fixture: 'ruby',
    ecosystem: 'gem',
    root: { name: 'ruby', version: 'unknown' },
    packages: [
      { name: 'actionpack', version: '7.1.3', purl: 'pkg:gem/actionpack@7.1.3' },
      { name: 'rack', version: '3.0.9', purl: 'pkg:gem/rack@3.0.9' },
    ],
    hashes: false,
  },
  {
    fixture: 'php',
    ecosystem: 'composer',
    root: { name: 'php', version: 'unknown' },
    packages: [
      { name: 'monolog/monolog', version: '3.6.0', purl: 'pkg:composer/monolog/monolog@3.6.0', hash: 'SHA-1' },
      { name: 'psr/log', version: '3.0.0', purl: 'pkg:composer/psr/log@3.0.0' },
    ],
    hashes: true,
  },
  {
    fixture: 'dotnet',
    ecosystem: 'nuget',
    root: { name: 'dotnet', version: 'unknown' },
    packages: [
      { name: 'Serilog', version: '3.1.1', purl: 'pkg:nuget/Serilog@3.1.1', hash: 'SHA-512' },
      { name: 'Serilog.Sinks.Console', version: '5.0.1', purl: 'pkg:nuget/Serilog.Sinks.Console@5.0.1' },
    ],
    hashes: true,
  },
];

describe('the inventory reads every ecosystem the tree has', () => {
  for (const testCase of CASES) {
    it(`resolves ${testCase.fixture}`, async () => {
      const inventory = await buildInventory({ root: join(FIXTURES, testCase.fixture), timestamp: PINNED });
      expect(inventory.root).toMatchObject(testCase.root);
      expect(inventory.sources.every((source) => source.status === 'read')).toBe(true);

      for (const expected of testCase.packages) {
        const found = inventory.packages.find((pkg) => pkg.purl === expected.purl);
        expect(found, `${expected.purl} is missing from ${testCase.fixture}`).toBeDefined();
        expect(found?.name).toBe(expected.name);
        expect(found?.version).toBe(expected.version);
        if (expected.hash) {
          expect(found?.hashes[0]?.alg, `${expected.purl} has no ${expected.hash} digest`).toBe(expected.hash);
          expect(found?.hashes[0]?.content).toMatch(/^[0-9a-f]{32,128}$/);
        }
      }
      expect(inventory.packages.every((pkg) => pkg.ecosystem === testCase.ecosystem)).toBe(true);
    });
  }

  it('reads a requirements.txt that includes another file, and reports what it could not pin', async () => {
    const inventory = await buildInventory({ root: join(FIXTURES, 'python-requirements'), timestamp: PINNED });
    const names = inventory.packages.map((pkg) => `${pkg.name}@${pkg.version}`).sort();
    // flask is pinned; pyyaml arrives through `-r extras.txt`.
    expect(names).toEqual(['flask@3.0.3', 'pyyaml@6.0.1']);
    const unpinned = inventory.unresolved.map((entry) => entry.name).sort();
    expect(unpinned).toEqual(['click', 'gunicorn']);
    expect(inventory.unresolved.find((entry) => entry.name === 'gunicorn')?.detail).toContain('>=21.0');
  });

  it('reads pyproject optional-dependencies under their TOML name, and reports what it could not pin', async () => {
    // PEP 621 spells the key `optional-dependencies`; reading the camelCase
    // spelling instead made every extra invisible, so a tree whose core
    // `dependencies` is empty produced an empty (but valid-looking) SBOM.
    const inventory = await buildInventory({ root: join(FIXTURES, 'python-pyproject'), timestamp: PINNED });
    expect(inventory.root).toMatchObject({ name: 'pyproject-fixture', version: '1.2.3' });
    expect(inventory.packages.map((pkg) => pkg.purl).sort()).toEqual(['pkg:pypi/numpy@1.26.4', 'pkg:pypi/packaging@24.0']);
    expect(inventory.unresolved.map((entry) => entry.name).sort()).toEqual(['django', 'requests']);
  });

  it('names every dependency an unpinned manifest leaves open', async () => {
    const inventory = await buildInventory({ root: join(FIXTURES, 'unpinned'), timestamp: PINNED });
    expect(inventory.packages.map((pkg) => pkg.purl)).toEqual(['pkg:pypi/numpy@1.26.4']);
    expect(inventory.unresolved.map((entry) => `${entry.name}:${entry.reason}`).sort()).toEqual([
      'django:unpinned_version',
      'pydantic:unpinned_version',
      'requests:unpinned_version',
    ]);
  });

  it('reports a malformed lockfile as unreadable, with the parser message, and no components', async () => {
    const inventory = await buildInventory({ root: join(FIXTURES, 'unreadable'), timestamp: PINNED });
    expect(inventory.packages).toEqual([]);
    expect(inventory.sources).toHaveLength(1);
    expect(inventory.sources[0]?.status).toBe('unreadable');
    expect(inventory.sources[0]?.file).toBe('poetry.lock');
    expect(inventory.sources[0]?.detail ?? '').not.toBe('');
  });

  it('records which component depends on which', async () => {
    const inventory = await buildInventory({ root: join(FIXTURES, 'npm-package-lock'), timestamp: PINNED });
    const express = inventory.packages.find((pkg) => pkg.name === 'express');
    expect(express?.dependsOn).toEqual(['pkg:npm/body-parser@1.20.2']);
    expect(inventory.direct).toEqual(['pkg:npm/express@4.19.2', 'pkg:npm/vitest@2.1.1']);
  });
});

describe('the CycloneDX document', () => {
  it('validates against the published 1.6 schema', async () => {
    const inventory = await buildInventory({ root: join(FIXTURES, 'python-poetry'), timestamp: PINNED });
    const document = renderCycloneDx(inventory, { timestamp: PINNED, toolVersion: '0.3.0' });
    expect(await validator.validate(JSON.stringify(document))).toBeNull();
    expect(await validator.validate(JSON.stringify({ ...document, invented: true }))).not.toBeNull();
  });

  it('says which packages it could not resolve, in the document itself', async () => {
    const inventory = await buildInventory({ root: join(FIXTURES, 'unpinned'), timestamp: PINNED });
    const document = renderCycloneDx(inventory, { timestamp: PINNED });
    const unresolved = document.metadata.properties?.filter((property) => property.name.startsWith('arniko:unresolved:')) ?? [];
    expect(unresolved).toHaveLength(3);
    expect(unresolved.map((property) => property.value.split(' ')[0]).sort()).toEqual(['django', 'pydantic', 'requests']);
    expect(unresolved[0]?.value).toContain('unpinned_version');
  });

  it('produces the same bytes for the same tree', async () => {
    const first = renderCycloneDx(await buildInventory({ root: join(FIXTURES, 'go'), timestamp: PINNED }), { timestamp: PINNED });
    const second = renderCycloneDx(await buildInventory({ root: join(FIXTURES, 'go'), timestamp: PINNED }), { timestamp: PINNED });
    expect(JSON.stringify(first)).toBe(JSON.stringify(second));
    expect(first.serialNumber).toBe(second.serialNumber);
  });

  it('changes the serial number when the component list changes', async () => {
    const go = renderCycloneDx(await buildInventory({ root: join(FIXTURES, 'go'), timestamp: PINNED }), { timestamp: PINNED });
    const cargo = renderCycloneDx(await buildInventory({ root: join(FIXTURES, 'cargo'), timestamp: PINNED }), { timestamp: PINNED });
    expect(go.serialNumber).not.toBe(cargo.serialNumber);
  });
});

describe('the SPDX document', () => {
  it('names every component, with a purl and a resolvable relationship', async () => {
    const inventory = await buildInventory({ root: join(FIXTURES, 'cargo'), timestamp: PINNED });
    const document = renderSpdx(inventory, { timestamp: PINNED, toolVersion: '0.3.0' });
    expect(document.spdxVersion).toBe('SPDX-2.3');
    expect(document.dataLicense).toBe('CC0-1.0');
    expect(document.creationInfo.created).toBe('2026-01-02T03:04:05Z');

    const ids = new Set(document.packages.map((entry) => entry.SPDXID));
    for (const entry of document.packages) {
      expect(entry.SPDXID).toMatch(/^SPDXRef-[A-Za-z0-9.-]+$/);
      expect(entry.licenseConcluded).toBe('NOASSERTION');
      expect(entry.externalRefs[0]?.referenceType).toBe('purl');
    }
    expect(ids.size).toBe(document.packages.length);

    for (const relationship of document.relationships) {
      const known = relationship.spdxElementId === 'SPDXRef-DOCUMENT' || ids.has(relationship.spdxElementId);
      expect(known, `${relationship.spdxElementId} is not in the document`).toBe(true);
      expect(ids.has(relationship.relatedSpdxElement), `${relationship.relatedSpdxElement} is not in the document`).toBe(true);
    }
    expect(document.relationships.some((entry) => entry.relationshipType === 'DESCRIBES')).toBe(true);
    expect(document.relationships.some((entry) => entry.relationshipType === 'DEPENDS_ON')).toBe(true);
  });

  it('carries the unresolved packages as annotations rather than dropping them', async () => {
    const inventory = await buildInventory({ root: join(FIXTURES, 'unpinned'), timestamp: PINNED });
    const document = renderSpdx(inventory, { timestamp: PINNED });
    expect(document.annotations).toHaveLength(3);
    expect(document.annotations?.[0]?.comment).toContain('unresolved pypi package');
  });

  it('names a source it could not read as an annotation, not only as a warning', async () => {
    // A corrupt Cargo.lock beside a readable package-lock.json used to produce an
    // SPDX document with no mention of Cargo. CycloneDX recorded it in
    // `metadata.properties`, so the two formats disagreed about one inventory.
    const inventory = await buildInventory({ root: join(FIXTURES, 'partial-unreadable'), timestamp: PINNED });
    const document = renderSpdx(inventory, { timestamp: PINNED });
    const comments = (document.annotations ?? []).map((entry) => entry.comment);
    expect(comments.some((comment) => comment.includes('unreadable cargo source Cargo.lock'))).toBe(true);
  });

  it('is byte-identical across two builds of one tree', async () => {
    const first = renderSpdx(await buildInventory({ root: join(FIXTURES, 'maven'), timestamp: PINNED }), { timestamp: PINNED });
    const second = renderSpdx(await buildInventory({ root: join(FIXTURES, 'maven'), timestamp: PINNED }), { timestamp: PINNED });
    expect(JSON.stringify(first)).toBe(JSON.stringify(second));
  });
});

describe('the fixture tree is what the reader looks at', () => {
  it('reads the lockfile, not a neighbouring file with a similar name', () => {
    // The npm fixture states express 4.19.2 in the lockfile. If the reader fell
    // back to package.json's `^4.19.2` range it would have no version to write.
    const manifest = JSON.parse(readFileSync(join(FIXTURES, 'npm-package-lock', 'package.json'), 'utf8')) as {
      dependencies: Record<string, string>;
    };
    expect(manifest.dependencies.express).toBe('^4.19.2');
  });
});
