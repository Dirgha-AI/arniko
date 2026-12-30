/**
 * The project's own SBOM: deterministic, structurally valid, and tied to the
 * version this package declares.
 */

import { Spec, Validation } from '@cyclonedx/cyclonedx-library';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  DEFAULT_SBOM_TIMESTAMP,
  generateSelfSbom,
  serialiseSbom,
  timestampFromEnv,
  validateSbomStructure,
} from '../../src/supplychain/index.js';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));
const pinnedTimestamp = new Date('2026-01-02T03:04:05.000Z');
const packageVersion = (JSON.parse(readFileSync(join(repoRoot, 'package.json'), 'utf8')) as { version: string }).version;
const validator = new Validation.JsonValidator(Spec.Version.v1dot6);

// One inventory read shared by the tests that only inspect the document. The
// determinism test builds its own pair, because that is the property it proves.
let sharedDocument: ReturnType<typeof generateSelfSbom> | null = null;
function document() {
  sharedDocument ??= generateSelfSbom({ root: repoRoot, timestamp: pinnedTimestamp, toolVersion: packageVersion });
  return sharedDocument;
}

describe('self-SBOM', () => {
  it('is byte-identical across runs of the same tree', async () => {
    const options = { root: repoRoot, timestamp: pinnedTimestamp, toolVersion: packageVersion };
    const first = serialiseSbom(await generateSelfSbom(options));
    const second = serialiseSbom(await generateSelfSbom(options));
    expect(second).toBe(first);
  });

  it('validates structurally and against the official CycloneDX 1.6 schema', async () => {
    const doc = await document();
    expect(validateSbomStructure(doc).errors).toEqual([]);
    expect(await validator.validate(JSON.stringify(doc))).toBeNull();
  });

  it('names this package at the version package.json declares, with resolvable edges', async () => {
    const doc = await document();
    expect(doc.metadata.component.version).toBe(packageVersion);
    expect(doc.metadata.tools.components[0]?.version).toBe(packageVersion);
    expect(doc.metadata.timestamp).toBe(pinnedTimestamp.toISOString());
    expect(doc.components.length).toBeGreaterThan(10);

    const refs = new Set([doc.metadata.component['bom-ref'], ...doc.components.map((component) => component['bom-ref'])]);
    for (const dependency of doc.dependencies) {
      expect(refs.has(dependency.ref)).toBe(true);
      for (const target of dependency.dependsOn) expect(refs.has(target)).toBe(true);
    }
  });

  it('leaks no absolute checkout path into the document', async () => {
    const doc = await document();
    const serialised = serialiseSbom(doc);
    expect(serialised).not.toContain(repoRoot);
    expect(serialised).not.toContain('/tmp/');
  });

  it('rejects a corrupted document, so the structure check above is real', async () => {
    const doc = await document();
    const duplicate = structuredClone(doc);
    const second = duplicate.components[1];
    if (!second) throw new Error('expected at least two components');
    second['bom-ref'] = duplicate.components[0]?.['bom-ref'] ?? 'same';
    expect(validateSbomStructure(duplicate).errors).not.toEqual([]);

    const badSerial = { ...structuredClone(doc), serialNumber: 'urn:uuid:not-a-uuid' };
    expect(validateSbomStructure(badSerial).errors).not.toEqual([]);

    const dangling = structuredClone(doc);
    dangling.dependencies[0]?.dependsOn.push('pkg:npm/does-not-exist@1.0.0');
    expect(validateSbomStructure(dangling).errors).not.toEqual([]);
  });

  it('takes the timestamp from SOURCE_DATE_EPOCH or the epoch, never the clock', () => {
    expect(timestampFromEnv({ SOURCE_DATE_EPOCH: '86400' })).toEqual(new Date('1970-01-02T00:00:00.000Z'));
    expect(timestampFromEnv({})).toBeNull();
    expect(() => timestampFromEnv({ SOURCE_DATE_EPOCH: 'yesterday' })).toThrow(/SOURCE_DATE_EPOCH/);
    expect(() => timestampFromEnv({ SOURCE_DATE_EPOCH: '999999999999999999999' })).toThrow(/SOURCE_DATE_EPOCH/);
    expect(() => timestampFromEnv({ SOURCE_DATE_EPOCH: '8640000000001' })).toThrow(/SOURCE_DATE_EPOCH/);
    expect(DEFAULT_SBOM_TIMESTAMP.getTime()).toBe(0);
  });

  it('reports malformed components and dependencies as errors instead of throwing', async () => {
    const doc = structuredClone(await document()) as unknown as Record<string, unknown>;
    const withBadComponents = { ...doc, components: {} };
    expect(() => validateSbomStructure(withBadComponents)).not.toThrow();
    expect(validateSbomStructure(withBadComponents).ok).toBe(false);

    const withNullComponent = { ...doc, components: [null, { type: 'library' }] };
    expect(() => validateSbomStructure(withNullComponent)).not.toThrow();
    expect(validateSbomStructure(withNullComponent).ok).toBe(false);

    const withBadHashes = {
      ...doc,
      components: [{ type: 'library', name: 'x', version: '1.0.0', purl: 'pkg:npm/x@1.0.0', 'bom-ref': 'x', hashes: 42 }],
    };
    expect(() => validateSbomStructure(withBadHashes)).not.toThrow();
    expect(validateSbomStructure(withBadHashes).ok).toBe(false);

    const withNullDependency = { ...doc, dependencies: [null] };
    expect(() => validateSbomStructure(withNullDependency)).not.toThrow();
    expect(validateSbomStructure(withNullDependency).ok).toBe(false);

    const withBadDependsOn = { ...doc, dependencies: [{ ref: doc.metadata && (doc.metadata as { component: { 'bom-ref': string } }).component['bom-ref'], dependsOn: 'x' }] };
    expect(() => validateSbomStructure(withBadDependsOn)).not.toThrow();
    expect(validateSbomStructure(withBadDependsOn).ok).toBe(false);
  });
});
