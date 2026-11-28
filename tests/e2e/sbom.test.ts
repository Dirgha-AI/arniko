/**
 * `arniko sbom` produces a document that validates against the published
 * CycloneDX 1.5 schema, and the validator rejects a corrupted copy of it — so
 * the validation is not a rubber stamp.
 */
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Spec, Validation } from '@cyclonedx/cyclonedx-library';
import { describe, expect, it } from 'vitest';
import { REPO_ROOT, runCli } from './helpers.js';

const validator = new Validation.JsonValidator(Spec.Version.v1dot5);
const strictValidator = new Validation.JsonStrictValidator(Spec.Version.v1dot5);

interface CycloneDxDocument {
  bomFormat: string;
  specVersion: string;
  serialNumber: string;
  metadata: { component: { name: string; version: string } };
  components: Array<{ type: string; name: string; version?: string; purl?: string; hashes?: Array<{ content: string }> }>;
}

describe('arniko sbom', () => {
  it('writes a CycloneDX 1.5 document for this tree that validates against the published schema', async () => {
    const result = runCli(['sbom', '--target', REPO_ROOT], { timeoutMs: 180_000 });
    expect(result.status, `sbom exited ${result.status}; stderr: ${result.stderr.slice(-800)}`).toBe(0);

    const document = JSON.parse(result.stdout) as CycloneDxDocument;
    expect(document.bomFormat).toBe('CycloneDX');
    expect(document.specVersion).toBe('1.5');
    expect(document.serialNumber).toMatch(/^urn:uuid:/);
    expect(document.metadata.component.name).toBe('@dirgha/arniko');

    const serialized = JSON.stringify(document);
    expect(await validator.validate(serialized), 'the document does not validate against CycloneDX 1.5').toBeNull();
    expect(await strictValidator.validate(serialized), 'the document has fields the strict schema rejects').toBeNull();

    expect(document.components.length, 'an SBOM of this repository with no components proves nothing').toBeGreaterThan(100);
    const hashed = document.components.filter((component) => (component.hashes?.length ?? 0) > 0);
    expect(hashed.length, 'no component carries a lockfile integrity hash').toBeGreaterThan(0);

    const corrupted = structuredClone(document);
    const first = corrupted.components.find((component) => component.hashes?.length);
    if (!first?.hashes?.[0]) throw new Error('expected a hashed component to corrupt');
    first.hashes[0].content = 'not-a-hex-digest';
    expect(await validator.validate(JSON.stringify(corrupted)), 'the validator accepted a corrupted digest').not.toBeNull();
  }, 300_000);
});

/**
 * The same command over the committed fixture trees, one per ecosystem.
 *
 * `arniko sbom` used to read `pnpm-lock.yaml` and fail on anything else. The
 * fixtures are what prove the other seven ecosystems are read, and the two
 * failure cases are what prove a document is never produced from nothing.
 */
describe('arniko sbom across ecosystems', () => {
  const FIXTURES = join(REPO_ROOT, 'tests', 'fixtures', 'sbom');

  it('writes an SPDX 2.3 document for a PHP tree', () => {
    const result = runCli(['sbom', '--target', join(FIXTURES, 'php'), '--format', 'spdx-json'], { timeoutMs: 120_000 });
    expect(result.status, result.stderr).toBe(0);
    const document = JSON.parse(result.stdout) as {
      spdxVersion: string;
      packages: Array<{ name: string; externalRefs: Array<{ referenceLocator: string }> }>;
    };
    expect(document.spdxVersion).toBe('SPDX-2.3');
    const names = document.packages.map((entry) => entry.name).sort();
    expect(names).toEqual(['monolog/monolog', 'php', 'psr/log']);
    expect(document.packages.some((entry) => entry.externalRefs.some((ref) => ref.referenceLocator === 'pkg:composer/psr/log@3.0.0'))).toBe(true);
  });

  it('exits 1, with the reason on stderr, when the tree has no manifest at all', () => {
    const empty = mkdtempSync(join(tmpdir(), 'arniko-sbom-empty-'));
    try {
      const result = runCli(['sbom', '--target', empty], { timeoutMs: 60_000 });
      expect(result.status).toBe(1);
      expect(result.stdout.trim()).toBe('');
      expect(result.stderr).toContain('no manifest or lockfile');
    } finally {
      rmSync(empty, { recursive: true, force: true });
    }
  });

  it('is byte-identical under SOURCE_DATE_EPOCH, which is what makes a rebuild checkable', () => {
    const target = join(FIXTURES, 'cargo');
    const env = { SOURCE_DATE_EPOCH: '1767225600' };
    const first = runCli(['sbom', '--target', target], { timeoutMs: 120_000, env });
    const second = runCli(['sbom', '--target', target], { timeoutMs: 120_000, env });
    expect(first.status, first.stderr).toBe(0);
    expect(first.stdout).toBe(second.stdout);
    expect(JSON.parse(first.stdout).metadata.timestamp).toBe('2026-01-01T00:00:00.000Z');
  });

  it('exits 1 when one source of several could not be read', () => {
    // The exit code used to be 1 only when every source failed, so a corrupt
    // Cargo.lock beside a valid package-lock.json shipped a document that never
    // mentioned Cargo and exited 0.
    const result = runCli(['sbom', '--format', 'spdx-json', '--target', join(FIXTURES, 'partial-unreadable')], { timeoutMs: 120_000 });
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('Cargo.lock');
    const document = JSON.parse(result.stdout) as { annotations?: Array<{ comment: string }> };
    expect((document.annotations ?? []).some((entry) => entry.comment.includes('unreadable cargo source'))).toBe(true);
  });

  it('names a lockfile it could not read instead of reporting an empty tree as clean', () => {
    const result = runCli(['sbom', '--target', join(FIXTURES, 'unreadable')], { timeoutMs: 120_000 });
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('could not be read');
    const document = JSON.parse(result.stdout) as { components: unknown[] };
    expect(document.components).toEqual([]);
  });
});
