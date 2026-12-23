/**
 * SBOM tests: the document must validate against the official CycloneDX 1.6
 * schema, and every hash and licence in it must come from evidence on disk
 * (the lockfile's integrity values and each package's own package.json), not
 * from a value derived out of the component name.
 */

import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Spec, Validation } from '@cyclonedx/cyclonedx-library';
import { parseAllDocuments } from 'yaml';
import { beforeAll, describe, expect, it } from 'vitest';
import { SBOMGenerator, type CycloneDxDocument } from '../../src/compliance/sbom-generator.js';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));
const pinnedTimestamp = new Date('2026-01-02T03:04:05.000Z');

const validator = new Validation.JsonValidator(Spec.Version.v1dot6);
const strictValidator = new Validation.JsonStrictValidator(Spec.Version.v1dot6);

async function lockfileHashes(): Promise<Map<string, string>> {
  const text = await readFile(join(repoRoot, 'pnpm-lock.yaml'), 'utf8');
  const documents = parseAllDocuments(text).map((document) => document.toJS());
  const lock = documents
    .filter((document) => document?.importers?.['.']?.dependencies || document?.importers?.['.']?.devDependencies)
    .pop();
  const hashes = new Map<string, string>();
  for (const [key, entry] of Object.entries<{ resolution?: { integrity?: string } }>(lock.packages)) {
    const integrity = entry?.resolution?.integrity;
    if (!integrity) continue;
    const [, algorithm, digest] = /^(sha1|sha256|sha384|sha512)-(.+)$/.exec(integrity) ?? [];
    if (!algorithm || !digest) continue;
    hashes.set(key.replace(/\(.*$/, ''), Buffer.from(digest, 'base64').toString('hex'));
  }
  return hashes;
}

describe('SBOMGenerator — CycloneDX 1.6', () => {
  let document: CycloneDxDocument;
  let result: Awaited<ReturnType<SBOMGenerator['generate']>>;

  beforeAll(async () => {
    result = await new SBOMGenerator().generate({
      projectPath: repoRoot,
      timestamp: pinnedTimestamp,
      toolVersion: '0.2.0',
    });
    document = result.document;
  });

  it('validates against the official CycloneDX 1.6 JSON schema', async () => {
    const serialized = JSON.stringify(document);
    expect(await validator.validate(serialized)).toBeNull();
    expect(await strictValidator.validate(serialized)).toBeNull();
  });

  it('the validator rejects a corrupted document, so the check above is real', async () => {
    const corrupted = structuredClone(document);
    const firstComponent = corrupted.components[0];
    if (!firstComponent?.hashes?.[0]) throw new Error('expected hashed components');
    firstComponent.hashes[0].content = 'not-a-hex-digest';
    expect(await validator.validate(JSON.stringify(corrupted))).not.toBeNull();

    const withExtraField = { ...structuredClone(document), invented: true };
    expect(await validator.validate(JSON.stringify(withExtraField))).not.toBeNull();
  });

  it('carries the document fields GitHub dependency submission requires', () => {
    expect(document.bomFormat).toBe('CycloneDX');
    expect(document.specVersion).toBe('1.6');
    expect(document.version).toBe(1);
    expect(document.serialNumber).toMatch(/^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    expect(document.metadata.timestamp).toBe(pinnedTimestamp.toISOString());
    expect(document.metadata.tools.components[0]).toMatchObject({ type: 'application', name: 'arniko', version: '0.2.0' });
    // The component identifies this package, so its version comes from
    // package.json rather than a literal that has to be edited at every release.
    const packageVersion = (JSON.parse(readFileSync(join(repoRoot, 'package.json'), 'utf8')) as { version: string }).version;
    expect(document.metadata.component).toMatchObject({
      type: 'application',
      name: '@dirgha/arniko',
      'bom-ref': `pkg:npm/%40dirgha/arniko@${packageVersion}`,
    });
  });

  it('describes every component with a unique purl, bom-ref and version', () => {
    expect(document.components.length).toBeGreaterThan(100);
    const refs = new Set<string>();
    for (const component of document.components) {
      expect(component.type).toBe('library');
      expect(component.purl).toMatch(/^pkg:npm\/(%40[^/]+\/)?[^@/]+@[^@]+$/);
      expect(component['bom-ref']).toBe(component.purl);
      expect(component.version.length).toBeGreaterThan(0);
      expect(refs.has(component['bom-ref'])).toBe(false);
      refs.add(component['bom-ref']);
    }
    expect(refs.size).toBe(document.components.length);
  });

  it('takes every hash from the lockfile integrity value', async () => {
    const expected = await lockfileHashes();
    const hashed = document.components.filter((component) => component.hashes);
    expect(hashed.length).toBeGreaterThan(100);

    for (const component of hashed) {
      const lockKey = `${component.name}@${component.version}`;
      expect(expected.get(lockKey), `missing lockfile integrity for ${lockKey}`).toBeDefined();
      expect(component.hashes?.[0]).toEqual({ alg: 'SHA-512', content: expected.get(lockKey) });
    }
  });

  it('never emits a hash derived from the component name and version', () => {
    for (const component of document.components) {
      for (const hash of component.hashes ?? []) {
        const fabricated = createHash('sha256').update(component.name + component.version).digest('hex');
        expect(hash.content).not.toBe(fabricated);
      }
    }
  });

  it('reads licences from each package’s own metadata', async () => {
    for (const name of ['hono', 'zod', 'drizzle-orm', 'pg']) {
      const manifest = JSON.parse(await readFile(join(repoRoot, 'node_modules', name, 'package.json'), 'utf8'));
      const component = document.components.find((entry) => entry.name === name);
      expect(component, `no component for ${name}`).toBeDefined();
      expect(component?.licenses?.[0]?.license.name).toBe(manifest.license);
    }
  });

  it('reports unread licences as unlicensed instead of assuming a default', () => {
    // Every component is counted exactly once, and any component whose manifest
    // states nothing is emitted without a licence rather than with a guess.
    expect(result.stats.licencesResolved + result.stats.licencesUnresolved).toBe(document.components.length);
    expect(document.components.filter((component) => component.licenses).length).toBe(result.stats.licencesResolved);
    for (const component of document.components) {
      if (!component.licenses) continue;
      expect(component.licenses[0]?.license.name.length).toBeGreaterThan(0);
    }
    if (result.stats.licencesUnresolved > 0) {
      expect(result.warnings.join(' ')).toMatch(/licence is unknown|state no licence/);
    }
  });

  it('records the dependency graph, with only refs that exist or the root', async () => {
    const refs = new Set(document.components.map((component) => component['bom-ref']));
    const rootRef = document.metadata.component['bom-ref'];
    // The version is whatever the lockfile resolved, not a number written here:
    // a pin in this file drifts the moment the manifest range moves.
    const hono = JSON.parse(await readFile(join(repoRoot, 'node_modules', 'hono', 'package.json'), 'utf8')) as {
      version: string;
    };
    expect(document.dependencies[0]?.ref).toBe(rootRef);
    expect(document.dependencies[0]?.dependsOn).toContain(`pkg:npm/hono@${hono.version}`);
    for (const node of document.dependencies) {
      expect(node.ref === rootRef || refs.has(node.ref)).toBe(true);
      for (const dependency of node.dependsOn) {
        expect(refs.has(dependency) || dependency === rootRef).toBe(true);
      }
    }
  });

  it('is reproducible for a pinned timestamp', async () => {
    const again = await new SBOMGenerator().generate({
      projectPath: repoRoot,
      timestamp: pinnedTimestamp,
      toolVersion: '0.2.0',
    });
    expect(JSON.stringify(again.document)).toBe(JSON.stringify(document));
  });
});

const ANSI_STYLES = 'sha512-zbB9rCJAT1rbjiVDb2hqKFHNYLxgtk8NURxZ3IZwD3F6NtxbXZQCnnSi1Lkx+IDohdPlFp222wVALIheZJQSEg==';
const COLOR_CONVERT = 'sha512-RRECPsj7iu/xb5oKYcsFHSppFNnsj/52OVTRKb4zP5onXwVF3zVmmToNcOfGC+CRDpfK/U584fMg38ZHCaElKQ==';
const WRAP_ANSI = 'sha512-YVGIj2kamLSTxw6NsZjoBxfSwsn0ycdesmc4p+Q21c5zPuZ1pl+NfxVdxPtdHvmNVOQ6XSYG4AUtyt/Fi7D16Q==';

/** Writes a project directory with a manifest and a lockfile in pnpm v9 shape. */
async function fixtureProject(manifest: object, lockfile: string): Promise<string> {
  const directory = await mkdtemp(join(tmpdir(), 'arniko-project-'));
  await writeFile(join(directory, 'package.json'), JSON.stringify(manifest, null, 2));
  await writeFile(join(directory, 'pnpm-lock.yaml'), lockfile);
  return directory;
}

describe('SBOMGenerator — lockfile shapes', () => {
  it('resolves an aliased dependency to its real package, with its subtree', async () => {
    const directory = await fixtureProject(
      { name: 'alias-fixture', version: '1.0.0', license: 'MIT', dependencies: { compat: 'npm:wrap-ansi@7.0.0' } },
      `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      compat:
        specifier: npm:wrap-ansi@7.0.0
        version: wrap-ansi@7.0.0

packages:

  ansi-styles@4.3.0:
    resolution: {integrity: ${ANSI_STYLES}}

  color-convert@2.0.1:
    resolution: {integrity: ${COLOR_CONVERT}}

  wrap-ansi@7.0.0:
    resolution: {integrity: ${WRAP_ANSI}}

snapshots:

  ansi-styles@4.3.0: {}

  color-convert@2.0.1: {}

  wrap-ansi@7.0.0:
    dependencies:
      ansi-styles: 4.3.0
      color-convert: 2.0.1
`,
    );

    const { document } = await new SBOMGenerator().generate({ projectPath: directory, timestamp: pinnedTimestamp });
    const refs = document.components.map((component) => component['bom-ref']);

    expect(refs).toContain('pkg:npm/wrap-ansi@7.0.0');
    expect(refs).toContain('pkg:npm/ansi-styles@4.3.0');
    expect(refs).toContain('pkg:npm/color-convert@2.0.1');
    expect(refs).not.toContain('pkg:npm/compat@wrap-ansi@7.0.0');

    const root = document.dependencies[0];
    expect(root?.dependsOn).toEqual(['pkg:npm/wrap-ansi@7.0.0']);
    const known = new Set([...refs, document.metadata.component['bom-ref']]);
    for (const node of document.dependencies) {
      for (const dependency of node.dependsOn) {
        expect(known.has(dependency), `dangling ref ${dependency}`).toBe(true);
      }
    }
    expect(await validator.validate(JSON.stringify(document))).toBeNull();
  });

  it('keeps a package required when an optional alias also points at it', async () => {
    // `compat` is an optional alias for wrap-ansi, but `some-lib` requires
    // wrap-ansi too, so the component must stay required and must not be
    // downgraded by the alias.
    const shared = `packages:

  some-lib@1.0.0:
    resolution: {integrity: ${WRAP_ANSI}}

  wrap-ansi@7.0.0:
    resolution: {integrity: ${WRAP_ANSI}}

snapshots:

  some-lib@1.0.0:
    dependencies:
      wrap-ansi: 7.0.0

  wrap-ansi@7.0.0: {}
`;

    const required = await fixtureProject(
      {
        name: 'alias-required-fixture',
        version: '1.0.0',
        dependencies: { 'some-lib': '^1.0.0' },
        optionalDependencies: { compat: 'npm:wrap-ansi@7.0.0' },
      },
      `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      some-lib:
        specifier: ^1.0.0
        version: 1.0.0
    optionalDependencies:
      compat:
        specifier: npm:wrap-ansi@7.0.0
        version: wrap-ansi@7.0.0

${shared}`,
    );

    const requiredDocument = await new SBOMGenerator().generate({ projectPath: required, timestamp: pinnedTimestamp });
    expect(requiredDocument.document.components.find((component) => component.name === 'wrap-ansi')?.scope).toBe(
      'required',
    );

    const optional = await fixtureProject(
      { name: 'alias-optional-fixture', version: '1.0.0', optionalDependencies: { compat: 'npm:wrap-ansi@7.0.0' } },
      `lockfileVersion: '9.0'

importers:

  .:
    optionalDependencies:
      compat:
        specifier: npm:wrap-ansi@7.0.0
        version: wrap-ansi@7.0.0

${shared}`,
    );

    const optionalDocument = await new SBOMGenerator().generate({ projectPath: optional, timestamp: pinnedTimestamp });
    expect(optionalDocument.document.components.find((component) => component.name === 'wrap-ansi')?.scope).toBe(
      'optional',
    );
  });

  it('produces an empty document for a project with no dependencies', async () => {
    const directory = await fixtureProject(
      { name: 'bare-fixture', version: '1.0.0', license: 'MIT' },
      `lockfileVersion: '9.0'

importers:

  .: {}
`,
    );

    const { document, stats } = await new SBOMGenerator().generate({ projectPath: directory, timestamp: pinnedTimestamp });
    expect(stats.components).toBe(0);
    expect(document.components).toEqual([]);
    expect(document.metadata.component.name).toBe('bare-fixture');
    expect(document.dependencies).toEqual([{ ref: document.metadata.component['bom-ref'], dependsOn: [] }]);
    expect(await validator.validate(JSON.stringify(document))).toBeNull();
  });

  it('rejects a lockfile that declares dependencies but carries no graph', async () => {
    const directory = await fixtureProject(
      { name: 'broken-fixture', version: '1.0.0', dependencies: { hono: '^4.6.0' } },
      `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      hono:
        specifier: ^4.6.0
        version: 4.13.17
`,
    );

    await expect(new SBOMGenerator().generate({ projectPath: directory })).rejects.toThrow(/no dependency graph/);
  });

  it('reads a project whose importer has only optional dependencies', async () => {
    const directory = await fixtureProject(
      { name: 'optional-fixture', version: '1.0.0', optionalDependencies: { fsevents: '^2.3.2' } },
      `lockfileVersion: '9.0'

importers:

  .:
    optionalDependencies:
      fsevents:
        specifier: ^2.3.2
        version: 2.3.3

packages:

  fsevents@2.3.3:
    resolution: {integrity: ${ANSI_STYLES}}

snapshots:

  fsevents@2.3.3: {}
`,
    );

    const { document } = await new SBOMGenerator().generate({ projectPath: directory, timestamp: pinnedTimestamp });
    const fsevents = document.components.find((component) => component.name === 'fsevents');
    expect(fsevents?.version).toBe('2.3.3');
    expect(fsevents?.scope).toBe('optional');
    expect(await validator.validate(JSON.stringify(document))).toBeNull();
  });
});

describe('arniko sbom', () => {
  it('writes CycloneDX JSON to stdout and human text to stderr', () => {
    const stdout = execFileSync('pnpm', ['exec', 'tsx', 'src/cli.ts', 'sbom', '--target', '.'], {
      cwd: repoRoot,
      encoding: 'utf8',
      maxBuffer: 32 * 1024 * 1024,
    });

    const parsed = JSON.parse(stdout) as CycloneDxDocument;
    expect(parsed.bomFormat).toBe('CycloneDX');
    expect(parsed.specVersion).toBe('1.6');
    expect(parsed.components.length).toBeGreaterThan(100);
  }, 120_000);

  it('writes the default bom.cdx.json when given a directory, keeping stdout clean', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'arniko-sbom-'));
    const stdout = execFileSync(
      'pnpm',
      ['exec', 'tsx', 'src/cli.ts', 'sbom', '--target', '.', '--output', directory],
      { cwd: repoRoot, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 },
    );

    expect(stdout).toBe('');
    const written = JSON.parse(await readFile(join(directory, 'bom.cdx.json'), 'utf8')) as CycloneDxDocument;
    expect(written.bomFormat).toBe('CycloneDX');
    expect(await validator.validate(JSON.stringify(written))).toBeNull();
  }, 120_000);

  it('creates a directory named on the command line instead of writing a file with its name', async () => {
    const parent = await mkdtemp(join(tmpdir(), 'arniko-sbom-nested-'));
    const nested = `${join(parent, 'sbom')}/`;

    const stdout = execFileSync(
      'pnpm',
      ['exec', 'tsx', 'src/cli.ts', 'sbom', '--target', '.', '--output', nested],
      { cwd: repoRoot, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 },
    );

    expect(stdout).toBe('');
    const written = JSON.parse(await readFile(join(parent, 'sbom', 'bom.cdx.json'), 'utf8')) as CycloneDxDocument;
    expect(written.bomFormat).toBe('CycloneDX');
  }, 120_000);
});
