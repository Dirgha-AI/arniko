/**
 * The four lockfile adapters, against real manifests.
 *
 * `tests/fixtures/dependencies/tree` is a project that pins one affected and one
 * clean package in each ecosystem, so the same fixture proves both directions:
 * what the adapter resolves and what it refuses to resolve.
 */

import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { readManifests } from '../../src/dependencies/adapters/index.js';
import { parseGoMod } from '../../src/dependencies/adapters/go.js';
import { parsePnpmKey } from '../../src/dependencies/adapters/npm.js';
import { readPypi } from '../../src/dependencies/adapters/pypi.js';

const tree = fileURLToPath(new URL('../fixtures/dependencies/tree', import.meta.url));

describe('the four ecosystems in one tree', () => {
  it('resolves the pinned package in each ecosystem', async () => {
    const result = await readManifests(tree);
    const names = result.packages.map((pkg) => `${pkg.ecosystem}:${pkg.name}@${pkg.version}`);

    expect(names).toContain('npm:lodash@4.17.15');
    expect(names).toContain('npm:minimist@1.2.8');
    expect(names).toContain('PyPI:requests@2.19.0');
    expect(names).toContain('PyPI:pyyaml@6.0.2');
    expect(names).toContain('Go:golang.org/x/text@v0.3.0');
    expect(names).toContain('Go:gopkg.in/yaml.v2@v2.4.0');
    expect(names).toContain('crates.io:smallvec@1.6.0');
  });

  it('records which files each adapter read', async () => {
    const result = await readManifests(tree);
    const files = Object.fromEntries(result.reports.map((report) => [report.ecosystem, report.files]));
    expect(files.npm).toEqual(['package-lock.json']);
    expect(files.PyPI).toEqual(['poetry.lock', 'requirements.txt']);
    expect(files.Go).toEqual(['go.mod']);
    expect(files['crates.io']).toEqual(['Cargo.lock']);
  });

  it('reports every declaration it could not resolve, with the reason', async () => {
    const result = await readManifests(tree);
    const byDeclaration = new Map(result.unresolved.map((entry) => [entry.declaration, entry.reason]));

    expect(byDeclaration.get('node_modules/depsfx-local')).toBe('non_registry_source');
    expect(byDeclaration.get('urllib3>=1.26')).toBe('missing_version');
    expect(byDeclaration.get('example.com/internal v0.0.0')).toBe('non_registry_source');
    expect(byDeclaration.get('depsfx 0.1.0')).toBe('non_registry_source');
  });

  it('keeps the unpinned requirement visible instead of dropping it', async () => {
    const result = await readManifests(tree);
    const unpinned = result.unresolved.find((entry) => entry.declaration === 'urllib3>=1.26');
    expect(unpinned?.name).toBe('urllib3');
    expect(unpinned?.detail).toContain('does not pin a single version');
    expect(unpinned?.origin.file).toBe('requirements.txt');
  });

  it('names the ecosystems with no manifest rather than reporting zero packages', async () => {
    const empty = await mkdtemp(join(tmpdir(), 'arniko-deps-empty-'));
    try {
      await writeFile(join(empty, 'README.md'), '# nothing to scan\n');
      const result = await readManifests(empty);
      expect(result.packages).toHaveLength(0);
      expect(result.unresolved).toHaveLength(0);
      for (const report of result.reports) {
        expect(report.reason, report.ecosystem).toMatch(/no .* in the scanned directory/);
      }
    } finally {
      await rm(empty, { recursive: true, force: true });
    }
  });
});

describe('the npm adapter beyond package-lock v3', () => {
  let root: string;

  beforeAll(async () => {
    root = await mkdtemp(join(tmpdir(), 'arniko-deps-npm-'));
    await writeFile(
      join(root, 'package-lock.json'),
      JSON.stringify({
        name: 'legacy',
        version: '1.0.0',
        lockfileVersion: 1,
        dependencies: {
          lodash: { version: '4.17.15' },
          minimist: { version: '1.2.8', dev: true },
          nested: { version: '1.0.0', dependencies: { 'deep-pkg': { version: '2.0.0' } } },
        },
      }),
    );
    await writeFile(
      join(root, 'pnpm-lock.yaml'),
      [
        "lockfileVersion: '9.0'",
        'importers:',
        '  .:',
        '    dependencies:',
        '      lodash:',
        '        specifier: ^4.17.15',
        '        version: 4.17.15',
        'packages:',
        '  lodash@4.17.15:',
        '    resolution: {integrity: sha512-x}',
        '  "@scope/pkg@1.2.3":',
        '    resolution: {integrity: sha512-y}',
        'snapshots:',
        '  lodash@4.17.15: {}',
        '  "@scope/pkg@1.2.3(react@18.2.0)": {}',
        '',
      ].join('\n'),
    );
  });

  afterAll(async () => {
    await rm(root, { recursive: true, force: true });
  });

  it('walks a v1 nested dependency tree', async () => {
    const result = await readManifests(root, ['npm']);
    const names = result.packages.map((pkg) => `${pkg.name}@${pkg.version}`);
    expect(names).toContain('lodash@4.17.15');
    expect(names).toContain('nested@1.0.0');
    expect(names).toContain('deep-pkg@2.0.0');
    expect(result.packages.find((pkg) => pkg.name === 'minimist')?.scope).toBe('development');
  });

  it('reads a pnpm lockfile, including a scoped package with a peer suffix', async () => {
    const result = await readManifests(root, ['npm']);
    const names = result.packages.map((pkg) => `${pkg.name}@${pkg.version}`);
    expect(names).toContain('@scope/pkg@1.2.3');
    expect(result.reports[0]?.files).toContain('pnpm-lock.yaml');
  });

  it('parses the pnpm key shapes pnpm has used', () => {
    expect(parsePnpmKey('lodash@4.17.15')).toEqual({ name: 'lodash', version: '4.17.15' });
    expect(parsePnpmKey('@scope/pkg@1.2.3(react@18.2.0)')).toEqual({ name: '@scope/pkg', version: '1.2.3' });
    expect(parsePnpmKey('/@babel/code-frame/7.10.4')).toEqual({ name: '@babel/code-frame', version: '7.10.4' });
    expect(parsePnpmKey('/lodash/4.17.21')).toEqual({ name: 'lodash', version: '4.17.21' });
    expect(parsePnpmKey('lodash')).toBeNull();
  });
});

describe('the Go adapter', () => {
  it('follows a replace to another version and refuses a local one', async () => {
    const parsed = parseGoMod(
      [
        'module example.com/m',
        '',
        'require (',
        '\tgolang.org/x/text v0.3.0',
        '\tgithub.com/old/mod v1.0.0',
        ')',
        '',
        'replace github.com/old/mod => github.com/new/mod v1.2.0',
        'replace golang.org/x/net => ./local-net',
        '',
      ].join('\n'),
    );
    const text = parsed.replacements.get('github.com/old/mod');
    expect(text).toEqual({ path: 'github.com/new/mod', version: 'v1.2.0', local: false });
    expect(parsed.replacements.get('golang.org/x/net')).toEqual({ path: './local-net', version: null, local: true });
  });
});

describe('the PyPI adapter', () => {
  it('separates a pinned requirement from a floating one', async () => {
    const root = await mkdtemp(join(tmpdir(), 'arniko-deps-pypi-'));
    try {
      await writeFile(
        join(root, 'requirements.txt'),
        ['requests==2.19.0', 'django>=4.2', 'flask===2.3.2  # pinned hard', ''].join('\n'),
      );
      const result = await readPypi(root);
      expect(result.packages.map((pkg) => `${pkg.name}@${pkg.version}`)).toEqual(['requests@2.19.0', 'flask@2.3.2']);
      expect(result.unresolved.map((entry) => entry.reason)).toEqual(['missing_version']);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('marks a poetry dev group as development scope', async () => {
    const root = await mkdtemp(join(tmpdir(), 'arniko-deps-poetry-'));
    try {
      await mkdir(join(root), { recursive: true });
      await writeFile(
        join(root, 'poetry.lock'),
        ['[[package]]', 'name = "requests"', 'version = "2.19.0"', 'groups = ["main"]', '', '[[package]]', 'name = "pytest"', 'version = "7.4.0"', 'groups = ["dev"]', ''].join('\n'),
      );
      const result = await readPypi(root);
      expect(result.packages.find((pkg) => pkg.name === 'pytest')?.scope).toBe('development');
      expect(result.packages.find((pkg) => pkg.name === 'requests')?.scope).toBe('runtime');
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});
