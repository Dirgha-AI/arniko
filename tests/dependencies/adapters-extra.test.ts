/**
 * The three SBOM-backed adapters (Maven, RubyGems, Packagist), the manifest-only
 * fallbacks (package.json, pyproject.toml), and the directory policy that
 * decides which manifests a scan reads.
 *
 * `tests/fixtures/dependencies/tree-extra` pins one affected and one clean
 * package in each new ecosystem, plus a test-scope Maven dependency, a
 * `packages-dev` Composer entry, a dev-only npm dependency, and manifests in
 * `sub/`, `tests/fixtures/` and `examples/` so discovery has something to walk
 * into and something to leave alone.
 */

import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { readManifests } from '../../src/dependencies/adapters/index.js';
import { parsePnpmKey, readNpm } from '../../src/dependencies/adapters/npm.js';
import { readPypi } from '../../src/dependencies/adapters/pypi.js';
import { scanDependencies } from '../../src/dependencies/scan.js';
import { dependencyScanFindings, excludeDevDependencyFindings, uncheckedFindings } from '../../src/dependencies/findings.js';
import { buildFixtureDatabase } from './helpers.js';

const tree = fileURLToPath(new URL('../fixtures/dependencies/tree-extra', import.meta.url));
const FRESH = new Date('2026-11-20T00:00:00.000Z');
const LATER = new Date('2026-11-24T00:00:00.000Z');

describe('the three SBOM-backed adapters on one tree', () => {
  it('resolves the pinned package in each new ecosystem', async () => {
    const result = await readManifests(tree);
    const names = result.packages.map((pkg) => `${pkg.ecosystem}:${pkg.name}@${pkg.version}`);

    expect(names).toContain('Maven:org.apache.logging.log4j:log4j-core@2.14.1');
    expect(names).toContain('Maven:com.google.guava:guava@33.0.0-jre');
    expect(names).toContain('Maven:org.junit.jupiter:junit-jupiter@5.10.0');
    expect(names).toContain('RubyGems:rack@3.0.8');
    expect(names).toContain('RubyGems:rake@13.0.6');
    expect(names).toContain('Packagist:guzzlehttp/guzzle@6.5.7');
    expect(names).toContain('Packagist:psr/http-message@1.0.1');
    expect(names).toContain('Packagist:phpunit/phpunit@9.5.0');
  });

  it('substitutes a Maven property into the dependency version', async () => {
    const result = await readManifests(tree, ['Maven']);
    const log4j = result.packages.find((pkg) => pkg.name === 'org.apache.logging.log4j:log4j-core');
    expect(log4j?.version).toBe('2.14.1');
    expect(log4j?.origin.file).toBe('pom.xml');
    expect(log4j?.direct).toBe(true);
  });

  it('keeps Maven coordinates as groupId:artifactId and builds the purl for each ecosystem', async () => {
    const result = await readManifests(tree);
    const byName = new Map(result.packages.map((pkg) => [pkg.name, pkg]));

    expect(byName.get('org.apache.logging.log4j:log4j-core')?.purl).toBe(
      'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1',
    );
    expect(byName.get('rack')?.purl).toBe('pkg:gem/rack@3.0.8');
    expect(byName.get('guzzlehttp/guzzle')?.purl).toBe('pkg:composer/guzzlehttp/guzzle@6.5.7');
  });

  it('marks test-scope Maven and packages-dev Composer entries as development', async () => {
    const result = await readManifests(tree);
    const byName = new Map(result.packages.map((pkg) => [pkg.name, pkg]));

    expect(byName.get('org.junit.jupiter:junit-jupiter')?.scope).toBe('development');
    expect(byName.get('phpunit/phpunit')?.scope).toBe('development');
    expect(byName.get('guzzlehttp/guzzle')?.scope).toBe('runtime');
    expect(byName.get('org.apache.logging.log4j:log4j-core')?.scope).toBe('runtime');
  });

  it('records which files each adapter read', async () => {
    const result = await readManifests(tree);
    const files = Object.fromEntries(result.reports.map((report) => [report.ecosystem, report.files]));
    expect(files.Maven).toEqual(['pom.xml']);
    expect(files.RubyGems).toEqual(['Gemfile.lock']);
    expect(files.Packagist).toEqual(['composer.lock']);
  });

  it('names the ecosystems with no manifest rather than reporting zero packages', async () => {
    const result = await readManifests(tree);
    const byEcosystem = Object.fromEntries(result.reports.map((report) => [report.ecosystem, report]));
    expect(byEcosystem.Go?.reason).toMatch(/no go\.mod in the scanned directory/);
    expect(byEcosystem['crates.io']?.reason).toMatch(/no Cargo\.lock in the scanned directory/);
    expect(byEcosystem.Maven?.reason).toBeNull();
  });
});

describe('manifests without a lockfile', () => {
  it('resolves an exact pin in package.json and reports a range as unresolved', async () => {
    const output = await readNpm(tree);
    const byName = new Map(output.packages.map((pkg) => [pkg.name, pkg]));

    const lodash = byName.get('lodash');
    expect(lodash).toMatchObject({ version: '4.17.15', scope: 'runtime', direct: true, declaredRange: '4.17.15' });
    expect(lodash?.origin.file).toBe('package.json');

    const pick = byName.get('lodash.pick');
    expect(pick).toMatchObject({ version: '4.4.0', scope: 'development', direct: true });

    const unresolved = output.unresolved.find((entry) => entry.name === 'minimist');
    expect(unresolved).toMatchObject({ declaration: 'minimist@^1.2.8', reason: 'missing_version' });
    expect(unresolved?.origin.file).toBe('package.json');
  });

  it('reads pyproject.toml dependencies, optional extras and dependency groups', async () => {
    const output = await readPypi(tree);
    const byName = new Map(output.packages.map((pkg) => [pkg.name, pkg]));

    expect(byName.get('requests')).toMatchObject({ version: '2.19.0', scope: 'runtime' });
    expect(byName.get('pyyaml')).toMatchObject({ version: '6.0.2', scope: 'optional' });
    expect(byName.get('pytest')).toMatchObject({ version: '7.4.0', scope: 'development' });
    expect(byName.get('requests')?.origin.file).toBe('pyproject.toml');

    const unresolved = output.unresolved.find((entry) => entry.name === 'django');
    expect(unresolved).toMatchObject({ declaration: 'django>=4.2', reason: 'missing_version' });
  });

  it('reads a poetry pyproject.toml when no lockfile is present', async () => {
    const root = await mkdtemp(join(tmpdir(), 'arniko-deps-poetry-pyproject-'));
    try {
      await writeFile(
        join(root, 'pyproject.toml'),
        [
          '[tool.poetry]',
          'name = "poetry-only"',
          'version = "1.0.0"',
          '',
          '[tool.poetry.dependencies]',
          'python = "^3.11"',
          'requests = "2.19.0"',
          '',
          '[tool.poetry.group.dev.dependencies]',
          'pytest = "^7.4"',
          '',
        ].join('\n'),
      );
      const output = await readPypi(root);
      const byName = new Map(output.packages.map((pkg) => [pkg.name, pkg]));
      expect(byName.get('requests')).toMatchObject({ version: '2.19.0', scope: 'runtime' });
      expect(byName.has('python')).toBe(false);
      const pytest = output.unresolved.find((entry) => entry.name === 'pytest');
      expect(pytest).toMatchObject({ reason: 'missing_version' });
      expect(pytest?.detail).toContain('does not pin a single version');
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('reports a package.json with only ranges as read but unresolved', async () => {
    const root = await mkdtemp(join(tmpdir(), 'arniko-deps-ranges-only-'));
    try {
      await writeFile(
        join(root, 'package.json'),
        JSON.stringify({ name: 'ranges', version: '1.0.0', dependencies: { lodash: '^4.17.15' } }),
      );
      const output = await readNpm(root);
      expect(output.report.files).toEqual(['package.json']);
      expect(output.packages).toHaveLength(0);
      expect(output.unresolved).toHaveLength(1);
      expect(output.unresolved[0]).toMatchObject({ name: 'lodash', reason: 'missing_version' });
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});

describe('the yarn.lock reader', () => {
  it('reads yarn v1 blocks, including a block with several descriptors', async () => {
    const root = await mkdtemp(join(tmpdir(), 'arniko-deps-yarn1-'));
    try {
      await writeFile(
        join(root, 'yarn.lock'),
        [
          '# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.',
          '# yarn lockfile v1',
          '',
          '',
          'lodash@^4.17.15, lodash@^4.17.19:',
          '  version "4.17.15"',
          '  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.15.tgz"',
          '',
          '"@types/node@^20.0.0":',
          '  version "20.11.0"',
          '  resolved "https://registry.yarnpkg.com/@types/node/-/node-20.11.0.tgz"',
          '',
        ].join('\n'),
      );
      const output = await readNpm(root);
      const byName = new Map(output.packages.map((pkg) => [pkg.name, pkg]));
      expect(byName.get('lodash')).toMatchObject({ version: '4.17.15', origin: { file: 'yarn.lock' } });
      expect(byName.get('@types/node')).toMatchObject({ version: '20.11.0' });
      expect(output.report.files).toEqual(['yarn.lock']);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('marks a package reachable only through devDependencies as development', async () => {
    const root = await mkdtemp(join(tmpdir(), 'arniko-deps-yarn-dev-'));
    try {
      await writeFile(
        join(root, 'package.json'),
        JSON.stringify({
          name: 'yarn-dev',
          version: '1.0.0',
          dependencies: { lodash: '^4.17.15' },
          devDependencies: { eslint: '^8.0.0' },
        }),
      );
      await writeFile(
        join(root, 'yarn.lock'),
        [
          '# yarn lockfile v1',
          '',
          'lodash@^4.17.15:',
          '  version "4.17.15"',
          '',
          'eslint@^8.0.0:',
          '  version "8.0.0"',
          '  dependencies:',
          '    minimist "^1.2.5"',
          '',
          'minimist@^1.2.5:',
          '  version "1.2.5"',
          '',
        ].join('\n'),
      );
      const output = await readNpm(root);
      const byName = new Map(output.packages.map((pkg) => [pkg.name, pkg]));
      expect(byName.get('lodash')?.scope).toBe('runtime');
      expect(byName.get('eslint')?.scope).toBe('development');
      expect(byName.get('minimist')?.scope).toBe('development');
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('reads yarn Berry blocks and marks a declared direct dependency', async () => {
    const root = await mkdtemp(join(tmpdir(), 'arniko-deps-yarn2-'));
    try {
      await writeFile(
        join(root, 'package.json'),
        JSON.stringify({ name: 'berry', version: '1.0.0', dependencies: { lodash: '^4.17.15' }, devDependencies: { minimist: '1.2.5' } }),
      );
      await writeFile(
        join(root, 'yarn.lock'),
        [
          '__metadata:',
          '  version: 6',
          '',
          '"lodash@npm:^4.17.15":',
          '  version: 4.17.15',
          '  resolution: "lodash@npm:4.17.15"',
          '',
          '"minimist@npm:1.2.5":',
          '  version: 1.2.5',
          '  resolution: "minimist@npm:1.2.5"',
          '',
        ].join('\n'),
      );
      const output = await readNpm(root);
      const byName = new Map(output.packages.map((pkg) => [pkg.name, pkg]));
      expect(byName.get('lodash')).toMatchObject({ version: '4.17.15', scope: 'runtime', direct: true });
      expect(byName.get('minimist')).toMatchObject({ version: '1.2.5', scope: 'development', direct: true });
      expect(byName.has('__metadata')).toBe(false);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});

describe('the pnpm lockfile graph', () => {
  it('parses the pnpm 6 key shapes', () => {
    expect(parsePnpmKey('/lodash@4.17.21')).toEqual({ name: 'lodash', version: '4.17.21' });
    expect(parsePnpmKey('/@scope/pkg@1.2.3(react@18.2.0)')).toEqual({ name: '@scope/pkg', version: '1.2.3' });
  });

  it('marks a package reachable only through devDependencies as development', async () => {
    const root = await mkdtemp(join(tmpdir(), 'arniko-deps-pnpm-dev-'));
    try {
      await writeFile(
        join(root, 'package.json'),
        JSON.stringify({
          name: 'pnpm-dev',
          version: '1.0.0',
          dependencies: { lodash: '^4.17.15' },
          devDependencies: { eslint: '^8.0.0' },
        }),
      );
      await writeFile(
        join(root, 'pnpm-lock.yaml'),
        [
          "lockfileVersion: '6.0'",
          '',
          'dependencies:',
          '  lodash:',
          '    specifier: ^4.17.15',
          '    version: 4.17.15',
          '',
          'devDependencies:',
          '  eslint:',
          '    specifier: ^8.0.0',
          '    version: 8.0.0',
          '',
          'packages:',
          '  /lodash@4.17.15:',
          '    resolution: {integrity: sha512-synthetic}',
          '  /eslint@8.0.0:',
          '    resolution: {integrity: sha512-synthetic}',
          '    dependencies:',
          '      minimist: 1.2.5',
          '  /minimist@1.2.5:',
          '    resolution: {integrity: sha512-synthetic}',
          '',
        ].join('\n'),
      );
      const output = await readNpm(root);
      const byName = new Map(output.packages.map((pkg) => [pkg.name, pkg]));
      expect(byName.get('lodash')).toMatchObject({ version: '4.17.15', scope: 'runtime', direct: true });
      expect(byName.get('eslint')).toMatchObject({ version: '8.0.0', scope: 'development', direct: true });
      expect(byName.get('minimist')).toMatchObject({ version: '1.2.5', scope: 'development' });
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('keeps a package reachable from both runtime and dev roots as runtime', async () => {
    const root = await mkdtemp(join(tmpdir(), 'arniko-deps-pnpm-both-'));
    try {
      await writeFile(
        join(root, 'package.json'),
        JSON.stringify({
          name: 'pnpm-both',
          version: '1.0.0',
          dependencies: { app: '1.0.0' },
          devDependencies: { tool: '1.0.0' },
        }),
      );
      await writeFile(
        join(root, 'pnpm-lock.yaml'),
        [
          "lockfileVersion: '9.0'",
          '',
          'importers:',
          '  .:',
          '    dependencies:',
          '      app:',
          '        specifier: 1.0.0',
          '        version: 1.0.0',
          '    devDependencies:',
          '      tool:',
          '        specifier: 1.0.0',
          '        version: 1.0.0',
          '',
          'packages:',
          '  app@1.0.0: {}',
          '  tool@1.0.0: {}',
          '  shared@2.0.0: {}',
          '  dev-only@3.0.0: {}',
          '',
          'snapshots:',
          '  app@1.0.0:',
          '    dependencies:',
          '      shared: 2.0.0',
          '  tool@1.0.0:',
          '    dependencies:',
          '      shared: 2.0.0',
          '      dev-only: 3.0.0',
          '  shared@2.0.0: {}',
          '  dev-only@3.0.0: {}',
          '',
        ].join('\n'),
      );
      const output = await readNpm(root);
      const byName = new Map(output.packages.map((pkg) => [pkg.name, pkg]));
      expect(byName.get('shared')?.scope).toBe('runtime');
      expect(byName.get('dev-only')?.scope).toBe('development');
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});

describe('runtime scope outranks development scope', () => {
  it('keeps a package judged when a runtime lockfile and a dev lockfile share a version', async () => {
    const root = await mkdtemp(join(tmpdir(), 'arniko-deps-mixed-dirs-'));
    try {
      await writeFile(
        join(root, 'package.json'),
        JSON.stringify({ name: 'root', version: '1.0.0', devDependencies: { lodash: '4.17.15' } }),
      );
      await writeFile(
        join(root, 'package-lock.json'),
        JSON.stringify({
          lockfileVersion: 3,
          packages: { 'node_modules/lodash': { version: '4.17.15', dev: true } },
        }),
      );
      await mkdir(join(root, 'app'), { recursive: true });
      await writeFile(
        join(root, 'app', 'package.json'),
        JSON.stringify({ name: 'app', version: '1.0.0', dependencies: { lodash: '4.17.15' } }),
      );
      await writeFile(
        join(root, 'app', 'package-lock.json'),
        JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/lodash': { version: '4.17.15' } } }),
      );

      const result = await readManifests(root, ['npm']);
      const lodash = result.packages.filter((pkg) => pkg.name === 'lodash');
      expect(lodash).toHaveLength(1);
      expect(lodash[0]).toMatchObject({ scope: 'runtime', origin: { file: 'app/package-lock.json' } });
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('keeps a package judged when one lockfile holds it as dev and as runtime', async () => {
    const root = await mkdtemp(join(tmpdir(), 'arniko-deps-mixed-lock-'));
    try {
      await writeFile(
        join(root, 'package.json'),
        JSON.stringify({ name: 'mixed', version: '1.0.0', devDependencies: { lodash: '4.17.15' } }),
      );
      await writeFile(
        join(root, 'package-lock.json'),
        JSON.stringify({
          lockfileVersion: 3,
          packages: {
            'node_modules/lodash': { version: '4.17.15', dev: true },
            'node_modules/app/node_modules/lodash': { version: '4.17.15' },
          },
        }),
      );

      const output = await readNpm(root);
      const lodash = output.packages.filter((pkg) => pkg.name === 'lodash');
      expect(lodash).toHaveLength(1);
      expect(lodash[0]?.scope).toBe('runtime');
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('honours an explicit dev: false in a pnpm v5 lockfile over the graph walk', async () => {
    const root = await mkdtemp(join(tmpdir(), 'arniko-deps-pnpm5-devflag-'));
    try {
      await writeFile(join(root, 'package.json'), JSON.stringify({ name: 'pnpm5', version: '1.0.0' }));
      await writeFile(
        join(root, 'pnpm-lock.yaml'),
        [
          'lockfileVersion: 5.4',
          'specifiers:',
          '  devtool: 1.0.0',
          'devDependencies:',
          '  devtool: 1.0.0',
          'packages:',
          '  /devtool/1.0.0:',
          '    resolution: {integrity: sha512-x}',
          '    dev: false',
          '',
        ].join('\n'),
      );

      const output = await readNpm(root);
      expect(output.packages.find((pkg) => pkg.name === 'devtool')?.scope).toBe('runtime');
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('honours an explicit dev: true in a pnpm v5 lockfile', async () => {
    const root = await mkdtemp(join(tmpdir(), 'arniko-deps-pnpm5-devtrue-'));
    try {
      await writeFile(join(root, 'package.json'), JSON.stringify({ name: 'pnpm5', version: '1.0.0' }));
      await writeFile(
        join(root, 'pnpm-lock.yaml'),
        [
          'lockfileVersion: 5.4',
          'packages:',
          '  /tool/1.0.0:',
          '    resolution: {integrity: sha512-x}',
          '    dev: true',
          '',
        ].join('\n'),
      );

      const output = await readNpm(root);
      expect(output.packages.find((pkg) => pkg.name === 'tool')?.scope).toBe('development');
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('keeps a pnpm v9 package runtime when a runtime root and a dev root both reach it', async () => {
    const root = await mkdtemp(join(tmpdir(), 'arniko-deps-pnpm9-mixed-'));
    try {
      await writeFile(
        join(root, 'package.json'),
        JSON.stringify({
          name: 'pnpm9',
          version: '1.0.0',
          dependencies: { 'app-lib': '1.0.0' },
          devDependencies: { eslint: '8.0.0' },
        }),
      );
      await writeFile(
        join(root, 'pnpm-lock.yaml'),
        [
          "lockfileVersion: '9.0'",
          'importers:',
          '  .:',
          '    dependencies:',
          '      app-lib:',
          '        specifier: 1.0.0',
          '        version: 1.0.0',
          '    devDependencies:',
          '      eslint:',
          '        specifier: 8.0.0',
          '        version: 8.0.0',
          'packages:',
          '  app-lib@1.0.0:',
          '    resolution: {integrity: sha512-a}',
          '  eslint@8.0.0:',
          '    resolution: {integrity: sha512-b}',
          '  shared@1.0.0:',
          '    resolution: {integrity: sha512-c}',
          '  dev-only@1.0.0:',
          '    resolution: {integrity: sha512-d}',
          'snapshots:',
          '  app-lib@1.0.0:',
          '    dependencies:',
          '      shared: 1.0.0',
          '  eslint@8.0.0:',
          '    dependencies:',
          '      shared: 1.0.0',
          '      dev-only: 1.0.0',
          '  shared@1.0.0: {}',
          '  dev-only@1.0.0: {}',
          '',
        ].join('\n'),
      );

      const output = await readNpm(root);
      const byName = new Map(output.packages.map((pkg) => [pkg.name, pkg]));
      expect(byName.get('app-lib')?.scope).toBe('runtime');
      expect(byName.get('shared')?.scope).toBe('runtime');
      expect(byName.get('eslint')?.scope).toBe('development');
      expect(byName.get('dev-only')?.scope).toBe('development');
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('keeps a yarn package runtime when a runtime dependency also pulls it in', async () => {
    const root = await mkdtemp(join(tmpdir(), 'arniko-deps-yarn-mixed-'));
    try {
      await writeFile(
        join(root, 'package.json'),
        JSON.stringify({
          name: 'yarn-mixed',
          version: '1.0.0',
          dependencies: { 'app-lib': '^1.0.0' },
          devDependencies: { minimist: '^1.2.5' },
        }),
      );
      await writeFile(
        join(root, 'yarn.lock'),
        [
          '# yarn lockfile v1',
          '',
          'app-lib@^1.0.0:',
          '  version "1.0.0"',
          '  dependencies:',
          '    minimist "^1.2.5"',
          '',
          'minimist@^1.2.5:',
          '  version "1.2.5"',
          '',
        ].join('\n'),
      );

      const output = await readNpm(root);
      expect(output.packages.find((pkg) => pkg.name === 'minimist')?.scope).toBe('runtime');
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});

describe('requirements files named for development tooling', () => {
  it('marks a requirements-dev.txt pin as development scope', async () => {
    const root = await mkdtemp(join(tmpdir(), 'arniko-deps-reqdev-'));
    try {
      await writeFile(join(root, 'requirements.txt'), 'requests==2.19.0\n');
      await writeFile(join(root, 'requirements-dev.txt'), 'pytest==7.4.0\n');
      const output = await readPypi(root);
      const byName = new Map(output.packages.map((pkg) => [pkg.name, pkg]));
      expect(byName.get('requests')?.scope).toBe('runtime');
      expect(byName.get('pytest')?.scope).toBe('development');
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});

describe('recursive discovery and the path policy', () => {
  it('walks into a nested package directory and dedupes a package two manifests name', async () => {
    const result = await readManifests(tree);
    const npm = result.reports.find((report) => report.ecosystem === 'npm');
    expect([...(npm?.files ?? [])].sort()).toEqual(['package.json', 'sub/package-lock.json']);

    const lodash = result.packages.filter((pkg) => pkg.ecosystem === 'npm' && pkg.name === 'lodash');
    expect(lodash).toHaveLength(1);

    const minimist = result.packages.find((pkg) => pkg.ecosystem === 'npm' && pkg.name === 'minimist');
    expect(minimist).toMatchObject({ version: '1.2.8', origin: { file: 'sub/package-lock.json' } });
  });

  it('skips test, example and fixture directories and names them', async () => {
    const result = await readManifests(tree);
    expect([...result.skipped].sort()).toEqual(['examples', 'tests']);
    const npm = result.reports.find((report) => report.ecosystem === 'npm');
    expect(npm?.files).not.toContain('tests/fixtures/package-lock.json');
    expect(npm?.files).not.toContain('examples/package-lock.json');
  });

  it('reads the skipped directories when includeTests is set', async () => {
    const result = await readManifests(tree, undefined, { includeTests: true });
    expect(result.skipped).toEqual([]);
    const npm = result.reports.find((report) => report.ecosystem === 'npm');
    expect(npm?.files).toContain('tests/fixtures/package-lock.json');
    expect(npm?.files).toContain('examples/package-lock.json');
  });

  it('skips non-shipping tooling directories such as website, experimental and android', async () => {
    const root = await mkdtemp(join(tmpdir(), 'arniko-deps-tooling-'));
    try {
      await mkdir(join(root, 'website'), { recursive: true });
      await mkdir(join(root, 'experimental', 'demo'), { recursive: true });
      await mkdir(join(root, 'android'), { recursive: true });
      await writeFile(join(root, 'package-lock.json'), JSON.stringify({ lockfileVersion: 3, packages: {} }));
      await writeFile(
        join(root, 'website', 'package-lock.json'),
        JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/lodash': { version: '4.17.15' } } }),
      );
      await writeFile(
        join(root, 'experimental', 'demo', 'package.json'),
        JSON.stringify({ name: 'demo', version: '1.0.0', dependencies: { lodash: '4.17.15' } }),
      );
      await writeFile(join(root, 'android', 'Gemfile.lock'), 'GEM\n  specs:\n    rack (3.0.8)\n');
      const result = await readManifests(root);
      expect(result.packages).toHaveLength(0);
      expect([...result.skipped].sort()).toEqual(['android', 'experimental', 'website']);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('never walks node_modules or hidden directories', async () => {
    const root = await mkdtemp(join(tmpdir(), 'arniko-deps-vendor-'));
    try {
      await mkdir(join(root, 'node_modules', 'left-pad'), { recursive: true });
      await mkdir(join(root, '.hidden'), { recursive: true });
      await writeFile(join(root, 'package-lock.json'), JSON.stringify({ lockfileVersion: 3, packages: {} }));
      await writeFile(
        join(root, 'node_modules', 'left-pad', 'package.json'),
        JSON.stringify({ name: 'left-pad', version: '1.3.0' }),
      );
      await writeFile(
        join(root, '.hidden', 'package.json'),
        JSON.stringify({ name: 'hidden', version: '1.0.0', dependencies: { lodash: '4.17.15' } }),
      );
      const result = await readManifests(root, ['npm']);
      expect(result.packages).toHaveLength(0);
      expect(result.skipped).toEqual([]);
      expect(result.reports[0]?.files).toEqual(['package-lock.json']);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});

describe('scanning the new ecosystems against the fixture database', () => {
  let root: string;
  let database: string;

  beforeAll(async () => {
    root = await mkdtemp(join(tmpdir(), 'arniko-deps-extra-'));
    database = join(root, 'advisories.sqlite');
    await buildFixtureDatabase({ output: database, readAt: FRESH.toISOString() });
  });

  afterAll(async () => {
    await rm(root, { recursive: true, force: true });
  });

  it('finds the planted vulnerability in Maven, RubyGems and Packagist', async () => {
    const result = await scanDependencies({ projectPath: tree, databasePath: database, now: LATER });
    const byId = new Map(result.findings.map((finding) => [finding.id, finding]));

    const log4j = byId.get('CVE-2026-34480');
    expect(log4j?.package).toMatchObject({
      ecosystem: 'Maven',
      name: 'org.apache.logging.log4j:log4j-core',
      version: '2.14.1',
    });
    expect(log4j?.fixedIn).toEqual(['2.25.4']);

    const rack = byId.get('CVE-2024-25126');
    expect(rack?.package).toMatchObject({ ecosystem: 'RubyGems', name: 'rack', version: '3.0.8' });
    expect(rack?.fixedIn).toEqual(['3.0.9.1']);

    const guzzle = byId.get('CVE-2022-31090');
    expect(guzzle?.package).toMatchObject({ ecosystem: 'Packagist', name: 'guzzlehttp/guzzle', version: '6.5.7' });
    expect(guzzle?.fixedIn).toEqual(['6.5.8']);

    const clean = result.findings.filter((finding) =>
      ['guava', 'rake', 'psr/http-message', 'org.junit.jupiter:junit-jupiter', 'phpunit/phpunit'].includes(
        finding.package.name,
      ),
    );
    expect(clean).toEqual([]);
  });

  it('excludes a development-only finding by default and includes it on request', async () => {
    const result = await scanDependencies({ projectPath: tree, databasePath: database, now: LATER });
    const findings = dependencyScanFindings(result);

    const pick = findings.find((finding) => finding.metadata?.['package'] === 'lodash.pick');
    expect(pick?.metadata?.['devOnly']).toBe(true);
    expect(pick?.metadata?.['scope']).toBe('development');

    type Excludable = (typeof findings)[number] & { exclusion?: { kind: string; ref: string } };
    const excluded = excludeDevDependencyFindings(findings) as Excludable[];
    const excludedPick = excluded.find((finding) => finding.metadata?.['package'] === 'lodash.pick');
    expect(excludedPick?.exclusion).toEqual({ kind: 'exclusion_rule', ref: 'dev-dependency' });

    const lodash = excluded.find(
      (finding) => finding.metadata?.['package'] === 'lodash' && finding.ruleId === 'CVE-2020-8203',
    );
    expect(lodash?.exclusion).toBeUndefined();

    const included = excludeDevDependencyFindings(findings, true) as Excludable[];
    const includedPick = included.find((finding) => finding.metadata?.['package'] === 'lodash.pick');
    expect(includedPick?.exclusion).toBeUndefined();
  });

  it('collapses stale-database unchecked packages to one unknown per ecosystem', async () => {
    const staleRoot = await mkdtemp(join(tmpdir(), 'arniko-deps-extra-stale-'));
    const staleDb = join(staleRoot, 'advisories.sqlite');
    try {
      await buildFixtureDatabase({ output: staleDb, readAt: '2026-01-01T00:00:00.000Z' });
      const result = await scanDependencies({
        projectPath: tree,
        databasePath: staleDb,
        now: LATER,
        maxAgeDays: 30,
      });

      const perPackage = uncheckedFindings(result);
      const stalePerPackage = perPackage.filter((finding) => finding.ruleId === 'advisory_database_stale');
      expect(stalePerPackage.length).toBe(result.coverage.unchecked);
      expect(stalePerPackage.length).toBeGreaterThan(5);

      const collapsed = uncheckedFindings(result, { collapseStale: true }).filter(
        (finding) => finding.ruleId === 'advisory_database_stale',
      );
      expect(collapsed.map((finding) => finding.id).sort()).toEqual([
        'unchecked:stale:Maven',
        'unchecked:stale:Packagist',
        'unchecked:stale:PyPI',
        'unchecked:stale:RubyGems',
        'unchecked:stale:npm',
      ]);
      for (const finding of collapsed) {
        expect(finding.unanalysed).toEqual({
          kind: 'unanalysed',
          ref: `advisory_database_stale:${String(finding.metadata?.['ecosystem'])}`,
        });
        expect(finding.metadata?.['state']).toBe('unknown');
      }
      const counts = Object.fromEntries(
        collapsed.map((finding) => [finding.metadata?.['ecosystem'], finding.metadata?.['packages']]),
      );
      expect(counts).toEqual({ npm: 1, PyPI: 2, Maven: 2, RubyGems: 1, Packagist: 2 });
    } finally {
      await rm(staleRoot, { recursive: true, force: true });
    }
  });
});
