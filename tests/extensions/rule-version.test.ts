// Tags: SEM-RULE-034, decision-0055
/**
 * Native collection compatibility is an Arniko package-version gate, not an
 * external rule-runtime gate. An unbounded collection keeps the old loading
 * behavior; a bounded one either loads whole or records why it did not load.
 */

import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { mkdir, mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { parseRuleCollection } from '../../src/extensions/rules.js';
import { loadCheckSet, runCheckSet } from '../../src/extensions/runner.js';
import type { LoadCheckSetOptions } from '../../src/extensions/index.js';

const temporary: string[] = [];

function collection(bounds = ''): string {
  return `version: arniko.rules/1
${bounds}rules:
  - id: acme/versioned-rule
    message: versioned rule
    severity: high
    languages: [python]
    match:
      all:
        - kind: text
          pattern: eval
`;
}

async function bundle(bounds = ''): Promise<string> {
  const directory = await mkdtemp(path.join(tmpdir(), 'arniko-version-gate-'));
  temporary.push(directory);
  const file = path.join(directory, 'compat.rules.yaml');
  await writeFile(file, collection(bounds), 'utf8');
  return file;
}

afterEach(async () => {
  await Promise.all(temporary.splice(0).map((directory) => rm(directory, { recursive: true, force: true })));
});

describe('native collection Arniko version gates', () => {
  it('parses and retains optional top-level bounds without an installation version', () => {
    const result = parseRuleCollection(collection('min-version: 0.2.0\nmax-version: 1.0.0\n'), 'compat.rules.yaml');

    expect(result.issues).toEqual([]);
    expect(result.collection).toMatchObject({ 'min-version': '0.2.0', 'max-version': '1.0.0' });
  });

  it('includes both endpoints and a version between them', async () => {
    for (const arnikoVersion of ['0.3.0', '0.4.0', '1.0.0']) {
      const options: LoadCheckSetOptions = { arnikoVersion };
      const set = await loadCheckSet(await bundle('min-version: 0.3.0\nmax-version: 1.0.0\n'), options);
      expect(set.issues, arnikoVersion).toEqual([]);
      expect(set.declarative.map((rule) => rule.id), arnikoVersion).toEqual(['acme/versioned-rule']);
    }
  });

  it('rejects versions below the minimum or above the maximum without loading rules or findings', async () => {
    const cases = [
      { bounds: 'min-version: 0.4.0\n', arnikoVersion: '0.3.0', path: 'min-version', relation: '>=' },
      { bounds: 'max-version: 0.2.0\n', arnikoVersion: '0.3.0', path: 'max-version', relation: '<=' },
    ];

    for (const entry of cases) {
      const set = await loadCheckSet(await bundle(entry.bounds), { arnikoVersion: entry.arnikoVersion });
      expect(set.declarative, entry.path).toEqual([]);
      expect(set.issues, entry.path).toHaveLength(1);
      expect(set.issues[0]).toMatchObject({ source: 'compat.rules.yaml', path: entry.path, severity: 'error' });
      expect(set.issues[0]?.message).toContain('unsupported');
      expect(set.issues[0]?.message).toContain(entry.relation);
      expect(set.issues[0]?.message).toContain(entry.arnikoVersion);

      const run = await runCheckSet(set, path.dirname(set.directory));
      expect(run.status).toBe('failed');
      expect(run.reason).toContain('compat.rules.yaml');
      expect(run.checks).toEqual([]);
      expect(run.findings).toEqual([]);
      expect(run.examined).toEqual({ files: 0, documents: 0 });
    }
  });

  it('rejects boundaries that are not strict SemVer', async () => {
    const malformed = ['0.3', 'v0.3.0', '>=0.3.0', '0.03.0', '0.3.0.0', '0.3.0-', '0.3.0-alpha..1', ' 0.3.0', '0.3.0 '];

    for (const value of malformed) {
      const set = await loadCheckSet(await bundle(`min-version: ${JSON.stringify(value)}\n`), { arnikoVersion: '0.3.0' });
      expect(set.declarative, value).toEqual([]);
      expect(set.issues.some((issue) => issue.path === 'min-version' && /strict SemVer/.test(issue.message)), value).toBe(true);
    }
  });

  it('rejects a numeric prerelease with a leading zero', async () => {
    const set = await loadCheckSet(await bundle('min-version: 0.3.0-alpha.01\n'), { arnikoVersion: '0.3.0' });
    expect(set.declarative).toEqual([]);
    expect(set.issues[0]?.message).toContain('strict SemVer');
  });

  it('rejects a non-string bound without loading rules', async () => {
    const set = await loadCheckSet(await bundle('min-version: [0.3.0]\n'), { arnikoVersion: '0.3.0' });
    expect(set.declarative).toEqual([]);
    expect(set.issues[0]).toMatchObject({ path: 'min-version', severity: 'error' });
    expect(set.issues[0]?.message).toContain('string');
  });

  it('rejects a malformed or unknown running Arniko version instead of treating it as compatible', async () => {
    for (const arnikoVersion of [null, '', 'unknown', 'v0.3.0', '0.3'] as const) {
      const set = await loadCheckSet(await bundle('min-version: 0.3.0\n'), { arnikoVersion });
      expect(set.declarative, String(arnikoVersion)).toEqual([]);
      expect(set.issues, String(arnikoVersion)).toHaveLength(1);
      expect(set.issues[0]?.path).toBe('min-version');
      expect(set.issues[0]?.message).toMatch(/running Arniko version/);
      expect(set.issues[0]?.message).toMatch(/unknown|strict SemVer/);
    }
  });

  it('rejects an inverted interval at the maximum field', async () => {
    const set = await loadCheckSet(await bundle('min-version: 0.4.0\nmax-version: 0.3.0\n'), { arnikoVersion: '0.4.0' });

    expect(set.declarative).toEqual([]);
    expect(set.issues).toHaveLength(1);
    expect(set.issues[0]?.path).toBe('max-version');
    expect(set.issues[0]?.message).toContain('0.4.0');
    expect(set.issues[0]?.message).toContain('0.3.0');
    expect(set.issues[0]?.message).toMatch(/after|inverted/);
  });

  it('orders prerelease identifiers as SemVer and ignores build metadata for precedence', async () => {
    const bounds = 'min-version: 0.3.0-alpha.2+build.1\nmax-version: 0.3.0\n';
    const accepted = await loadCheckSet(await bundle(bounds), { arnikoVersion: '0.3.0-alpha.10+other.build' });
    expect(accepted.issues).toEqual([]);

    const below = await loadCheckSet(await bundle(bounds), { arnikoVersion: '0.3.0-alpha.1' });
    expect(below.issues[0]?.path).toBe('min-version');
    expect(below.declarative).toEqual([]);
  });

  it('follows the SemVer specification precedence sequence, including numeric identifiers', async () => {
    const ordered = [
      '1.0.0-1',
      '1.0.0-alpha',
      '1.0.0-alpha.1',
      '1.0.0-alpha.beta',
      '1.0.0-beta',
      '1.0.0-beta.2',
      '1.0.0-beta.11',
      '1.0.0-rc.1',
      '1.0.0',
    ];
    for (let index = 1; index < ordered.length; index += 1) {
      const lower = ordered[index - 1]!;
      const higher = ordered[index]!;
      const inside = await loadCheckSet(await bundle(`min-version: ${lower}\nmax-version: ${higher}\n`), {
        arnikoVersion: lower,
      });
      expect(inside.issues, `${lower} < ${higher}`).toEqual([]);

      const below = await loadCheckSet(await bundle(`min-version: ${higher}\n`), { arnikoVersion: lower });
      expect(below.issues, `${lower} < ${higher}`).toHaveLength(1);
      expect(below.declarative, `${lower} < ${higher}`).toEqual([]);
    }
  });

  it('uses the running package version when no test version is injected', async () => {
    const packageVersion = JSON.parse(readFileSync(path.resolve('package.json'), 'utf8')) as { version: string };
    const accepted = await loadCheckSet(await bundle(`min-version: ${packageVersion.version}\n`));
    expect(accepted.issues).toEqual([]);
    expect(accepted.declarative).toHaveLength(1);

    const below = await loadCheckSet(await bundle('min-version: 0.0.0\n'));
    expect(below.issues).toEqual([]);
    expect(below.declarative).toHaveLength(1);
  });

  it('does not reinterpret a per-rule bound or gate an unbounded collection', async () => {
    const perRule = parseRuleCollection(
      collection().replace('    message: versioned rule', '    min-version: 0.3.0\n    message: versioned rule'),
      'per-rule.rules.yaml'
    );
    expect(perRule.collection).toBeNull();
    expect(perRule.issues[0]?.path).toBe('rules.0.min-version');

    const unbounded = await loadCheckSet(await bundle(), { arnikoVersion: 'not-a-version' });
    expect(unbounded.issues).toEqual([]);
    expect(unbounded.declarative).toHaveLength(1);
  });
});

describe('emitted public collection loader', () => {
  let installation: string | undefined;
  let emittedLoadCheckSet: typeof loadCheckSet;

  beforeAll(async () => {
    installation = await mkdtemp(path.join(tmpdir(), 'arniko-installed-version-'));
    try {
      await mkdir(path.join(installation, 'dist'), { recursive: true });
      await writeFile(path.join(installation, 'package.json'), JSON.stringify({ type: 'module', version: '9.8.7' }));
      await symlink(path.resolve('node_modules'), path.join(installation, 'node_modules'), 'dir');
      const config = path.join(installation, 'tsconfig.runtime.json');
      await writeFile(
        config,
        JSON.stringify({
          extends: path.resolve('tsconfig.json'),
          compilerOptions: {
            rootDir: path.resolve('src'),
            outDir: path.join(installation, 'dist'),
            declaration: false,
            sourceMap: false,
            noEmit: false,
          },
          include: [path.resolve('src/**/*.ts')],
        }),
      );
      execFileSync(
        process.execPath,
        [path.resolve('node_modules/typescript/bin/tsc'), '--project', config],
        { cwd: path.resolve('.'), stdio: 'pipe' },
      );
      // This is the emitted public loader, not a copied source-path resolver.
      const emitted = (await import(
        /* @vite-ignore */ pathToFileURL(path.join(installation, 'dist/extensions/runner.js')).href
      )) as typeof import('../../src/extensions/runner.js');
      emittedLoadCheckSet = emitted.loadCheckSet;
    } catch (error) {
      await rm(installation, { recursive: true, force: true });
      installation = undefined;
      throw error;
    }
  });

  afterAll(async () => {
    if (installation !== undefined) await rm(installation, { recursive: true, force: true });
  });

  it('reads the installed package version outside the source tree', async () => {
    const set = await emittedLoadCheckSet(await bundle('min-version: 9.8.7\nmax-version: 9.8.7\n'));
    expect(set.issues).toEqual([]);
    expect(set.declarative.map((check) => check.id)).toEqual(['acme/versioned-rule']);
  });
});
