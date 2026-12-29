/**
 * SANC-406 — the stock install falls through to the bundled OSV snapshot.
 *
 * The default resolution order is `--db`, `ARNIKO_ADVISORY_DB`,
 * `~/.arniko/advisories.sqlite`, then the bundled snapshot unpacked to
 * `~/.arniko/bundled-advisories.sqlite`. Earlier tests proved the order with a
 * fixture database named through the environment; these tests prove the last
 * step with nothing named at all: a clean home, no `ARNIKO_ADVISORY_DB`, no
 * network, and the snapshot file that ships in the package.
 */

import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, readdirSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { DependencyScanner } from '../../src/scanners/dependencies.js';
import { BUNDLED_CACHE_FILE, resolveAdvisoryDatabasePath } from '../../src/dependencies/database/locate.js';
import { openAdvisoryDatabase } from '../../src/dependencies/database/open.js';
import { contractIssues } from '../../src/contract/validate.js';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));
const snapshot = join(repoRoot, 'data', 'advisories', 'arniko-advisories.sqlite.br');
const SNAPSHOT_SHA256 = '6b1efeb406b22233434fde1ceb6bb91fd7720ba88dc8edbe695e625f301ee1ab';
const SNAPSHOT_BYTES = 18396911;
const tree = join(repoRoot, 'tests', 'fixtures', 'dependencies', 'arn100-scafix', 'stock', 'lodash-4.17.20');
const tsx = join(repoRoot, 'node_modules', '.bin', 'tsx');
const cli = join(repoRoot, 'src', 'cli.ts');

function cleanEnv(home: string): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env, HOME: home, USERPROFILE: home };
  delete env['ARNIKO_ADVISORY_DB'];
  return env;
}

describe('SANC-406 bundled snapshot fallback', () => {
  let home: string;

  beforeAll(async () => {
    home = await mkdtemp(join(tmpdir(), 'arniko-scafix-stock-'));
  });

  afterAll(async () => {
    await rm(home, { recursive: true, force: true });
  });

  it('ships the pinned snapshot in the package and the Docker image', () => {
    expect(existsSync(snapshot)).toBe(true);
    const bytes = readFileSync(snapshot);
    expect(bytes.length).toBe(SNAPSHOT_BYTES);
    expect(createHash('sha256').update(bytes).digest('hex')).toBe(SNAPSHOT_SHA256);

    const manifest = JSON.parse(readFileSync(join(repoRoot, 'package.json'), 'utf8')) as { files?: string[] };
    expect(manifest.files).toContain('data');
    expect(manifest.files).toContain('DATA-LICENCE.md');
    expect(manifest.files).toContain('NOTICE');

    const dockerfile = readFileSync(join(repoRoot, 'Dockerfile'), 'utf8');
    expect(dockerfile).toContain('COPY data/advisories ./data/advisories');
    expect(dockerfile).toContain('COPY DATA-LICENCE.md ./DATA-LICENCE.md');
  });

  it('resolves the bundled snapshot when no override and no updated database exist', () => {
    const location = resolveAdvisoryDatabasePath(undefined, { env: {}, home, root: repoRoot });
    const cache = join(home, '.arniko', BUNDLED_CACHE_FILE);
    expect(location).toMatchObject({ path: cache, source: 'bundled' });
    expect(existsSync(cache)).toBe(true);

    const opened = openAdvisoryDatabase(cache);
    expect(opened.kind).toBe('open');
    if (opened.kind !== 'open') return;
    try {
      expect(opened.db.schemaVersion).toBe(4);
      expect(opened.db.sources).toHaveLength(7);
      expect(opened.db.sources.map((source) => source.ecosystem).sort()).toEqual([
        'Go',
        'Maven',
        'Packagist',
        'PyPI',
        'RubyGems',
        'crates.io',
        'npm',
      ]);
    } finally {
      opened.db.close();
    }

    const overridden = resolveAdvisoryDatabasePath(undefined, {
      env: { ARNIKO_ADVISORY_DB: '/env/advisories.sqlite' },
      home,
      root: repoRoot,
    });
    expect(overridden).toMatchObject({ path: '/env/advisories.sqlite', source: 'environment' });
  });

  it('scans against the bundled snapshot with no network and no ARNIKO_ADVISORY_DB', async () => {
    const previousHome = process.env['HOME'];
    const previousProfile = process.env['USERPROFILE'];
    const previousDb = process.env['ARNIKO_ADVISORY_DB'];
    const originalFetch = globalThis.fetch;
    let fetchCalls = 0;
    globalThis.fetch = (async () => {
      fetchCalls += 1;
      throw new Error('network access attempted during a stock dependency scan');
    }) as typeof fetch;
    process.env['HOME'] = home;
    process.env['USERPROFILE'] = home;
    delete process.env['ARNIKO_ADVISORY_DB'];
    try {
      const scanner = new DependencyScanner();
      const result = await scanner.run({ type: 'codebase', identifier: tree });

      expect(result.status).toBe('completed');
      expect(result.metadata?.['databasePath']).toBe(join(home, '.arniko', BUNDLED_CACHE_FILE));
      const ids = result.findings.map((finding) => finding.ruleId);
      expect(ids).toContain('CVE-2021-23337');
      expect(ids).toContain('CVE-2020-28500');
      expect(fetchCalls).toBe(0);
    } finally {
      globalThis.fetch = originalFetch;
      if (previousHome === undefined) delete process.env['HOME'];
      else process.env['HOME'] = previousHome;
      if (previousProfile === undefined) delete process.env['USERPROFILE'];
      else process.env['USERPROFILE'] = previousProfile;
      if (previousDb === undefined) delete process.env['ARNIKO_ADVISORY_DB'];
      else process.env['ARNIKO_ADVISORY_DB'] = previousDb;
    }
  });

  it('the stock CLI deps scan and scan command use the bundled snapshot', () => {
    const env = cleanEnv(home);
    const deps = spawnSync(tsx, [cli, 'deps', 'scan', '--target', tree, '--format', 'json'], {
      cwd: repoRoot,
      encoding: 'utf8',
      env,
    });
    expect(deps.status, `${deps.stdout}${deps.stderr}`).toBe(1);
    const depsJson = JSON.parse(deps.stdout.slice(deps.stdout.indexOf('{'))) as {
      databasePath: string;
      findings: Array<{ id: string }>;
    };
    expect(depsJson.databasePath).toBe(join(home, '.arniko', BUNDLED_CACHE_FILE));
    expect(depsJson.findings.map((finding) => finding.id)).toContain('CVE-2021-23337');

    const scan = spawnSync(
      tsx,
      [cli, 'scan', '--target', tree, '--tools', 'dependencies', '--format', 'json', '--fail-on', 'high'],
      { cwd: repoRoot, encoding: 'utf8', env },
    );
    expect(scan.status, `${scan.stdout}${scan.stderr}`).toBe(1);
    const document = JSON.parse(scan.stdout.slice(scan.stdout.indexOf('{'))) as {
      schema: string;
      scanners: Array<{ id: string; status: string }>;
      findings: Array<{
        scanner: string;
        rule: string | null;
        state: string;
        stateSupport: { kind: string };
        category: string | null;
        location: { file: string } | null;
      }>;
    };
    expect(document.schema).toBe('arniko.findings/2');
    expect(document.scanners).toHaveLength(1);
    expect(document.scanners[0]).toMatchObject({ id: 'dependencies', status: 'completed' });
    const finding = document.findings.find((entry) => entry.rule === 'CVE-2021-23337');
    expect(finding).toMatchObject({
      scanner: 'dependencies',
      state: 'present',
      stateSupport: { kind: 'presence_without_location' },
      category: 'dependency_vulnerability',
      location: { file: 'package-lock.json' },
    });
    expect(contractIssues(document as never)).toEqual([]);
  });
});

describe.skipIf(!existsSync(join(repoRoot, 'dist', 'cli.js')))('SANC-406 packed install', () => {
  it(
    'installs from the packed tarball and answers from the bundled snapshot outside the repository',
    async () => {
      const root = await mkdtemp(join(tmpdir(), 'arniko-scafix-packed-'));
      try {
        const packDir = join(root, 'pack');
        const installDir = join(root, 'install');
        const workDir = join(root, 'work');
        const packedHome = join(root, 'home');
        for (const dir of [packDir, installDir, workDir, packedHome]) mkdirSync(dir, { recursive: true });

        // --ignore-scripts skips prepack (tsc); pacote's directory fetcher still
        // runs `prepare`, which scripts/prepare.mjs makes a no-op when dist/ is
        // already built, so the pack does not rewrite dist/ under the other
        // suites spawning dist/cli.js in parallel.
        const pack = spawnSync('npm', ['pack', '--ignore-scripts', '--pack-destination', packDir], {
          cwd: repoRoot,
          encoding: 'utf8',
          timeout: 180_000,
        });
        expect(pack.status, `${pack.stdout}${pack.stderr}`).toBe(0);
        const tarball = readdirSync(packDir).find((name) => name.endsWith('.tgz'));
        expect(tarball).toBeTruthy();

        const install = spawnSync(
          'npm',
          ['install', '--prefix', installDir, '--no-audit', '--no-fund', join(packDir, tarball as string)],
          { cwd: root, encoding: 'utf8', timeout: 240_000 },
        );
        expect(install.status, `${install.stdout}${install.stderr}`).toBe(0);

        const installed = join(installDir, 'node_modules', '@dirgha', 'arniko');
        const installedCli = join(installed, 'dist', 'cli.js');
        expect(existsSync(installedCli)).toBe(true);
        expect(existsSync(join(installed, 'data', 'advisories', 'arniko-advisories.sqlite.br'))).toBe(true);

        const env: NodeJS.ProcessEnv = {
          ...process.env,
          HOME: packedHome,
          USERPROFILE: packedHome,
          HTTP_PROXY: 'http://127.0.0.1:9',
          HTTPS_PROXY: 'http://127.0.0.1:9',
          ALL_PROXY: 'http://127.0.0.1:9',
          NO_PROXY: '',
        };
        delete env['ARNIKO_ADVISORY_DB'];
        const scan = spawnSync(
          process.execPath,
          [installedCli, 'scan', '--target', tree, '--tools', 'dependencies', '--format', 'json', '--fail-on', 'high'],
          { cwd: workDir, encoding: 'utf8', env, timeout: 120_000 },
        );
        expect(scan.status, `${scan.stdout}${scan.stderr}`).toBe(1);
        const document = JSON.parse(scan.stdout.slice(scan.stdout.indexOf('{'))) as {
          schema: string;
          scanners: Array<{ id: string; status: string }>;
          findings: Array<{
            scanner: string;
            rule: string | null;
            state: string;
            stateSupport: { kind: string };
            category: string | null;
            location: { file: string } | null;
          }>;
        };
        expect(document.schema).toBe('arniko.findings/2');
        expect(document.scanners).toHaveLength(1);
        expect(document.scanners[0]).toMatchObject({ id: 'dependencies', status: 'completed' });
        const finding = document.findings.find((entry) => entry.rule === 'CVE-2021-23337');
        expect(finding).toMatchObject({
          scanner: 'dependencies',
          state: 'present',
          stateSupport: { kind: 'presence_without_location' },
          category: 'dependency_vulnerability',
          location: { file: 'package-lock.json' },
        });
        expect(contractIssues(document as never)).toEqual([]);
        expect(existsSync(join(packedHome, '.arniko', BUNDLED_CACHE_FILE))).toBe(true);
      } finally {
        await rm(root, { recursive: true, force: true });
      }
    },
    300_000,
  );
});
