/**
 * The acceptance tests for the dependency axis.
 *
 * Two things are being proved here, and the second is the one that matters:
 *
 * 1. A scan of a repository with a lockfile produces findings a real advisory
 *    database supports, offline, for all four ecosystems.
 * 2. A database that is absent, stale, of the wrong schema, or missing an
 *    ecosystem never yields a clean-looking result. Every package that was not
 *    checked is `unknown` with a reason, and `coverage.complete` is false.
 *
 * The failure this suite exists to catch is the one where the findings list is
 * empty and nothing else says why.
 */

import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { scanDependencies } from '../../src/dependencies/scan.js';
import { updateAdvisoryDatabase } from '../../src/dependencies/database/update.js';
import { toContractFindings } from '../../src/dependencies/findings.js';
import { buildFixtureDatabase, pinReadDate } from './helpers.js';

const fixtures = fileURLToPath(new URL('../fixtures/dependencies', import.meta.url));
const tree = join(fixtures, 'tree');
const osv = join(fixtures, 'osv');

const FRESH = new Date('2026-11-20T00:00:00.000Z');
const LATER = new Date('2026-11-24T00:00:00.000Z');

describe('a scan with a fresh database', () => {
  let root: string;
  let database: string;

  beforeAll(async () => {
    root = await mkdtemp(join(tmpdir(), 'arniko-deps-scan-'));
    database = join(root, 'advisories.sqlite');
    await buildFixtureDatabase({ output: database, readAt: FRESH.toISOString() });
  });

  afterAll(async () => {
    await rm(root, { recursive: true, force: true });
  });

  it('finds the planted vulnerability in each of the four ecosystems', async () => {
    const result = await scanDependencies({ projectPath: tree, databasePath: database, now: LATER });
    const find = (ecosystem: string, name: string, id: string) =>
      result.findings.find(
        (finding) => finding.package.ecosystem === ecosystem && finding.package.name === name && finding.id === id,
      );

    const npm = find('npm', 'lodash', 'CVE-2020-8203');
    expect(npm?.fixedIn).toContain('4.17.19');
    expect(npm?.severity).toBe('high');
    expect(npm?.matchedRanges[0]?.type).toBe('SEMVER');

    const pypi = find('PyPI', 'requests', 'CVE-2018-18074');
    expect(pypi?.severitySource).toBe('source_label');
    expect(pypi?.package.purl).toBe('pkg:pypi/requests@2.19.0');

    const go = find('Go', 'golang.org/x/text', 'CVE-2021-38561');
    expect(go?.fixedIn).toContain('0.3.7');

    const cargo = find('crates.io', 'smallvec', 'CVE-2021-25900');
    expect(cargo?.severity).toBe('critical');
  });

  it('does not report a package the database says is clean', async () => {
    const result = await scanDependencies({ projectPath: tree, databasePath: database, now: LATER });
    const reported = new Set(result.findings.map((finding) => `${finding.package.name}@${finding.package.version}`));
    expect(reported.has('minimist@1.2.8')).toBe(false);
    expect(reported.has('pyyaml@6.0.2')).toBe(false);
    expect(reported.has('gopkg.in/yaml.v2@v2.4.0')).toBe(false);

    const clean = result.resolutions.filter((resolution) => resolution.outcome.kind === 'clean');
    expect(clean.map((resolution) => resolution.package.name).sort()).toEqual([
      'gopkg.in/yaml.v2',
      'minimist',
      'pytest',
      'pyyaml',
    ]);
  });

  it('files one finding per vulnerability even when two feeds describe it', async () => {
    const result = await scanDependencies({ projectPath: tree, databasePath: database, now: LATER });
    const ids = result.findings.map((finding) => finding.id);
    expect(new Set(ids).size).toBe(ids.length);
    expect(ids.every((id) => /^CVE-\d{4}-\d+$/.test(id))).toBe(true);
    // The requests advisory arrives as a GHSA record and a PYSEC mirror.
    const requests = result.findings.filter((finding) => finding.package.name === 'requests');
    const duplicate = requests.find((finding) => finding.advisoryIds.length > 1);
    expect(duplicate?.advisoryIds.some((id) => id.startsWith('PYSEC-'))).toBe(true);
  });

  it('accounts for every package and every declaration it could not resolve', async () => {
    const result = await scanDependencies({ projectPath: tree, databasePath: database, now: LATER });
    expect(result.coverage.resolved).toBe(8);
    expect(result.coverage.unchecked).toBe(0);
    expect(result.coverage.checked).toBe(8);
    expect(result.coverage.matched + result.coverage.clean).toBe(result.coverage.checked);
    expect(result.coverage.unresolved).toBe(4);
    expect(result.coverage.complete).toBe(false);

    const reasons = result.unresolved.map((entry) => entry.reason).sort();
    expect(reasons).toEqual(['missing_version', 'non_registry_source', 'non_registry_source', 'non_registry_source']);
  });

  it('records the read date of the data behind each finding', async () => {
    const result = await scanDependencies({ projectPath: tree, databasePath: database, now: LATER });
    expect(Number.isNaN(Date.parse(result.databaseBuiltAt ?? ''))).toBe(false);
    expect(result.databases.map((entry) => entry.state)).toEqual(['fresh', 'fresh', 'fresh', 'fresh', 'fresh', 'fresh', 'fresh']);
    for (const entry of result.databases) expect(entry.readAt).toBe(FRESH.toISOString());
  });

  it('is completely clean only when nothing is left unchecked or unresolved', async () => {
    const cleanProject = await mkdtemp(join(tmpdir(), 'arniko-deps-clean-'));
    try {
      // A project whose only dependency is one the database knows is unaffected.
      await rm(join(cleanProject, 'nothing'), { force: true });
      const { writeFile } = await import('node:fs/promises');
      await writeFile(
        join(cleanProject, 'package-lock.json'),
        JSON.stringify({
          name: 'clean',
          version: '1.0.0',
          lockfileVersion: 3,
          packages: { 'node_modules/minimist': { version: '1.2.8' } },
        }),
      );
      const result = await scanDependencies({
        projectPath: cleanProject,
        databasePath: database,
        now: LATER,
        ecosystems: ['npm'],
      });
      expect(result.findings).toHaveLength(0);
      expect(result.coverage).toMatchObject({ resolved: 1, checked: 1, clean: 1, unchecked: 0, complete: true });
    } finally {
      await rm(cleanProject, { recursive: true, force: true });
    }
  });
});

describe('a scan without a database', () => {
  it('reports every package as unknown and never as clean', async () => {
    const result = await scanDependencies({
      projectPath: tree,
      databasePath: join(tmpdir(), 'arniko-deps-absent.sqlite'),
      now: LATER,
    });

    expect(result.findings).toHaveLength(0);
    expect(result.coverage.checked).toBe(0);
    expect(result.coverage.unchecked).toBe(result.coverage.resolved);
    expect(result.coverage.complete).toBe(false);

    const outcomes = result.resolutions.map((resolution) => resolution.outcome);
    expect(outcomes.every((outcome) => outcome.kind === 'unchecked')).toBe(true);
    const reasons = new Set(
      outcomes.flatMap((outcome) => (outcome.kind === 'unchecked' ? [outcome.reason] : [])),
    );
    expect([...reasons]).toEqual(['no_advisory_database']);

    expect(result.warnings.join('\n')).toMatch(/were not checked; their absence from the findings is not a clean result/);
    expect(result.databases.map((entry) => entry.state)).toEqual(['missing', 'missing', 'missing', 'missing', 'missing', 'missing', 'missing']);
  });

  it('carries the reason into the contract so the document says unknown', async () => {
    const result = await scanDependencies({ projectPath: tree, databasePath: null, now: LATER });
    const inputs = toContractFindings(result);
    // Every resolved package plus every declaration the adapters could not resolve.
    expect(inputs.length).toBe(result.coverage.resolved + result.unresolved.length);
    for (const input of inputs) {
      const metadata = input.metadata as { ecosystem: string; declaration?: string };
      expect(input.unanalysed?.kind).toBe('unanalysed');
      expect(input.tool).toBe('dependencies');
      if (metadata.declaration === undefined) {
        // A package that could not be asked.
        expect(input.unanalysed?.ref).toBe(`no_advisory_database:${metadata.ecosystem}`);
      } else {
        // A declaration that never became a package, named with its reason.
        expect(input.unanalysed?.ref).toMatch(/^dependency_unresolved:/);
      }
    }
  });
});

describe('a stale database', () => {
  let root: string;
  let database: string;

  beforeAll(async () => {
    root = await mkdtemp(join(tmpdir(), 'arniko-deps-stale-'));
    database = join(root, 'advisories.sqlite');
    await buildFixtureDatabase({ output: database, readAt: '2026-01-01T00:00:00.000Z' });
  });

  afterAll(async () => {
    await rm(root, { recursive: true, force: true });
  });

  it('still reports what the old data supports, and refuses to call the rest clean', async () => {
    const result = await scanDependencies({
      projectPath: tree,
      databasePath: database,
      now: LATER,
      maxAgeDays: 30,
    });

    // The matches are real and are still reported.
    expect(result.findings.length).toBeGreaterThan(0);

    // Everything the stale database did not match is unknown, not clean.
    expect(result.coverage.clean).toBe(0);
    const stale = result.resolutions.filter(
      (resolution) => resolution.outcome.kind === 'unchecked' && resolution.outcome.reason === 'advisory_database_stale',
    );
    expect(stale.length).toBeGreaterThan(0);
    expect(result.coverage.complete).toBe(false);
    expect(result.databases.every((entry) => entry.state === 'stale')).toBe(true);
    expect(result.databases[0]?.ageDays).toBeGreaterThan(30);
  });

  it('counts a fresh database as fresh on the same data', async () => {
    const result = await scanDependencies({
      projectPath: tree,
      databasePath: database,
      now: new Date('2026-01-02T00:00:00.000Z'),
      maxAgeDays: 30,
    });
    expect(result.databases.every((entry) => entry.state === 'fresh')).toBe(true);
    expect(result.coverage.clean).toBeGreaterThan(0);
  });
});

describe('a database that cannot answer', () => {
  it('reports a schema mismatch per package instead of an empty result', async () => {
    const root = await mkdtemp(join(tmpdir(), 'arniko-deps-mismatch-'));
    try {
      const database = join(root, 'advisories.sqlite');
      await updateAdvisoryDatabase({ output: database, fromPaths: { npm: join(osv, 'npm') } });
      pinReadDate(database, FRESH.toISOString());
      const { DatabaseSync } = (await import('node:module')).createRequire(import.meta.url)('node:sqlite') as {
        DatabaseSync: new (path: string) => {
          prepare(sql: string): { run(...args: unknown[]): unknown };
          close(): void;
        };
      };
      const handle = new DatabaseSync(database);
      handle.prepare('UPDATE meta SET value = ? WHERE key = ?').run('999', 'schema_version');
      handle.close();

      const result = await scanDependencies({ projectPath: tree, databasePath: database, now: LATER });
      expect(result.findings).toHaveLength(0);
      const reasons = new Set(
        result.resolutions.flatMap((resolution) =>
          resolution.outcome.kind === 'unchecked' ? [resolution.outcome.reason] : [],
        ),
      );
      expect([...reasons]).toEqual(['advisory_database_schema_mismatch']);
      expect(result.coverage.complete).toBe(false);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('reports an ecosystem the database does not cover as unknown', async () => {
    const root = await mkdtemp(join(tmpdir(), 'arniko-deps-partial-'));
    try {
      const database = join(root, 'advisories.sqlite');
      await updateAdvisoryDatabase({ output: database, fromPaths: { npm: join(osv, 'npm') } });
      pinReadDate(database, FRESH.toISOString());

      const result = await scanDependencies({ projectPath: tree, databasePath: database, now: LATER });
      const byEcosystem = new Map(result.databases.map((entry) => [entry.ecosystem, entry.state]));
      expect(byEcosystem.get('npm')).toBe('fresh');
      expect(byEcosystem.get('PyPI')).toBe('missing');

      const pypi = result.resolutions.filter((resolution) => resolution.package.ecosystem === 'PyPI');
      expect(pypi.length).toBeGreaterThan(0);
      for (const resolution of pypi) {
        expect(resolution.outcome).toMatchObject({ kind: 'unchecked', reason: 'no_advisory_database' });
      }
      // The npm side is still answered.
      expect(result.findings.some((finding) => finding.package.ecosystem === 'npm')).toBe(true);
      expect(result.coverage.complete).toBe(false);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('reports a range type it cannot order as unknown, not as clean', async () => {
    const root = await mkdtemp(join(tmpdir(), 'arniko-deps-git-'));
    try {
      const { writeFile, mkdir } = await import('node:fs/promises');
      const source = join(root, 'source');
      await mkdir(source, { recursive: true });
      await writeFile(
        join(source, 'CUSTOM-2026-1.json'),
        JSON.stringify({
          id: 'CUSTOM-2026-1',
          summary: 'A commit-range advisory',
          affected: [
            {
              package: { ecosystem: 'crates.io', name: 'smallvec' },
              ranges: [{ type: 'GIT', events: [{ introduced: '0' }, { fixed: 'abcdef' }] }],
            },
          ],
        }),
      );
      const database = join(root, 'advisories.sqlite');
      await updateAdvisoryDatabase({ output: database, fromPaths: { 'crates.io': source } });
      pinReadDate(database, FRESH.toISOString());

      const result = await scanDependencies({
        projectPath: tree,
        databasePath: database,
        now: LATER,
        ecosystems: ['crates.io'],
      });
      const smallvec = result.resolutions.find((resolution) => resolution.package.name === 'smallvec');
      expect(smallvec?.outcome).toMatchObject({ kind: 'unchecked', reason: 'advisory_range_unsupported' });
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});

describe('a feed that answered nothing', () => {
  it('refuses to call an ecosystem clean when its feed produced no records', async () => {
    const root = await mkdtemp(join(tmpdir(), 'arniko-deps-emptyfeed-'));
    try {
      // An archive that reads as empty — the shape a truncated or corrupt
      // download takes. The build records the feed with zero records, and no
      // package may be called clean on the strength of it.
      const { mkdir, writeFile } = await import('node:fs/promises');
      const source = join(root, 'source');
      await mkdir(source, { recursive: true });
      await writeFile(join(source, 'README.txt'), 'not an advisory');
      const database = join(root, 'advisories.sqlite');

      // A feed that contributes nothing fails the build outright, so a database
      // in that state can never be written in the first place.
      await expect(
        updateAdvisoryDatabase({ output: database, fromPaths: { npm: source } }),
      ).rejects.toThrow(/0 advisories/);

      // And a database that already holds such a row — built by an older build,
      // or by hand — still refuses to answer for that ecosystem.
      await buildFixtureDatabase({ output: database, readAt: FRESH.toISOString(), ecosystems: ['npm'] });
      const { DatabaseSync } = (await import('node:module')).createRequire(import.meta.url)('node:sqlite') as {
        DatabaseSync: new (path: string) => {
          prepare(sql: string): { run(...args: unknown[]): unknown };
          close(): void;
        };
      };
      const handle = new DatabaseSync(database);
      handle.prepare('UPDATE source SET records = 0, advisories = 0').run();
      handle.close();

      const result = await scanDependencies({
        projectPath: tree,
        databasePath: database,
        now: LATER,
        ecosystems: ['npm'],
      });
      expect(result.findings).toHaveLength(0);
      const npm = result.databases.find((entry) => entry.ecosystem === 'npm');
      expect(npm?.state).toBe('unreadable');
      expect(npm?.detail).toContain('contributed 0 advisories');
      expect(result.coverage.clean).toBe(0);
      expect(result.coverage.complete).toBe(false);
      for (const resolution of result.resolutions) {
        expect(resolution.outcome).toMatchObject({
          kind: 'unchecked',
          reason: 'advisory_database_unreadable',
        });
      }
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});

describe('an advisory whose affected version list cannot be ordered', () => {
  it('is undetermined, not outside', async () => {
    const root = await mkdtemp(join(tmpdir(), 'arniko-deps-versions-'));
    try {
      const { mkdir, writeFile } = await import('node:fs/promises');
      const source = join(root, 'source');
      await mkdir(source, { recursive: true });
      await writeFile(
        join(source, 'CUSTOM-2026-2.json'),
        JSON.stringify({
          id: 'CUSTOM-2026-2',
          summary: 'A record whose affected list holds a version nobody can order',
          affected: [
            {
              package: { ecosystem: 'crates.io', name: 'smallvec' },
              versions: ['1.6.0', 'not-a-version'],
            },
          ],
        }),
      );
      const database = join(root, 'advisories.sqlite');
      await updateAdvisoryDatabase({ output: database, fromPaths: { 'crates.io': source } });
      pinReadDate(database, FRESH.toISOString());

      const result = await scanDependencies({
        projectPath: tree,
        databasePath: database,
        now: LATER,
        ecosystems: ['crates.io'],
      });
      // The listed 1.6.0 does match, so the finding stands.
      expect(result.findings.some((finding) => finding.id === 'CUSTOM-2026-2')).toBe(true);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('reports a package the list cannot place as unchecked', async () => {
    const root = await mkdtemp(join(tmpdir(), 'arniko-deps-versions2-'));
    try {
      const { mkdir, writeFile } = await import('node:fs/promises');
      const source = join(root, 'source');
      await mkdir(source, { recursive: true });
      await writeFile(
        join(source, 'CUSTOM-2026-3.json'),
        JSON.stringify({
          id: 'CUSTOM-2026-3',
          summary: 'A record whose affected list holds only an unorderable version',
          affected: [
            {
              package: { ecosystem: 'crates.io', name: 'smallvec' },
              versions: ['not-a-version'],
            },
          ],
        }),
      );
      const database = join(root, 'advisories.sqlite');
      await updateAdvisoryDatabase({ output: database, fromPaths: { 'crates.io': source } });
      pinReadDate(database, FRESH.toISOString());

      const result = await scanDependencies({
        projectPath: tree,
        databasePath: database,
        now: LATER,
        ecosystems: ['crates.io'],
      });
      const smallvec = result.resolutions.find((resolution) => resolution.package.name === 'smallvec');
      expect(smallvec?.outcome).toMatchObject({ kind: 'unchecked', reason: 'advisory_range_unsupported' });
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});

describe('a package that matches one advisory and cannot be evaluated against another', () => {
  it('keeps the match and reports the undecidable one', async () => {
    const root = await mkdtemp(join(tmpdir(), 'arniko-deps-partial-match-'));
    try {
      const { mkdir, writeFile } = await import('node:fs/promises');
      const source = join(root, 'source');
      await mkdir(source, { recursive: true });
      await writeFile(
        join(source, 'CUSTOM-2026-4.json'),
        JSON.stringify({
          id: 'CUSTOM-2026-4',
          summary: 'A commit-range advisory the matcher cannot order',
          affected: [
            {
              package: { ecosystem: 'crates.io', name: 'smallvec' },
              ranges: [{ type: 'GIT', events: [{ introduced: '0' }, { fixed: 'abcdef' }] }],
            },
          ],
        }),
      );
      await writeFile(
        join(source, 'CUSTOM-2026-5.json'),
        JSON.stringify({
          id: 'CUSTOM-2026-5',
          summary: 'An ordinary semver advisory',
          affected: [
            {
              package: { ecosystem: 'crates.io', name: 'smallvec' },
              ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '9.9.9' }] }],
            },
          ],
        }),
      );
      const database = join(root, 'advisories.sqlite');
      await updateAdvisoryDatabase({ output: database, fromPaths: { 'crates.io': source } });
      pinReadDate(database, FRESH.toISOString());

      const result = await scanDependencies({
        projectPath: tree,
        databasePath: database,
        now: LATER,
        ecosystems: ['crates.io'],
      });

      const smallvec = result.resolutions.find((resolution) => resolution.package.name === 'smallvec');
      expect(smallvec?.outcome.kind).toBe('matched');
      if (smallvec?.outcome.kind === 'matched') {
        expect(smallvec.outcome.undetermined).toEqual(['CUSTOM-2026-4 (GIT)']);
      }
      expect(result.findings.some((finding) => finding.id === 'CUSTOM-2026-5')).toBe(true);
      expect(result.warnings.join('\n')).toMatch(/could not be evaluated against others/);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});
