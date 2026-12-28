/**
 * A5 dependency-matching slice: agreement against the fixture corpus, stale-DB
 * warning, the local database format and injectable loader, and the no-network
 * invariant.
 *
 * Agreement numbers pinned by this suite (offline fixture corpus):
 *   42 package decisions across 4 ecosystems
 *   27 matched packages producing 54 canonical findings, 15 clean packages
 *   0 false positives, 0 false negatives → 42/42 = 100.0% agreement
 *   target is ≥95%; no external scanner comparison is claimed (none installed).
 */

import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { ADAPTERS, ECOSYSTEMS, scanDependencies, openAdvisoryDatabase, updateAdvisoryDatabase } from '../../src/dependencies/index.js';
import { DEPENDENCY_DB_SCHEMA_VERSION } from '../../src/dependencies/database/schema.js';
import { buildFixtureDatabase } from './helpers.js';

const fixtures = fileURLToPath(new URL('../fixtures/dependencies', import.meta.url));
const tree = join(fixtures, 'tree');
const agreement = join(fixtures, 'agreement');

const FRESH = new Date('2026-11-20T00:00:00.000Z');
const LATER = new Date('2026-11-24T00:00:00.000Z');

interface ExpectedPackage {
  ecosystem: string;
  name: string;
  version: string;
  findings: string[];
}

interface ExpectedCorpus {
  projects: string[];
  packages: ExpectedPackage[];
}

function packageKey(pkg: { ecosystem: string; name: string; version: string | null }): string {
  return `${pkg.ecosystem}:${pkg.name}@${pkg.version ?? ''}`;
}

function ecosystemsForProject(project: string) {
  if (project === 'npm') return ['npm'] as const;
  if (project === 'pypi') return ['PyPI'] as const;
  if (project.startsWith('go-')) return ['Go'] as const;
  return ['crates.io'] as const;
}

describe('matching agreement on the fixture corpus', () => {
  let root: string;
  let database: string;

  beforeAll(async () => {
    root = await mkdtemp(join(tmpdir(), 'arniko-a5-agreement-'));
    database = join(root, 'advisories.sqlite');
    await buildFixtureDatabase({ output: database, readAt: FRESH.toISOString() });
  });

  afterAll(async () => {
    await rm(root, { recursive: true, force: true });
  });

  it('agrees with every expected package decision (42/42 = 100.0%, target ≥95%)', async () => {
    const corpus = JSON.parse(await readFile(join(agreement, 'expected.json'), 'utf8')) as ExpectedCorpus;
    const expected = new Map(corpus.packages.map((pkg) => [packageKey(pkg), [...pkg.findings].sort()]));
    expect(expected.size).toBe(42);

    const actual = new Map<string, string[]>();
    const unchecked = new Set<string>();
    let totalFindings = 0;

    for (const project of corpus.projects) {
      const result = await scanDependencies({
        projectPath: join(agreement, project),
        databasePath: database,
        now: LATER,
        ecosystems: [...ecosystemsForProject(project)],
      });
      const findingsByPackage = new Map<string, string[]>();
      for (const finding of result.findings) {
        const key = packageKey(finding.package);
        const ids = findingsByPackage.get(key) ?? [];
        ids.push(finding.id);
        findingsByPackage.set(key, ids);
        totalFindings += 1;
      }
      for (const resolution of result.resolutions) {
        const key = packageKey(resolution.package);
        if (resolution.outcome.kind === 'unchecked') {
          unchecked.add(key);
          continue;
        }
        actual.set(key, [...(findingsByPackage.get(key) ?? [])].sort());
      }
    }

    const missing = [...expected.keys()].filter((key) => !actual.has(key));
    const extra = [...actual.keys()].filter((key) => !expected.has(key));
    const mismatches: string[] = [];
    let exact = 0;
    for (const [key, expectedIds] of expected) {
      const actualIds = actual.get(key);
      if (!actualIds || unchecked.has(key)) continue;
      if (JSON.stringify(actualIds) === JSON.stringify(expectedIds)) exact += 1;
      else mismatches.push(`${key}: expected ${expectedIds.join(',') || '(clean)'} got ${actualIds.join(',') || '(clean)'}`);
    }

    expect(unchecked).toEqual(new Set());
    expect(missing).toEqual([]);
    expect(extra).toEqual([]);
    expect(mismatches).toEqual([]);
    expect(exact).toBe(42);
    expect(totalFindings).toBe(54);

    const agreementRate = exact / (expected.size + extra.length);
    expect(agreementRate).toBeGreaterThanOrEqual(0.95);
    expect(agreementRate).toBe(1);
  });

  it('covers every dependency adapter across all seven ecosystems', () => {
    for (const ecosystem of ECOSYSTEMS) {
      expect(typeof ADAPTERS[ecosystem]).toBe('function');
    }
    expect([...ECOSYSTEMS].sort()).toEqual(['Go', 'Maven', 'Packagist', 'PyPI', 'RubyGems', 'crates.io', 'npm']);
  });
});

describe('local database bundle: format, timestamp, schema version and injectable loader', () => {
  let root: string;
  let database: string;

  beforeAll(async () => {
    root = await mkdtemp(join(tmpdir(), 'arniko-a5-db-'));
    database = join(root, 'advisories.sqlite');
    await buildFixtureDatabase({ output: database, readAt: FRESH.toISOString() });
  });

  afterAll(async () => {
    await rm(root, { recursive: true, force: true });
  });

  it('writes a self-describing offline file with schema version and timestamp', () => {
    const outcome = openAdvisoryDatabase(database);
    expect(outcome.kind).toBe('open');
    if (outcome.kind !== 'open') return;
    try {
      expect(outcome.db.schemaVersion).toBe(DEPENDENCY_DB_SCHEMA_VERSION);
      expect(Number.isNaN(Date.parse(outcome.db.builtAt ?? ''))).toBe(false);
      expect(outcome.db.sources).toHaveLength(7);
      for (const source of outcome.db.sources) expect(source.readAt).toBe(FRESH.toISOString());
    } finally {
      outcome.db.close();
    }
  });

  it('surfaces a stale-database warning when older than the threshold', async () => {
    const staleRoot = await mkdtemp(join(tmpdir(), 'arniko-a5-stale-'));
    const staleDb = join(staleRoot, 'advisories.sqlite');
    try {
      await buildFixtureDatabase({ output: staleDb, readAt: '2026-01-01T00:00:00.000Z' });
      const stale = await scanDependencies({
        projectPath: tree,
        databasePath: staleDb,
        now: LATER,
        maxAgeDays: 30,
      });
      expect(stale.databases.every((entry) => entry.state === 'stale')).toBe(true);
      expect(stale.databases[0]?.ageDays).toBeGreaterThan(30);
      expect(stale.warnings.some((warning) => warning.includes('beyond the 30-day limit'))).toBe(true);
      expect(stale.coverage.complete).toBe(false);

      const relaxed = await scanDependencies({
        projectPath: tree,
        databasePath: staleDb,
        now: LATER,
        maxAgeDays: 1000,
      });
      expect(relaxed.databases.every((entry) => entry.state === 'fresh')).toBe(true);
      expect(relaxed.warnings.some((warning) => warning.includes('beyond'))).toBe(false);
    } finally {
      await rm(staleRoot, { recursive: true, force: true });
    }
  });

  it('uses an injected loader instead of opening a path itself', async () => {
    const seen: Array<string | null> = [];
    const result = await scanDependencies({
      projectPath: tree,
      databasePath: database,
      now: LATER,
      openDatabase: (path) => {
        seen.push(path);
        return openAdvisoryDatabase(path);
      },
    });
    expect(seen).toEqual([database]);
    expect(result.findings.length).toBeGreaterThan(0);
    expect(result.coverage.checked).toBeGreaterThan(0);

    const refused = await scanDependencies({
      projectPath: tree,
      databasePath: '/injected/not/a/file.sqlite',
      now: LATER,
      openDatabase: (path) => {
        seen.push(path);
        return { kind: 'unavailable', reason: 'unreadable', detail: 'injected loader refusal' };
      },
    });
    expect(seen.at(-1)).toBe('/injected/not/a/file.sqlite');
    expect(refused.coverage.checked).toBe(0);
    expect(refused.coverage.complete).toBe(false);
    expect(refused.warnings.join('\n')).toContain('injected loader refusal');
    for (const resolution of refused.resolutions) {
      expect(resolution.outcome).toMatchObject({ kind: 'unchecked', reason: 'advisory_database_unreadable' });
    }
  });
});

describe('no network by default', () => {
  it('scans against the local database with fetch made unusable', async () => {
    const root = await mkdtemp(join(tmpdir(), 'arniko-a5-nonet-'));
    const database = join(root, 'advisories.sqlite');
    await buildFixtureDatabase({ output: database, readAt: FRESH.toISOString() });
    const original = globalThis.fetch;
    let calls = 0;
    globalThis.fetch = (async () => {
      calls += 1;
      throw new Error('network access attempted during offline dependency scan');
    }) as typeof fetch;
    try {
      const result = await scanDependencies({
        projectPath: join(agreement, 'npm'),
        databasePath: database,
        now: LATER,
        ecosystems: ['npm'],
      });
      expect(result.findings.length).toBeGreaterThan(0);
      expect(result.coverage.complete).toBe(true);
      expect(calls).toBe(0);
    } finally {
      globalThis.fetch = original;
      await rm(root, { recursive: true, force: true });
    }
  });

  it('refuses an offline update with no local input without calling fetch', async () => {
    const root = await mkdtemp(join(tmpdir(), 'arniko-a5-offline-'));
    const original = globalThis.fetch;
    let calls = 0;
    globalThis.fetch = (async () => {
      calls += 1;
      throw new Error('network access attempted by an offline update');
    }) as typeof fetch;
    try {
      await expect(
        updateAdvisoryDatabase({
          output: join(root, 'advisories.sqlite'),
          ecosystems: ['npm'],
          offline: true,
        }),
      ).rejects.toThrow(/stay offline/);
      expect(calls).toBe(0);
    } finally {
      globalThis.fetch = original;
      await rm(root, { recursive: true, force: true });
    }
  });
});
