/**
 * The dependency scanner as the default install runs it.
 *
 * `DependencyScanner` with no `databasePath` resolves the advisory database
 * itself: `ARNIKO_ADVISORY_DB`, then the file `arniko deps update` wrote, then
 * the bundled snapshot. These tests drive the scanner through that default
 * resolution, through `includeTests`, and through a stale database whose
 * unchecked packages must collapse to one unknown per ecosystem.
 */

import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { DependencyScanner } from '../../src/scanners/dependencies.js';
import { buildFixtureDatabase } from './helpers.js';

const tree = fileURLToPath(new URL('../fixtures/dependencies/tree-extra', import.meta.url));
const FRESH = '2026-11-20T00:00:00.000Z';

describe('the dependency scanner with default database resolution', () => {
  let root: string;
  let database: string;
  const previous = process.env['ARNIKO_ADVISORY_DB'];

  beforeAll(async () => {
    root = await mkdtemp(join(tmpdir(), 'arniko-deps-default-'));
    database = join(root, 'advisories.sqlite');
    await buildFixtureDatabase({ output: database, readAt: FRESH });
  });

  afterAll(async () => {
    if (previous === undefined) delete process.env['ARNIKO_ADVISORY_DB'];
    else process.env['ARNIKO_ADVISORY_DB'] = previous;
    await rm(root, { recursive: true, force: true });
  });

  it('resolves the database from ARNIKO_ADVISORY_DB when no path is configured', async () => {
    process.env['ARNIKO_ADVISORY_DB'] = database;
    try {
      const scanner = new DependencyScanner();
      const result = await scanner.run({ type: 'codebase', identifier: tree });
      expect(result.status).toBe('completed');
      expect(result.metadata?.['databasePath']).toBe(database);
      const ids = result.findings.map((finding) => finding.ruleId);
      expect(ids).toContain('CVE-2026-34480');
      expect(ids).toContain('CVE-2024-25126');
      expect(ids).toContain('CVE-2022-31090');
    } finally {
      if (previous === undefined) delete process.env['ARNIKO_ADVISORY_DB'];
      else process.env['ARNIKO_ADVISORY_DB'] = previous;
    }
  });

  it('walks into test and example directories only when includeTests is set', async () => {
    const scanner = new DependencyScanner({ databasePath: database });
    const without = await scanner.run({ type: 'codebase', identifier: tree });
    const adaptersWithout = without.metadata?.['adapters'] as Array<{ ecosystem: string; files: string[] }>;
    const npmWithout = adaptersWithout.find((adapter) => adapter.ecosystem === 'npm');
    expect(npmWithout?.files).not.toContain('tests/fixtures/package-lock.json');
    expect(npmWithout?.files).not.toContain('examples/package-lock.json');

    const withTests = new DependencyScanner({ databasePath: database, includeTests: true });
    const withResult = await withTests.run({ type: 'codebase', identifier: tree });
    const adaptersWith = withResult.metadata?.['adapters'] as Array<{ ecosystem: string; files: string[] }>;
    const npmWith = adaptersWith.find((adapter) => adapter.ecosystem === 'npm');
    expect(npmWith?.files).toContain('tests/fixtures/package-lock.json');
    expect(npmWith?.files).toContain('examples/package-lock.json');
  });

  it('collapses stale-database packages to one unknown per ecosystem', async () => {
    const staleRoot = await mkdtemp(join(tmpdir(), 'arniko-deps-default-stale-'));
    const staleDb = join(staleRoot, 'advisories.sqlite');
    try {
      await buildFixtureDatabase({ output: staleDb, readAt: '2026-01-01T00:00:00.000Z' });
      const scanner = new DependencyScanner({ databasePath: staleDb, maxAgeDays: 30 });
      const result = await scanner.run({ type: 'codebase', identifier: tree });
      expect(result.status).toBe('completed');

      const stale = result.findings.filter((finding) => finding.ruleId === 'advisory_database_stale');
      expect(stale.map((finding) => finding.id).sort()).toEqual([
        'unchecked:stale:Maven',
        'unchecked:stale:Packagist',
        'unchecked:stale:PyPI',
        'unchecked:stale:RubyGems',
        'unchecked:stale:npm',
      ]);
      for (const finding of stale) expect(finding.unanalysed?.kind).toBe('unanalysed');
    } finally {
      await rm(staleRoot, { recursive: true, force: true });
    }
  });

  it('fails rather than reporting clean when no database can be resolved', async () => {
    const scanner = new DependencyScanner({ databasePath: null });
    const result = await scanner.run({ type: 'codebase', identifier: tree });
    expect(result.status).toBe('failed');
    expect(result.reason).toMatch(/no package could be checked/);
  });
});
