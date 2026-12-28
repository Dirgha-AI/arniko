/**
 * Where the advisory database comes from when the caller names none.
 *
 * The default install has to answer a dependency question with no setup step,
 * and the scan path must not open a socket. The resolution order is: a path the
 * caller named, then `ARNIKO_ADVISORY_DB`, then the database `arniko deps
 * update` wrote, then the bundled snapshot unpacked into the cache directory.
 * A missing snapshot is reported as missing, never as an empty database.
 */

import { existsSync } from 'node:fs';
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { brotliCompressSync } from 'node:zlib';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  BUNDLED_CACHE_FILE,
  bundledSnapshotPath,
  defaultDatabasePath,
  resolveAdvisoryDatabasePath,
} from '../../src/dependencies/database/locate.js';
import { openAdvisoryDatabase } from '../../src/dependencies/database/open.js';
import { buildFixtureDatabase } from './helpers.js';

describe('advisory database location', () => {
  let root: string;
  let database: string;
  let snapshotRoot: string;

  beforeAll(async () => {
    root = await mkdtemp(join(tmpdir(), 'arniko-deps-locate-'));
    database = join(root, 'fixture.sqlite');
    await buildFixtureDatabase({ output: database, readAt: '2026-11-20T00:00:00.000Z' });

    snapshotRoot = join(root, 'package');
    await mkdir(join(snapshotRoot, 'data', 'advisories'), { recursive: true });
    const bytes = await readFile(database);
    await writeFile(bundledSnapshotPath(snapshotRoot), brotliCompressSync(bytes));
  });

  afterAll(async () => {
    await rm(root, { recursive: true, force: true });
  });

  it('uses a path the caller named before anything else', () => {
    const home = join(root, 'home-flag');
    const location = resolveAdvisoryDatabasePath('/named/advisories.sqlite', {
      env: { ARNIKO_ADVISORY_DB: '/env/advisories.sqlite' },
      home,
      root: snapshotRoot,
    });
    expect(location).toMatchObject({ path: '/named/advisories.sqlite', source: 'flag' });
  });

  it('treats null as a request for no database at all', () => {
    const location = resolveAdvisoryDatabasePath(null, {
      env: { ARNIKO_ADVISORY_DB: '/env/advisories.sqlite' },
      home: join(root, 'home-null'),
      root: snapshotRoot,
    });
    expect(location).toMatchObject({ path: null, source: 'none' });
  });

  it('prefers ARNIKO_ADVISORY_DB over the updated file and the bundle', async () => {
    const home = join(root, 'home-env');
    await mkdir(join(home, '.arniko'), { recursive: true });
    await writeFile(join(home, '.arniko', 'advisories.sqlite'), '');
    const location = resolveAdvisoryDatabasePath(undefined, {
      env: { ARNIKO_ADVISORY_DB: '/env/advisories.sqlite' },
      home,
      root: snapshotRoot,
    });
    expect(location).toMatchObject({ path: '/env/advisories.sqlite', source: 'environment' });
  });

  it('prefers the database arniko deps update wrote over the bundled snapshot', async () => {
    const home = join(root, 'home-updated');
    await mkdir(join(home, '.arniko'), { recursive: true });
    const updated = join(home, '.arniko', 'advisories.sqlite');
    await writeFile(updated, '');
    const location = resolveAdvisoryDatabasePath(undefined, { env: {}, home, root: snapshotRoot });
    expect(location).toMatchObject({ path: updated, source: 'updated' });
  });

  it('unpacks the bundled snapshot into the cache directory when nothing else exists', async () => {
    const home = join(root, 'home-bundled');
    const location = resolveAdvisoryDatabasePath(undefined, { env: {}, home, root: snapshotRoot });
    const cache = join(home, '.arniko', BUNDLED_CACHE_FILE);
    expect(location).toMatchObject({ path: cache, source: 'bundled' });
    expect(existsSync(cache)).toBe(true);

    const opened = openAdvisoryDatabase(cache);
    expect(opened.kind).toBe('open');
    if (opened.kind !== 'open') return;
    try {
      expect(opened.db.sources).toHaveLength(7);
    } finally {
      opened.db.close();
    }

    const again = resolveAdvisoryDatabasePath(undefined, { env: {}, home, root: snapshotRoot });
    expect(again).toMatchObject({ path: cache, source: 'bundled' });
  });

  it('reports none with a reason when no database exists anywhere', () => {
    const home = join(root, 'home-none');
    const emptyRoot = join(root, 'empty-package');
    const location = resolveAdvisoryDatabasePath(undefined, { env: {}, home, root: emptyRoot });
    expect(location.path).toBeNull();
    expect(location.source).toBe('none');
    expect(location.detail).toContain('arniko deps update');
  });

  it('derives the default paths from the environment and the package root', () => {
    expect(defaultDatabasePath({ ARNIKO_ADVISORY_DB: '/env/advisories.sqlite' }, '/home/u')).toBe(
      '/env/advisories.sqlite',
    );
    expect(defaultDatabasePath({}, '/home/u')).toBe('/home/u/.arniko/advisories.sqlite');
    expect(bundledSnapshotPath('/pkg')).toBe('/pkg/data/advisories/arniko-advisories.sqlite.br');
  });
});
