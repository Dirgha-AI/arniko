/**
 * Building, refusing, and dating the advisory database.
 *
 * The assertions that matter are the refusals: a database built by another schema
 * version, a file that is not a database, and an ecosystem the build never
 * covered. Each must produce a named reason, because the alternative — reading
 * them as an empty result — is a clean repository that was never checked.
 */

import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { buildAdvisoryDatabase } from '../../src/dependencies/database/build.js';
import { openAdvisoryDatabase } from '../../src/dependencies/database/open.js';
import { updateAdvisoryDatabase, crc32c, UpdateError } from '../../src/dependencies/database/update.js';
import { DEPENDENCY_DB_SCHEMA_VERSION } from '../../src/dependencies/database/schema.js';
import { ECOSYSTEMS } from '../../src/dependencies/ecosystems.js';
import { parseOsvRecord } from '../../src/dependencies/database/osv-record.js';
import { pinReadDate } from './helpers.js';

const fixtures = fileURLToPath(new URL('../fixtures/dependencies/osv', import.meta.url));

function sourcesFor(root: string): Record<string, string> {
  return Object.fromEntries(ECOSYSTEMS.map((ecosystem) => [ecosystem, join(root, ecosystem)]));
}

describe('building from the advisory fixtures', () => {
  let root: string;
  let database: string;

  beforeAll(async () => {
    root = await mkdtemp(join(tmpdir(), 'arniko-deps-db-'));
    database = join(root, 'advisories.sqlite');
    await updateAdvisoryDatabase({
      output: database,
      fromPaths: sourcesFor(fixtures),
    });
    pinReadDate(database, '2026-11-20T00:00:00.000Z');
  });

  afterAll(async () => {
    await rm(root, { recursive: true, force: true });
  });

  it('records one source row per feed, with its licence and read date', () => {
    const outcome = openAdvisoryDatabase(database);
    expect(outcome.kind).toBe('open');
    if (outcome.kind !== 'open') return;
    try {
      expect(outcome.db.sources.map((source) => source.ecosystem).sort()).toEqual([...ECOSYSTEMS].sort());
      for (const source of outcome.db.sources) {
        expect(source.readAt).toBe('2026-11-20T00:00:00.000Z');
        expect(source.licence).toBeTruthy();
        expect(source.attribution).toMatch(/https:\/\//);
        expect(source.records).toBeGreaterThan(0);
        expect(source.rejected).toBe(0);
      }
      expect(outcome.db.schemaVersion).toBe(DEPENDENCY_DB_SCHEMA_VERSION);
      // `builtAt` is what the build saw; the pinned read date is on the sources.
      expect(Number.isNaN(Date.parse(outcome.db.builtAt ?? ''))).toBe(false);
    } finally {
      outcome.db.close();
    }
  });

  it('normalises names at build time so a lookup is one index hit', () => {
    const outcome = openAdvisoryDatabase(database);
    if (outcome.kind !== 'open') throw new Error('expected an open database');
    try {
      // PyPI names are stored with `-` separators regardless of how the feed spells them.
      const rows = outcome.db.affectedFor('PyPI', 'requests');
      expect(rows.length).toBeGreaterThan(0);
      expect(rows[0]?.advisoryId).toMatch(/^(GHSA|PYSEC)-/);
    } finally {
      outcome.db.close();
    }
  });

  it('inherits severity from an alias record when the feed states none', () => {
    const outcome = openAdvisoryDatabase(database);
    if (outcome.kind !== 'open') throw new Error('expected an open database');
    try {
      // PYSEC records carry no severity; their GHSA aliases do.
      const rows = outcome.db.affectedFor('PyPI', 'pyyaml');
      const pysec = rows.filter((row) => row.advisoryId.startsWith('PYSEC-'));
      expect(pysec.length).toBeGreaterThan(0);
      for (const row of pysec) {
        expect(row.severitySource).toBe('alias');
        expect(row.severity).not.toBe('info');
        expect(row.severityBasis).toMatch(/^GHSA-/);
      }
    } finally {
      outcome.db.close();
    }
  });

  it('writes the version and build instant into the file itself', () => {
    // Read them back the way a scanner does, rather than trusting the file's
    // size: a database whose meta rows were never written is not a database.
    const outcome = openAdvisoryDatabase(database);
    expect(outcome.kind).toBe('open');
    if (outcome.kind !== 'open') return;
    try {
      expect(outcome.db.schemaVersion).toBe(DEPENDENCY_DB_SCHEMA_VERSION);
      // `builtAt` is what the build saw; the pinned read date is on the sources.
      expect(Number.isNaN(Date.parse(outcome.db.builtAt ?? ''))).toBe(false);
      for (const source of outcome.db.sources) {
        expect(source.advisories).toBeGreaterThan(0);
        expect(source.readAtSource).toBe('archive_mtime');
      }
    } finally {
      outcome.db.close();
    }
  });
});

describe('informational advisories', () => {
  const supported = new Set(['crates.io'] as const);

  it('does not ingest a RustSec unmaintained or notice record', () => {
    const record = {
      id: 'RUSTSEC-2026-9999',
      summary: 'demo-crate is unmaintained',
      affected: [
        {
          package: { ecosystem: 'crates.io', name: 'demo-crate' },
          ranges: [{ type: 'SEMVER', events: [{ introduced: '0.0.0-0' }] }],
          database_specific: { informational: 'unmaintained' },
        },
      ],
    };
    const parsed = parseOsvRecord(record, supported as unknown as Set<'crates.io'>);
    expect(parsed.kind).toBe('rejected');
    if (parsed.kind === 'rejected') expect(parsed.reason).toContain('informational notices skipped');

    const notice = parseOsvRecord(
      { ...record, id: 'RUSTSEC-2026-9998', affected: [{ ...record.affected[0], database_specific: { informational: 'notice' } }] },
      supported as unknown as Set<'crates.io'>,
    );
    expect(notice.kind).toBe('rejected');
  });

  it('keeps an unsound advisory, which is a real soundness bug', () => {
    const parsed = parseOsvRecord(
      {
        id: 'RUSTSEC-2026-9997',
        summary: 'demo-crate has a soundness bug',
        affected: [
          {
            package: { ecosystem: 'crates.io', name: 'demo-crate' },
            ranges: [{ type: 'SEMVER', events: [{ introduced: '0.0.0-0' }, { fixed: '1.0.1' }] }],
            database_specific: { informational: 'unsound' },
          },
        ],
      },
      supported as unknown as Set<'crates.io'>,
    );
    expect(parsed.kind).toBe('advisory');
  });
});

describe('refusals', () => {
  let root: string;

  beforeAll(async () => {
    root = await mkdtemp(join(tmpdir(), 'arniko-deps-refuse-'));
  });

  afterAll(async () => {
    await rm(root, { recursive: true, force: true });
  });

  it('says the database is missing when the path does not exist', () => {
    const outcome = openAdvisoryDatabase(join(root, 'nope.sqlite'));
    expect(outcome).toMatchObject({ kind: 'unavailable', reason: 'missing' });
  });

  it('says so when no path was given at all', () => {
    expect(openAdvisoryDatabase(null)).toMatchObject({ kind: 'unavailable', reason: 'missing' });
  });

  it('refuses a database built by another schema version', async () => {
    const path = join(root, 'old-schema.sqlite');
    await updateAdvisoryDatabase({ output: path, fromPaths: { npm: join(fixtures, 'npm') } });

    // `node:sqlite` through `createRequire`: Vite rewrites a plain `node:` import
    // against a builtin list that predates the module.
    const { DatabaseSync } = createRequire(import.meta.url)('node:sqlite') as {
      DatabaseSync: new (path: string) => { prepare(sql: string): { run(...args: unknown[]): unknown }; close(): void };
    };
    const handle = new DatabaseSync(path);
    handle.prepare('UPDATE meta SET value = ? WHERE key = ?').run(String(DEPENDENCY_DB_SCHEMA_VERSION + 1), 'schema_version');
    handle.close();

    const outcome = openAdvisoryDatabase(path);
    expect(outcome).toMatchObject({ kind: 'unavailable', reason: 'schema_mismatch' });
    if (outcome.kind === 'unavailable') expect(outcome.detail).toContain('rebuild it');
  });

  it('refuses a file that is not a database', async () => {
    const path = join(root, 'garbage.sqlite');
    await writeFile(path, 'this is not sqlite');
    const outcome = openAdvisoryDatabase(path);
    expect(outcome.kind).toBe('unavailable');
    if (outcome.kind === 'unavailable') expect(outcome.reason).toBe('unreadable');
  });

  it('refuses an ecosystem the update step was told to exclude', async () => {
    await expect(
      updateAdvisoryDatabase({ output: join(root, 'x.sqlite'), ecosystems: ['Wolfi' as never] }),
    ).rejects.toThrow(UpdateError);
    await expect(
      updateAdvisoryDatabase({ output: join(root, 'x.sqlite'), ecosystems: ['Wolfi' as never] }),
    ).rejects.toThrow(/excluded/);
  });

  it('refuses to fetch when told to stay offline', async () => {
    await expect(
      updateAdvisoryDatabase({ output: join(root, 'offline.sqlite'), ecosystems: ['npm'], offline: true }),
    ).rejects.toThrow(/stay offline/);
  });

  it('leaves the previous database usable when a build fails part way through', async () => {
    const path = join(root, 'kept.sqlite');
    await updateAdvisoryDatabase({ output: path, fromPaths: { npm: join(fixtures, 'npm') } });
    const before = await readFile(path);

    // A corrupt archive fails inside the build, after the temporary file exists
    // and before the rename — the window the temp-then-rename path protects.
    await writeFile(join(root, 'corrupt.zip'), 'PK not really an archive');
    await expect(
      updateAdvisoryDatabase({ output: path, fromPaths: { npm: join(root, 'corrupt.zip') } }),
    ).rejects.toThrow(/zip|central directory|end-of-central/i);

    expect(await readFile(path)).toEqual(before);
    const outcome = openAdvisoryDatabase(path);
    expect(outcome.kind).toBe('open');
    if (outcome.kind === 'open') outcome.db.close();

    const leftovers = await readdir(root);
    expect(leftovers.filter((entry) => entry.includes('.partial-'))).toEqual([]);
  });

  it('refuses a build where a feed contributed no advisories', async () => {
    const path = join(root, 'empty.sqlite');
    const empty = join(root, 'empty-source');
    await mkdir(empty, { recursive: true });
    await writeFile(join(empty, 'not-an-advisory.txt'), 'nothing to see');

    await expect(
      updateAdvisoryDatabase({ output: path, fromPaths: { npm: empty } }),
    ).rejects.toThrow(/0 advisories/);
  });

  it('dates a local build from the archive, not from the clock', async () => {
    const path = join(root, 'dated.sqlite');
    const summary = await updateAdvisoryDatabase({
      output: path,
      fromPaths: { npm: join(fixtures, 'npm') },
      now: new Date('2030-01-01T00:00:00.000Z'),
    });
    // The fixture files are older than the build instant, so the recorded read
    // date is theirs: an operator copying in an old mirror cannot get a fresh
    // database out of it.
    expect(summary.ecosystems[0]?.readAt.startsWith('2030-')).toBe(false);

    const outcome = openAdvisoryDatabase(path);
    if (outcome.kind !== 'open') throw new Error('expected an open database');
    try {
      const assessment = outcome.db.assess('npm', new Date('2030-01-01T00:00:00.000Z'), 30);
      expect(assessment.state).toBe('stale');
    } finally {
      outcome.db.close();
    }
  });
});

describe('the update step', () => {
  it('verifies the published crc32c checksum and rejects a corrupt archive', async () => {
    const root = await mkdtemp(join(tmpdir(), 'arniko-deps-crc-'));
    try {
      const body = Buffer.from('archive bytes');
      const published = crc32c(body).toString(16).padStart(8, '0');
      const wrong = crc32c(Buffer.from('other bytes')).toString(16).padStart(8, '0');

      const fetchImpl = (async () =>
        new Response(body, {
          status: 200,
          headers: {
            'x-goog-hash': `crc32c=${Buffer.from(wrong, 'hex').toString('base64')}`,
            'content-length': String(body.length),
          },
        })) as unknown as typeof fetch;

      await expect(
        updateAdvisoryDatabase({
          output: join(root, 'a.sqlite'),
          ecosystems: ['npm'],
          baseUrl: 'https://mirror.example/advisories',
          fetchImpl,
        }),
      ).rejects.toThrow(/crc32c check/);

      // The same bytes with the honest checksum get as far as the archive reader.
      const honestFetch = (async () =>
        new Response(body, {
          status: 200,
          headers: {
            'x-goog-hash': `crc32c=${Buffer.from(published, 'hex').toString('base64')}`,
            'content-length': String(body.length),
          },
        })) as unknown as typeof fetch;

      await expect(
        updateAdvisoryDatabase({
          output: join(root, 'b.sqlite'),
          ecosystems: ['npm'],
          baseUrl: 'https://mirror.example/advisories',
          fetchImpl: honestFetch,
        }),
      ).rejects.toThrow(/zip/);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('computes crc32c to the published check value', () => {
    expect(crc32c(Buffer.from('123456789')).toString(16)).toBe('e3069283');
  });

  it('records where its read date came from, and how many advisories each feed gave', async () => {
    const root = await mkdtemp(join(tmpdir(), 'arniko-deps-read-'));
    try {
      const summary = await updateAdvisoryDatabase({
        output: join(root, 'x.sqlite'),
        fromPaths: { npm: join(fixtures, 'npm') },
      });
      // A local input is dated by the archive's own mtime, never by the clock,
      // so an old mirror cannot build itself a fresh database.
      expect(Number.isNaN(Date.parse(summary.ecosystems[0]?.readAt ?? ''))).toBe(false);
      expect(summary.ecosystems[0]?.digest).toBeNull();
      expect(summary.ecosystems[0]?.advisories).toBeGreaterThan(0);

      const outcome = openAdvisoryDatabase(join(root, 'x.sqlite'));
      if (outcome.kind !== 'open') throw new Error('expected an open database');
      try {
        expect(outcome.db.sources[0]?.readAtSource).toBe('archive_mtime');
        expect(outcome.db.sources[0]?.advisories).toBe(summary.ecosystems[0]?.advisories);
      } finally {
        outcome.db.close();
      }
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('builds without a database handle leaking when a record is unreadable', async () => {
    const root = await mkdtemp(join(tmpdir(), 'arniko-deps-bad-'));
    try {
      await writeFile(join(root, 'broken.json'), '{not json');
      const built = await buildAdvisoryDatabase({
        output: join(root, 'b.sqlite'),
        sources: [
          {
            ecosystem: 'npm',
            url: root,
            readAt: '2026-11-01T00:00:00.000Z',
            digest: null,
            records: (async function* () {
              yield {
                name: 'good.json',
                data: await readFile(join(fixtures, 'npm', 'GHSA-vh95-rmgr-6w4m.json')),
              };
              yield { name: 'broken.json', data: Buffer.from('{not json') };
            })(),
          },
        ],
      });
      expect(built.sources[0]?.rejected).toBe(1);
      expect(built.sources[0]?.samples[0]).toContain('not valid JSON');
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});
