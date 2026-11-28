/**
 * The cache: what makes a snapshot trustworthy later.
 *
 * A stored feed is only as good as its digest and its row count. These tests break
 * the file in every way a filesystem can — truncated, missing, rewritten, claimed
 * to be larger than it is, dated in the future — and assert that the cache reports
 * `malformed` rather than answering with a shorter feed.
 */

import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { readCatalog, stateOf, writeFeed, writeNvd } from '../../src/feeds/store.js';

const FIXTURES = join(import.meta.dirname, '..', 'fixtures', 'feeds');
const kevBytes = readFileSync(join(FIXTURES, 'kev.json'));
const epssBytes = readFileSync(join(FIXTURES, 'epss.csv.gz'));

const dirs: string[] = [];
function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), 'arniko-feeds-'));
  dirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function seed(dir: string, options: { readAt?: string } = {}): void {
  writeFeed('kev', kevBytes, { source: 'fixture:kev', publishedAt: '2026-11-23T14:00:00.000Z', rows: 3, readAt: options.readAt }, { dir });
  writeFeed('epss', epssBytes, { source: 'fixture:epss', publishedAt: '2026-11-23T00:00:00+0000', rows: 4, readAt: options.readAt }, { dir });
}

describe('a snapshot that was read', () => {
  it('is current, carries its rows and its read date, and answers from the parsed feed', () => {
    const dir = scratch();
    seed(dir);
    const catalog = readCatalog({ dir });
    expect(catalog.status.kev.state).toBe('current');
    expect(catalog.status.kev.read?.rows).toBe(3);
    expect(catalog.kev.get('CVE-2021-44228')?.knownRansomware).toBe(true);
    expect(catalog.epss.get('CVE-2019-0708')?.probability).toBe(0.91234);
  });

  it('ages into stale, and stays readable, because a stale measurement is still a measurement', () => {
    const dir = scratch();
    const longAgo = new Date(Date.now() - 100 * 3_600_000).toISOString();
    seed(dir, { readAt: longAgo });
    const catalog = readCatalog({ dir });
    expect(catalog.status.kev.state).toBe('stale');
    expect(catalog.status.kev.reason).toMatch(/older than the 48h freshness window/);
    expect(catalog.kev.size).toBe(3);
  });
});

describe('a snapshot that lies about itself', () => {
  it('reports malformed when the file no longer matches the digest recorded at read time', () => {
    const dir = scratch();
    seed(dir);
    writeFileSync(join(dir, 'kev.json'), JSON.stringify({ count: 1, vulnerabilities: [{ cveID: 'CVE-2021-44228' }] }));
    const catalog = readCatalog({ dir });
    expect(catalog.status.kev.state).toBe('malformed');
    expect(catalog.status.kev.reason).toMatch(/does not match the digest/);
    // And it does not fall back to reading the shorter file, which would answer
    // "the other two CVEs are not exploited".
    expect(catalog.kev.size).toBe(0);
  });

  it('reports malformed when the manifest claims more rows than the file carries', () => {
    const dir = scratch();
    seed(dir);
    const manifestPath = join(dir, 'manifest.json');
    const manifest = JSON.parse(readFileSync(manifestPath, 'utf8')) as { feeds: { kev: { rows: number } } };
    manifest.feeds.kev.rows = 4;
    writeFileSync(manifestPath, JSON.stringify(manifest));
    expect(readCatalog({ dir }).status.kev.reason).toMatch(/carries 3 entries, not the 4 recorded/);
  });

  it('reports malformed when the file the manifest names is not there', () => {
    const dir = scratch();
    seed(dir);
    rmSync(join(dir, 'epss.csv.gz'));
    const catalog = readCatalog({ dir });
    expect(catalog.status.epss.state).toBe('malformed');
    expect(catalog.status.epss.reason).toMatch(/which is not there/);
  });

  it('reports malformed for a snapshot dated in the future, which would never trip the staleness check', () => {
    const dir = scratch();
    seed(dir, { readAt: new Date(Date.now() + 86_400_000).toISOString() });
    expect(readCatalog({ dir }).status.kev.state).toBe('malformed');
  });

  it('reads a manifest that is not JSON as no cache at all', () => {
    const dir = scratch();
    seed(dir);
    writeFileSync(join(dir, 'manifest.json'), 'not json');
    expect(readCatalog({ dir }).status.kev.state).toBe('absent');
  });
});

describe('a cache directory that cannot be read', () => {
  it('is a state, not an exception out of the middle of scoring', () => {
    const dir = scratch();
    seed(dir);
    // Replace the cache directory with a file of the same name: every read inside
    // it now fails with ENOTDIR.
    rmSync(dir, { recursive: true, force: true });
    writeFileSync(dir, 'not a directory');
    // No manifest can be read at all, so nothing claims to be a snapshot: `absent`
    // is the honest answer, and the point of the test is that it is an answer and
    // not a thrown exception.
    const catalog = readCatalog({ dir });
    expect(catalog.status.kev.state).toBe('absent');
    expect(catalog.kev.size).toBe(0);
  });

  it('and a snapshot file that cannot be opened is malformed rather than skipped', () => {
    const dir = scratch();
    seed(dir);
    rmSync(join(dir, 'kev.json'));
    mkdirSync(join(dir, 'kev.json'));
    const catalog = readCatalog({ dir });
    expect(catalog.status.kev.state).toBe('malformed');
    expect(catalog.kev.size).toBe(0);
  });
});

describe('an install that never refreshed', () => {
  it('reports absent for every feed and still hands back an empty catalog', () => {
    const dir = join(scratch(), 'nothing-here');
    expect(existsSync(dir)).toBe(false);
    const catalog = readCatalog({ dir });
    expect(catalog.status.kev.state).toBe('absent');
    expect(catalog.status.epss.state).toBe('absent');
    expect(catalog.status.nvd.state).toBe('absent');
    expect(catalog.status.kev.reason).toMatch(/arniko feeds refresh/);
    expect(catalog.kev.size).toBe(0);
  });
});

describe('NVD, one response per CVE', () => {
  it('stores and reads the responses it was given', () => {
    const dir = scratch();
    const body = readFileSync(join(FIXTURES, 'nvd', 'CVE-2021-44228.json'));
    const read = writeNvd(new Map([['CVE-2021-44228', body]]), { source: 'fixture:nvd', rows: 1 }, { dir });
    expect(read.rows).toBe(1);
    const catalog = readCatalog({ dir });
    expect(catalog.status.nvd.state).toBe('current');
    expect(catalog.nvd.get('CVE-2021-44228')?.cvss?.score).toBe(10);
  });

  it('reports malformed when one response was altered', () => {
    const dir = scratch();
    const body = readFileSync(join(FIXTURES, 'nvd', 'CVE-2021-44228.json'));
    writeNvd(new Map([['CVE-2021-44228', body]]), { source: 'fixture:nvd', rows: 1 }, { dir });
    writeFileSync(join(dir, 'nvd', 'CVE-2021-44228.json'), JSON.stringify({ vulnerabilities: [] }));
    const catalog = readCatalog({ dir });
    expect(catalog.status.nvd.state).toBe('malformed');
    expect(catalog.nvd.size).toBe(0);
  });
});

describe('the freshness window', () => {
  it('is per feed, so an NVD record does not go stale on a KEV clock', () => {
    const now = Date.parse('2026-11-24T00:00:00.000Z');
    const entry = { feed: 'nvd' as const, source: 's', publishedAt: null, readAt: '2026-11-10T00:00:00.000Z', digest: 'sha256:' + '0'.repeat(64), rows: 1, etag: null, lastModified: null };
    expect(stateOf(entry, 'nvd', {}, now)).toBe('current');
    expect(stateOf({ ...entry, feed: 'kev' }, 'kev', {}, now)).toBe('stale');
  });
});
