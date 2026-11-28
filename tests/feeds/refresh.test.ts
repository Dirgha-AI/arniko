/**
 * Refreshing, offline and online.
 *
 * The offline path is not a stub: it runs the same parsers, digests, manifest and
 * staleness check the network path does, so a fixture run proves the pipeline and
 * a recorded fixture is what an air-gapped install ships.
 *
 * The online path is exercised through an injected `fetch`, which is the only way
 * to test the three answers that matter without a live CISA host: a body, a 304,
 * and a failure.
 */

import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { readCatalog } from '../../src/feeds/store.js';
import { EPSS_URL, KEV_URL, NVD_URL, refreshFeeds } from '../../src/feeds/refresh.js';

const FIXTURES = join(import.meta.dirname, '..', 'fixtures', 'feeds');
const kevBytes = readFileSync(join(FIXTURES, 'kev.json'));
const epssBytes = readFileSync(join(FIXTURES, 'epss.csv.gz'));
const nvdBody = readFileSync(join(FIXTURES, 'nvd', 'CVE-2021-44228.json'));

const dirs: string[] = [];
function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), 'arniko-refresh-'));
  dirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

/** A fetch that answers from a table and records what it was asked. */
function stubFetch(answers: Record<string, { status?: number; body?: Buffer | string; headers?: Record<string, string> }>) {
  const calls: Array<{ url: string; headers: Record<string, string> }> = [];
  const impl = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    calls.push({ url, headers: (init?.headers ?? {}) as Record<string, string> });
    const answer = answers[url];
    if (!answer) throw new Error(`no answer for ${url}`);
    const status = answer.status ?? 200;
    const body =
      answer.body === undefined ? null : typeof answer.body === 'string' ? answer.body : new Uint8Array(answer.body);
    return new Response(body, {
      status,
      headers: answer.headers ?? {},
    });
  }) as typeof fetch;
  return { impl, calls };
}

describe('offline, from recorded fixtures', () => {
  it('fills KEV, EPSS and the named CVEs from a fixture directory', async () => {
    const dir = scratch();
    const outcome = await refreshFeeds({ dir, fixturesDir: FIXTURES, cves: ['CVE-2021-44228'] });

    expect(outcome.failed).toBe(false);
    expect(outcome.feeds.kev.state).toBe('current');
    expect(outcome.feeds.epss.state).toBe('current');
    expect(outcome.feeds.kev.reason).toMatch(/fixture/);

    const catalog = readCatalog({ dir });
    expect(catalog.kev.size).toBe(3);
    expect(catalog.epss.size).toBe(4);
    expect(catalog.nvd.get('CVE-2021-44228')?.cvss?.score).toBe(10);
    // The read date is this run's, and the content date is the feed's own.
    expect(catalog.status.kev.read?.publishedAt).toBe('2026-11-23T14:00:00.000Z');
  });

  it('reports a CVE NVD does not hold as missing rather than as an error', async () => {
    const dir = scratch();
    const outcome = await refreshFeeds({ dir, fixturesDir: FIXTURES, cves: ['CVE-1999-0001'] });
    expect(outcome.nvdMissing).toEqual(['CVE-1999-0001']);
    expect(outcome.feeds.nvd.state).toBe('absent');
  });

  it('reports an absent fixture as unreachable, not as an empty feed', async () => {
    const dir = scratch();
    const outcome = await refreshFeeds({ dir, fixturesDir: join(FIXTURES, 'nope'), cves: [] });
    expect(outcome.feeds.kev.state).toBe('unreachable');
    expect(outcome.feeds.kev.reason).toMatch(/is not there/);
    expect(outcome.failed).toBe(true);
  });
});

describe('online, through an injected fetch', () => {
  it('stores a body and records the validators for the next read', async () => {
    const dir = scratch();
    const { impl, calls } = stubFetch({
      [KEV_URL]: { body: kevBytes, headers: { etag: '"abc"', 'last-modified': 'Mon, 23 Nov 2026 14:00:00 GMT' } },
      [EPSS_URL]: { body: epssBytes },
    });
    const outcome = await refreshFeeds({ dir, fetchImpl: impl });
    expect(outcome.failed).toBe(false);
    expect(calls.map((call) => call.url)).toEqual([KEV_URL, EPSS_URL]);
    const catalog = readCatalog({ dir });
    expect(catalog.status.kev.read?.etag).toBe('"abc"');
    expect(catalog.kev.size).toBe(3);
  });

  it('sends the previous validators, and a 304 keeps the snapshot without restamping its read date', async () => {
    const dir = scratch();
    const first = stubFetch({ [KEV_URL]: { body: kevBytes, headers: { etag: '"abc"' } }, [EPSS_URL]: { body: epssBytes } });
    await refreshFeeds({ dir, fetchImpl: first.impl });
    const readAtBefore = readCatalog({ dir }).status.kev.read?.readAt;

    const second = stubFetch({ [KEV_URL]: { status: 304 }, [EPSS_URL]: { status: 304 } });
    const outcome = await refreshFeeds({ dir, fetchImpl: second.impl });
    expect(second.calls[0]?.headers['if-none-match']).toBe('"abc"');
    expect(outcome.feeds.kev.reason).toMatch(/answered 304/);
    // The read date is when the bytes were last confirmed. Moving it forward on a
    // not-modified response would claim a freshness the server never gave.
    expect(readCatalog({ dir }).status.kev.read?.readAt).toBe(readAtBefore);
  });

  it('a failed request is unreachable, and leaves the previous snapshot in place', async () => {
    const dir = scratch();
    const good = stubFetch({ [KEV_URL]: { body: kevBytes }, [EPSS_URL]: { body: epssBytes } });
    await refreshFeeds({ dir, fetchImpl: good.impl });

    const bad = stubFetch({ [KEV_URL]: { status: 500 }, [EPSS_URL]: { body: epssBytes } });
    const outcome = await refreshFeeds({ dir, fetchImpl: bad.impl });
    expect(outcome.feeds.kev.state).toBe('unreachable');
    expect(outcome.feeds.kev.reason).toMatch(/HTTP 500/);
    expect(outcome.failed).toBe(true);

    const catalog = readCatalog({ dir });
    expect(catalog.status.kev.read?.rows).toBe(3);
    expect(catalog.kev.size).toBe(3);
  });

  it('a body that is not the feed is refused and never becomes the snapshot', async () => {
    const dir = scratch();
    const { impl } = stubFetch({
      [KEV_URL]: { body: '<html>scheduled maintenance</html>' },
      [EPSS_URL]: { body: Buffer.from('') },
    });
    const outcome = await refreshFeeds({ dir, fetchImpl: impl });
    expect(outcome.feeds.kev.state).toBe('malformed');
    expect(outcome.feeds.epss.state).toBe('malformed');
    expect(readCatalog({ dir }).status.kev.state).toBe('absent');
  });

  it('reads NVD one CVE at a time and files the ones it does not hold', async () => {
    const dir = scratch();
    const { impl, calls } = stubFetch({
      [KEV_URL]: { body: kevBytes },
      [EPSS_URL]: { body: epssBytes },
      [`${NVD_URL}?cveId=CVE-2021-44228`]: { body: nvdBody },
      [`${NVD_URL}?cveId=CVE-1999-0001`]: { body: JSON.stringify({ totalResults: 0, vulnerabilities: [] }) },
    });
    const outcome = await refreshFeeds({ dir, fetchImpl: impl, cves: ['CVE-2021-44228', 'CVE-1999-0001'], nvdSpacingMs: 0 });
    expect(calls.filter((call) => call.url.startsWith(NVD_URL))).toHaveLength(2);
    expect(outcome.nvdMissing).toEqual(['CVE-1999-0001']);
    expect(outcome.feeds.nvd.state).toBe('current');
    expect(readCatalog({ dir }).nvd.get('CVE-2021-44228')?.cvss?.score).toBe(10);
  });

  it('sends NVD an api key when one is supplied, and never puts it in the status', async () => {
    const dir = scratch();
    const { impl, calls } = stubFetch({ [`${NVD_URL}?cveId=CVE-2021-44228`]: { body: nvdBody } });
    const outcome = await refreshFeeds({ dir, fetchImpl: impl, cves: ['CVE-2021-44228'], nvdApiKey: 'secret-key-value' });
    const nvdCall = calls.find((call) => call.url.startsWith(NVD_URL));
    expect(nvdCall?.headers['apiKey']).toBe('secret-key-value');
    expect(JSON.stringify(outcome)).not.toContain('secret-key-value');
  });
});
