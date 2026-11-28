/**
 * Fetching the feeds.
 *
 * This is the only module in Arniko that goes to the internet for threat
 * intelligence, and it exists to be run by a person or a cron job rather than by
 * a scan. Three rules hold it together:
 *
 * 1. **Honest caching.** A refresh sends the validator the previous read
 *    recorded. A `304` keeps the snapshot and says so; it does not restamp the
 *    read date, because the read date is when the bytes were last confirmed, and
 *    moving it forward on a not-modified response would claim a freshness the
 *    server never gave.
 * 2. **A read date on everything.** Every stored feed carries the moment this
 *    install read it and, where the feed states one, the date of its contents.
 * 3. **Failure is a state, not an exception.** A feed that cannot be reached is
 *    recorded `unreachable` with the reason and leaves any previous snapshot in
 *    place, so a machine that loses its network keeps scoring from the snapshot
 *    it has instead of degrading to a guess.
 */

import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { parseEpss, parseKev } from './parse.js';
import { DEFAULT_CACHE_DIR, nowIso, readManifest, readCatalog, writeFeed, writeNvd } from './store.js';
import type { FeedId, FeedStatus } from './types.js';

export const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';

/**
 * The current EPSS file. FIRST publishes one file per day plus this alias, which
 * points at the newest. The alias is what a daily refresh wants; the dated name
 * is what an audit cites, and the file's own `score_date` header is what gets
 * recorded.
 */
export const EPSS_URL = 'https://epss.cyentia.com/epss_scores-current.csv.gz';

export const NVD_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0';

/** The path a fixture directory uses for each feed. */
const FIXTURE_FILES: Record<'kev' | 'epss', string> = { kev: 'kev.json', epss: 'epss.csv.gz' };

export interface RefreshOptions {
  /** Cache directory. Defaults to `.arniko/feeds`. */
  dir?: string;
  /** CVEs to pull from NVD. NVD is a per-CVE lookup, so an empty list means KEV and EPSS only. */
  cves?: string[];
  /**
   * Read the bodies from this directory instead of the network. The parsers, the
   * digests, the manifest and the staleness check are the same ones the online
   * path uses, so an offline run is a test of the real pipeline rather than of a
   * stub.
   */
  fixturesDir?: string;
  timeoutMs?: number;
  /** Injected for tests; defaults to the global `fetch`. */
  fetchImpl?: typeof fetch;
  /** NVD allows 5 requests per rolling 30 s without a key. */
  nvdSpacingMs?: number;
  /** NVD API key, when the caller has one. Never logged and never stored. */
  nvdApiKey?: string;
  /** Freshness windows, when a caller needs different ones than the defaults. */
  staleAfterHours?: Partial<Record<FeedId, number>>;
  now?: number;
}

export interface RefreshOutcome {
  cacheDir: string;
  /** The state of each feed after the attempt. */
  feeds: Record<FeedId, FeedStatus>;
  /** True when at least one requested feed did not end up current. */
  failed: boolean;
  /** Per-CVE NVD misses, which are a fact about the CVE rather than a failure. */
  nvdMissing: string[];
}

type FetchResult =
  | { ok: true; body: Buffer; etag: string | null; lastModified: string | null; notModified: boolean }
  | { ok: false; reason: string };

async function get(
  url: string,
  options: { timeoutMs: number; fetchImpl: typeof fetch; validators?: { etag: string | null; lastModified: string | null }; headers?: Record<string, string> }
): Promise<FetchResult> {
  const headers: Record<string, string> = { accept: '*/*', ...options.headers };
  if (options.validators?.etag) headers['if-none-match'] = options.validators.etag;
  if (options.validators?.lastModified) headers['if-modified-since'] = options.validators.lastModified;

  try {
    const response = await options.fetchImpl(url, {
      headers,
      signal: AbortSignal.timeout(options.timeoutMs),
      redirect: 'follow',
    });
    if (response.status === 304) {
      return { ok: true, body: Buffer.alloc(0), etag: null, lastModified: null, notModified: true };
    }
    if (!response.ok) {
      return { ok: false, reason: `${url} answered HTTP ${response.status}` };
    }
    return {
      ok: true,
      body: Buffer.from(await response.arrayBuffer()),
      etag: response.headers.get('etag'),
      lastModified: response.headers.get('last-modified'),
      notModified: false,
    };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return { ok: false, reason: `${url} could not be read: ${message}` };
  }
}

function failure(feed: FeedId, reason: string, read: FeedStatus['read']): FeedStatus {
  return { id: feed, state: 'unreachable', reason, read };
}

function malformed(feed: FeedId, error: unknown, read: FeedStatus['read'] = null): FeedStatus {
  const reason = error instanceof Error ? error.message : String(error);
  return { id: feed, state: 'malformed', reason: `the body was refused: ${reason}`, read };
}

/**
 * Refreshes KEV and EPSS, and the named CVEs from NVD.
 *
 * A failure of one feed does not abandon the others: KEV and EPSS come from two
 * unrelated hosts and a network that can reach one may not reach the other, so
 * each is attempted and reported separately.
 */
export async function refreshFeeds(options: RefreshOptions = {}): Promise<RefreshOutcome> {
  const dir = options.dir ?? DEFAULT_CACHE_DIR;
  const now = options.now ?? Date.now();
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const timeoutMs = options.timeoutMs ?? 30_000;
  const spacing = options.nvdSpacingMs ?? (options.cves?.length ? 6_000 : 0);
  const previous = readManifest(dir).feeds;
  const statuses: Partial<Record<FeedId, FeedStatus>> = {};

  for (const feed of ['kev', 'epss'] as const) {
    const fixture = options.fixturesDir ? join(options.fixturesDir, FIXTURE_FILES[feed]) : null;
    if (fixture) {
      if (!existsSync(fixture)) {
        statuses[feed] = failure(feed, `fixture ${fixture} is not there`, null);
        continue;
      }
      try {
        statuses[feed] = storeFixture(feed, readFileSync(fixture), fixture, options, now);
      } catch (error) {
        // A body that does not parse is refused before it is stored: a snapshot
        // that reads as "nothing is exploited" is worse than no snapshot.
        statuses[feed] = malformed(feed, error);
      }
      continue;
    }

    const url = feed === 'kev' ? KEV_URL : EPSS_URL;
    const result = await get(url, {
      timeoutMs,
      fetchImpl,
      validators: { etag: previous[feed]?.etag ?? null, lastModified: previous[feed]?.lastModified ?? null },
    });
    if (!result.ok) {
      statuses[feed] = failure(feed, result.reason, previous[feed] ? statusOfFromEntry(previous, feed) : null);
      continue;
    }
    if (result.notModified) {
      const kept = readCatalog({ dir }, now).status[feed];
      statuses[feed] = { ...kept, reason: `${kept.reason}; the server answered 304, so this snapshot was kept` };
      continue;
    }
    try {
      statuses[feed] = storeFetched(feed, result.body, url, result.etag, result.lastModified, options, now);
    } catch (error) {
      statuses[feed] = malformed(feed, error, previous[feed] ? statusOfFromEntry(previous, feed) : null);
    }
  }

  const cves = [...new Set((options.cves ?? []).map((cve) => cve.trim().toUpperCase()))].filter(Boolean);
  const nvdMissing: string[] = [];
  if (cves.length === 0) {
    const catalog = readCatalog({ dir }, now);
    statuses.nvd = catalog.status.nvd;
  } else if (options.fixturesDir) {
    statuses.nvd = storeNvdFixture(cves, options.fixturesDir, options, now, nvdMissing);
  } else {
    statuses.nvd = await fetchNvd(cves, { ...options, dir, timeoutMs, fetchImpl, spacing }, now, nvdMissing);
  }

  const feeds = {
    kev: statuses.kev as FeedStatus,
    epss: statuses.epss as FeedStatus,
    nvd: statuses.nvd as FeedStatus,
  };
  const failed =
    feeds.kev.state !== 'current' || feeds.epss.state !== 'current' || feeds.nvd.state === 'unreachable' || feeds.nvd.state === 'malformed';

  return { cacheDir: dir, feeds, failed, nvdMissing };
}

function statusOfFromEntry(previous: ReturnType<typeof readManifest>['feeds'], feed: FeedId): FeedStatus['read'] {
  const entry = previous[feed];
  if (!entry) return null;
  return {
    feed: entry.feed,
    source: entry.source,
    publishedAt: entry.publishedAt,
    readAt: entry.readAt,
    digest: entry.digest,
    rows: entry.rows,
    etag: entry.etag,
    lastModified: entry.lastModified,
  };
}

function storeFetched(
  feed: 'kev' | 'epss',
  body: Buffer,
  source: string,
  etag: string | null,
  lastModified: string | null,
  options: RefreshOptions,
  now: number
): FeedStatus {
  // The body is parsed before it is stored: a feed that answers with a login page
  // must not become the snapshot, because the next scan would then report the
  // whole world as not exploited.
  const parsed = feed === 'kev' ? parseKev(body.toString('utf8')) : parseEpss(body);
  const read = writeFeed(
    feed,
    body,
    { source, publishedAt: parsed.publishedAt, rows: parsed.entries.size, etag, lastModified, readAt: nowIso(now) },
    { dir: options.dir, staleAfterHours: options.staleAfterHours }
  );
  return {
    id: feed,
    state: 'current',
    reason: `${feed} read ${read.readAt.slice(0, 10)} from ${source} (${read.rows} rows)`,
    read,
  };
}

function storeFixture(
  feed: 'kev' | 'epss',
  body: Buffer,
  fixture: string,
  options: RefreshOptions,
  now: number
): FeedStatus {
  const parsed = feed === 'kev' ? parseKev(body.toString('utf8')) : parseEpss(body);
  const read = writeFeed(
    feed,
    body,
    { source: `fixture:${fixture}`, publishedAt: parsed.publishedAt, rows: parsed.entries.size, readAt: nowIso(now) },
    { dir: options.dir, staleAfterHours: options.staleAfterHours }
  );
  return {
    id: feed,
    state: 'current',
    reason: `${feed} read from fixture ${fixture} (${read.rows} rows)`,
    read,
  };
}

function storeNvdFixture(
  cves: string[],
  fixturesDir: string,
  options: RefreshOptions,
  now: number,
  missing: string[]
): FeedStatus {
  const bodies = new Map<string, Buffer>();
  for (const cve of cves) {
    const path = join(fixturesDir, 'nvd', `${cve}.json`);
    if (!existsSync(path)) {
      missing.push(cve);
      continue;
    }
    bodies.set(cve, readFileSync(path));
  }
  if (bodies.size === 0) {
    return {
      id: 'nvd',
      state: 'absent',
      reason: `no fixture responses for ${cves.join(', ')} under ${join(fixturesDir, 'nvd')}`,
      read: null,
    };
  }
  const read = writeNvd(bodies, { source: `fixture:${join(fixturesDir, 'nvd')}`, rows: bodies.size, readAt: nowIso(now) }, { dir: options.dir });
  return {
    id: 'nvd',
    state: 'current',
    reason: `nvd read from fixture ${join(fixturesDir, 'nvd')} (${read.rows} CVEs)`,
    read,
  };
}

async function fetchNvd(
  cves: string[],
  options: RefreshOptions & { dir: string; timeoutMs: number; fetchImpl: typeof fetch; spacing: number },
  now: number,
  missing: string[]
): Promise<FeedStatus> {
  const bodies = new Map<string, Buffer>();
  const failures: string[] = [];
  for (const [index, cve] of cves.entries()) {
    if (index > 0 && options.spacing > 0) await new Promise((resolve) => setTimeout(resolve, options.spacing));
    const url = `${NVD_URL}?cveId=${encodeURIComponent(cve)}`;
    const result = await get(url, {
      timeoutMs: options.timeoutMs,
      fetchImpl: options.fetchImpl,
      headers: options.nvdApiKey ? { apiKey: options.nvdApiKey } : {},
    });
    if (!result.ok) {
      failures.push(result.reason);
      continue;
    }
    let total = 0;
    try {
      total = Number((JSON.parse(result.body.toString('utf8')) as { totalResults?: number }).totalResults ?? 0);
    } catch {
      failures.push(`${url} answered with a body that is not JSON`);
      continue;
    }
    if (total === 0) {
      missing.push(cve);
      continue;
    }
    bodies.set(cve, result.body);
  }

  if (bodies.size === 0) {
    return {
      id: 'nvd',
      state: failures.length > 0 ? 'unreachable' : 'absent',
      reason:
        failures.length > 0
          ? `nvd could not be read for ${cves.length} CVEs: ${failures[0] ?? 'unknown'}`
          : `nvd holds no record for ${cves.join(', ')}`,
      read: null,
    };
  }
  const read = writeNvd(bodies, { source: NVD_URL, rows: bodies.size, readAt: nowIso(now) }, { dir: options.dir });
  return {
    id: 'nvd',
    state: 'current',
    reason:
      failures.length > 0
        ? `nvd read for ${read.rows} of ${cves.length} CVEs; ${failures.length} request(s) failed`
        : `nvd read ${read.readAt.slice(0, 10)} from ${NVD_URL} (${read.rows} CVEs)`,
    read,
  };
}
