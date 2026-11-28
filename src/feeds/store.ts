/**
 * The local feed cache.
 *
 * A scan reads this cache and never the network; `arniko feeds refresh` fills it.
 * That split is not a performance choice: a build that reaches the internet to
 * score a finding is a build that scores differently depending on where it runs
 * and what the wifi did, and the risk number is the one number a customer is
 * entitled to compare across runs.
 *
 * Every stored file carries the `sha256:` of the exact bytes and the row count
 * the parser accepted, so a half-written or truncated file is detected instead of
 * being read as a shorter feed. The snapshot is local to the install and stays
 * out of the repository: EPSS says it is free to read and names no licence that
 * lets us redistribute it, so committing or serving it is not ours to do.
 */

import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { parseEpss, parseKev, parseNvd } from './parse.js';
import {
  FeedFormatError,
  type EpssEntry,
  type FeedCatalog,
  type FeedId,
  type FeedRead,
  type FeedState,
  type FeedStatus,
  type KevEntry,
  type NvdEntry,
} from './types.js';

export const DEFAULT_CACHE_DIR = '.arniko/feeds';

const MANIFEST_VERSION = 1;

/**
 * How old a snapshot may be before a scan says so.
 *
 * KEV changes continuously and EPSS is published daily, so two days is already
 * generous for either. NVD records change when a CVE does, which can be years, so
 * a month is not stale for the fields the risk model reads.
 */
export const DEFAULT_STALE_HOURS: Record<FeedId, number> = { kev: 48, epss: 48, nvd: 720 };

interface ManifestFile {
  feed: FeedId;
  source: string;
  publishedAt: string | null;
  readAt: string;
  digest: string;
  rows: number;
  etag: string | null;
  lastModified: string | null;
  /** Per-file digests, used by NVD where one refresh writes one response per CVE. */
  parts?: Record<string, string>;
}

interface Manifest {
  version: number;
  feeds: Partial<Record<FeedId, ManifestFile>>;
}

export interface StoreOptions {
  /** Cache directory. Relative paths resolve against the process working directory. */
  dir?: string;
  staleAfterHours?: Partial<Record<FeedId, number>>;
}

export function digestOf(bytes: Buffer | string): string {
  return `sha256:${createHash('sha256').update(bytes).digest('hex')}`;
}

export function nowIso(now: number = Date.now()): string {
  return new Date(now).toISOString();
}

function staleHours(feed: FeedId, options: StoreOptions): number {
  return options.staleAfterHours?.[feed] ?? DEFAULT_STALE_HOURS[feed];
}

function manifestPath(dir: string): string {
  return join(dir, 'manifest.json');
}

export function readManifest(dir: string): Manifest {
  const path = manifestPath(dir);
  if (!existsSync(path)) return { version: MANIFEST_VERSION, feeds: {} };
  try {
    const parsed = JSON.parse(readFileSync(path, 'utf8')) as Manifest;
    if (typeof parsed !== 'object' || parsed === null || parsed.version !== MANIFEST_VERSION) {
      return { version: MANIFEST_VERSION, feeds: {} };
    }
    return { version: MANIFEST_VERSION, feeds: parsed.feeds ?? {} };
  } catch {
    return { version: MANIFEST_VERSION, feeds: {} };
  }
}

function writeManifest(dir: string, manifest: Manifest): void {
  mkdirSync(dir, { recursive: true });
  const target = manifestPath(dir);
  const temporary = `${target}.partial`;
  writeFileSync(temporary, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
  renameSync(temporary, target);
}

/** Writes a feed body and records it, replacing the previous snapshot atomically. */
export function writeFeed(
  feed: Exclude<FeedId, 'nvd'>,
  body: Buffer,
  meta: { source: string; publishedAt: string | null; rows: number; etag?: string | null; lastModified?: string | null; readAt?: string },
  options: StoreOptions = {}
): FeedRead {
  const dir = options.dir ?? DEFAULT_CACHE_DIR;
  mkdirSync(dir, { recursive: true });
  const name = feed === 'kev' ? 'kev.json' : 'epss.csv.gz';
  const target = join(dir, name);
  const temporary = `${target}.partial`;
  writeFileSync(temporary, body);
  renameSync(temporary, target);

  const read: FeedRead = {
    feed,
    source: meta.source,
    publishedAt: meta.publishedAt,
    readAt: meta.readAt ?? nowIso(),
    digest: digestOf(body),
    rows: meta.rows,
    etag: meta.etag ?? null,
    lastModified: meta.lastModified ?? null,
  };
  const manifest = readManifest(dir);
  manifest.feeds[feed] = { ...read };
  writeManifest(dir, manifest);
  return read;
}

/** Writes the NVD responses, one verbatim file per CVE. */
export function writeNvd(
  bodies: Map<string, Buffer>,
  meta: { source: string; rows: number; readAt?: string },
  options: StoreOptions = {}
): FeedRead {
  const dir = join(options.dir ?? DEFAULT_CACHE_DIR, 'nvd');
  mkdirSync(dir, { recursive: true });
  const parts: Record<string, string> = {};
  for (const [cve, body] of bodies) {
    const target = join(dir, `${cve}.json`);
    const temporary = `${target}.partial`;
    writeFileSync(temporary, body);
    renameSync(temporary, target);
    parts[cve] = digestOf(body);
  }

  const read: FeedRead & { parts: Record<string, string> } = {
    feed: 'nvd',
    source: meta.source,
    publishedAt: null,
    readAt: meta.readAt ?? nowIso(),
    // The whole-snapshot digest covers the per-file digests in a fixed order, so
    // it changes when any one response does and does not depend on filesystem
    // enumeration order.
    digest: digestOf(
      Buffer.from(
        Object.keys(parts)
          .sort()
          .map((cve) => `${cve}:${parts[cve]}`)
          .join('\n'),
        'utf8'
      )
    ),
    rows: meta.rows,
    etag: null,
    lastModified: null,
    parts,
  };
  const manifest = readManifest(options.dir ?? DEFAULT_CACHE_DIR);
  manifest.feeds.nvd = { ...read };
  writeManifest(options.dir ?? DEFAULT_CACHE_DIR, manifest);
  return read;
}

/** The state of one manifest entry, given the age it has reached. */
export function stateOf(
  entry: ManifestFile | undefined,
  feed: FeedId,
  options: StoreOptions,
  now: number = Date.now()
): FeedState {
  if (!entry) return 'absent';
  const read = Date.parse(entry.readAt);
  if (!Number.isFinite(read)) return 'malformed';
  if (read > now) return 'malformed';
  const published = entry.publishedAt === null ? Number.NaN : Date.parse(entry.publishedAt);
  if (Number.isFinite(published) && published > now) return 'malformed';
  const age = now - read;
  if (age > staleHours(feed, options) * 3_600_000) return 'stale';
  return 'current';
}

function ageSentence(feed: FeedId, readAt: string, now: number): string {
  const hours = Math.max(0, Math.round((now - Date.parse(readAt)) / 3_600_000));
  const limit = DEFAULT_STALE_HOURS[feed];
  return `snapshot read ${hours}h ago, older than the ${limit}h freshness window`;
}

interface LoadedFeed<T> {
  entries: Map<string, T> | null;
  status: FeedStatus;
}

function absentStatus(feed: FeedId, dir: string): FeedStatus {
  return {
    id: feed,
    state: 'absent',
    reason: `no ${feed} snapshot in ${dir}; run \`arniko feeds refresh\``,
    read: null,
  };
}

function malformedStatus(feed: FeedId, read: FeedRead | null, reason: string): FeedStatus {
  return { id: feed, state: 'malformed', reason, read };
}

function toRead(entry: ManifestFile): FeedRead {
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

function loadKev(dir: string, entry: ManifestFile | undefined, options: StoreOptions, now: number): LoadedFeed<KevEntry> {
  if (!entry) return { entries: null, status: absentStatus('kev', dir) };
  const path = join(dir, 'kev.json');
  if (!existsSync(path)) {
    return { entries: null, status: malformedStatus('kev', toRead(entry), `manifest names ${path}, which is not there`) };
  }
  const bytes = readFileSync(path);
  if (digestOf(bytes) !== entry.digest) {
    return {
      entries: null,
      status: malformedStatus('kev', toRead(entry), `${path} does not match the digest recorded when it was read`),
    };
  }
  try {
    const parsed = parseKev(bytes.toString('utf8'));
    if (parsed.entries.size !== entry.rows) {
      return {
        entries: null,
        status: malformedStatus('kev', toRead(entry), `${path} carries ${parsed.entries.size} entries, not the ${entry.rows} recorded`),
      };
    }
    return { entries: parsed.entries, status: describe('kev', entry, parsed.entries.size, options, now) };
  } catch (error) {
    const reason = error instanceof FeedFormatError ? error.message : String(error);
    return { entries: null, status: malformedStatus('kev', toRead(entry), reason) };
  }
}

function loadEpss(dir: string, entry: ManifestFile | undefined, options: StoreOptions, now: number): LoadedFeed<EpssEntry> {
  if (!entry) return { entries: null, status: absentStatus('epss', dir) };
  const path = join(dir, 'epss.csv.gz');
  if (!existsSync(path)) {
    return { entries: null, status: malformedStatus('epss', toRead(entry), `manifest names ${path}, which is not there`) };
  }
  const bytes = readFileSync(path);
  if (digestOf(bytes) !== entry.digest) {
    return {
      entries: null,
      status: malformedStatus('epss', toRead(entry), `${path} does not match the digest recorded when it was read`),
    };
  }
  try {
    const parsed = parseEpss(bytes);
    if (parsed.entries.size !== entry.rows) {
      return {
        entries: null,
        status: malformedStatus('epss', toRead(entry), `${path} carries ${parsed.entries.size} rows, not the ${entry.rows} recorded`),
      };
    }
    return { entries: parsed.entries, status: describe('epss', entry, parsed.entries.size, options, now) };
  } catch (error) {
    const reason = error instanceof FeedFormatError ? error.message : String(error);
    return { entries: null, status: malformedStatus('epss', toRead(entry), reason) };
  }
}

function loadNvd(dir: string, entry: ManifestFile | undefined, options: StoreOptions, now: number): LoadedFeed<NvdEntry> {
  if (!entry) return { entries: null, status: absentStatus('nvd', dir) };
  const parts = entry.parts ?? {};
  const entries = new Map<string, NvdEntry>();
  const nvdDir = join(dir, 'nvd');
  for (const [cve, digest] of Object.entries(parts)) {
    const path = join(nvdDir, `${cve}.json`);
    if (!existsSync(path)) {
      return { entries: null, status: malformedStatus('nvd', toRead(entry), `manifest names ${path}, which is not there`) };
    }
    const bytes = readFileSync(path);
    if (digestOf(bytes) !== digest) {
      return {
        entries: null,
        status: malformedStatus('nvd', toRead(entry), `${path} does not match its recorded digest`),
      };
    }
    try {
      for (const [id, value] of parseNvd(bytes.toString('utf8'))) entries.set(id, value);
    } catch (error) {
      const reason = error instanceof FeedFormatError ? error.message : String(error);
      return { entries: null, status: malformedStatus('nvd', toRead(entry), `${cve}: ${reason}`) };
    }
  }
  if (entries.size === 0 && Object.keys(parts).length > 0) {
    return { entries: null, status: malformedStatus('nvd', toRead(entry), 'every NVD response parsed to nothing') };
  }
  return { entries, status: describe('nvd', entry, entries.size, options, now) };
}

function describe(
  feed: FeedId,
  entry: ManifestFile,
  rows: number,
  options: StoreOptions,
  now: number
): FeedStatus {
  const state = stateOf(entry, feed, options, now);
  const read = toRead(entry);
  const source = entry.source;
  const reason =
    state === 'stale'
      ? `${feed} ${ageSentence(feed, entry.readAt, now)} (${rows} rows from ${source})`
      : `${feed} read ${entry.readAt.slice(0, 10)} from ${source} (${rows} rows)`;
  return { id: feed, state, reason, read };
}

/**
 * Reads the cache into a catalog. Never throws: every failure becomes a status a
 * risk factor can quote, because a feed problem has to reach the number rather
 * than a log nobody reads.
 */
export function readCatalog(options: StoreOptions = {}, now: number = Date.now()): FeedCatalog {
  const dir = options.dir ?? DEFAULT_CACHE_DIR;
  const manifest = readManifest(dir);
  // A directory that exists but cannot be read — a permission bit, a path that is a
  // file, a disk that went away mid-scan — is a state to report, not an exception
  // out of the middle of scoring.
  const guarded = <T>(load: () => LoadedFeed<T>, feed: FeedId): LoadedFeed<T> => {
    try {
      return load();
    } catch (error) {
      return {
        entries: null,
        status: {
          id: feed,
          state: 'malformed',
          reason: `${feed} snapshot could not be read: ${error instanceof Error ? error.message : String(error)}`,
          read: null,
        },
      };
    }
  };
  const kev = guarded(() => loadKev(dir, manifest.feeds.kev, options, now), 'kev');
  const epss = guarded(() => loadEpss(dir, manifest.feeds.epss, options, now), 'epss');
  const nvd = guarded(() => loadNvd(dir, manifest.feeds.nvd, options, now), 'nvd');

  return {
    kev: kev.entries ?? new Map<string, KevEntry>(),
    epss: epss.entries ?? new Map<string, EpssEntry>(),
    nvd: nvd.entries ?? new Map<string, NvdEntry>(),
    status: { kev: kev.status, epss: epss.status, nvd: nvd.status },
    cacheDir: dir,
  };
}

/** The CVEs a cache already holds NVD responses for, so a refresh can extend it. */
export function cachedNvdCves(options: StoreOptions = {}): string[] {
  const dir = join(options.dir ?? DEFAULT_CACHE_DIR, 'nvd');
  try {
    if (!existsSync(dir)) return [];
    return readdirSync(dir)
      .filter((name) => name.endsWith('.json'))
      .map((name) => name.slice(0, -'.json'.length))
      .sort();
  } catch {
    // A directory that cannot be listed has no cached CVEs to offer; the caller asks
    // for the ones it needs anyway.
    return [];
  }
}
