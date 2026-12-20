/**
 * OSV over the network, in batches, with an on-disk cache and an offline mode.
 *
 * `src/dependencies/database/update.ts` is the offline database's only network
 * step. This module is the other one: a review asks OSV about the exact package
 * versions its lockfiles pin, which is narrower than downloading four archives.
 * It is deliberately a separate path so a review can run with no database at all
 * and can be told to run with no network at all.
 *
 * Three rules keep the answer honest:
 *
 * - A miss is never an empty list. A package is `answered` only when OSV (or a
 *   cache entry written from an OSV answer) replied for that package; every other
 *   case is `failed` with a finite reason.
 * - A malformed reply is a failure, not an empty advisory set. A response whose
 *   `results` array is shorter than the query array means the two cannot be
 *   lined up, so no result is trusted.
 * - Offline mode never invents an answer. A cache miss is a failure that names
 *   the cache it looked in.
 */

import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import type { Ecosystem } from '../ecosystems.js';

export const OSV_API_BASE = 'https://api.osv.dev/v1';
export const DEFAULT_OSV_TIMEOUT_MS = 15_000;
export const DEFAULT_OSV_CACHE_MAX_AGE_DAYS = 7;
/** OSV accepts up to 1000 queries per batch; 100 keeps one slow request bounded. */
export const DEFAULT_OSV_BATCH_SIZE = 100;

/** The package fields a query needs, independent of how the adapter found it. */
export interface OsvQueryPackage {
  ecosystem: Ecosystem;
  name: string;
  version: string;
  purl: string;
}

export interface OsvAdvisoryRef {
  id: string;
  modified: string | null;
}

/** One package's answer from `/v1/querybatch`. */
export interface OsvPackageAnswer {
  package: OsvQueryPackage;
  status: 'answered' | 'failed';
  vulns: OsvAdvisoryRef[];
  reason: string | null;
  from: 'network' | 'cache' | null;
  /** True when an offline lookup used an entry older than the cache age. */
  stale: boolean;
}

/** One advisory's full record from `/v1/vulns/<id>`. */
export interface OsvDetailAnswer {
  id: string;
  status: 'ok' | 'failed';
  record: unknown;
  reason: string | null;
  from: 'network' | 'cache' | null;
  stale: boolean;
}

export interface OsvCacheStats {
  dir: string | null;
  offline: boolean;
  hits: number;
  misses: number;
  staleHits: number;
  stored: number;
  rejected: number;
}

export interface OsvQueryResult {
  answers: OsvPackageAnswer[];
  details: OsvDetailAnswer[];
  cache: OsvCacheStats;
  warnings: string[];
}

/** The small part of `fetch` this module needs, so a test can supply the bytes. */
export interface OsvResponseLike {
  ok: boolean;
  status: number;
  text(): Promise<string>;
}

export type OsvFetch = (
  url: string,
  init: {
    method: string;
    headers: Record<string, string>;
    body?: string;
    signal: AbortSignal;
  },
) => Promise<OsvResponseLike>;

export interface OsvQueryOptions {
  /** Never open a socket; answer from cache or fail. `ARNIKO_OFFLINE=1` does the same. */
  offline?: boolean;
  /** Cache directory. `undefined` uses the default; `null` disables the cache. */
  cacheDir?: string | null;
  fetchImpl?: OsvFetch;
  timeoutMs?: number;
  now?: Date;
  maxCacheAgeDays?: number;
  batchSize?: number;
}

interface CacheEnvelope {
  version: 1;
  key: string;
  storedAt: string;
  value: unknown;
}

const defaultFetch: OsvFetch = async (url, init) => {
  const response = await globalThis.fetch(url, init);
  return { ok: response.ok, status: response.status, text: () => response.text() };
};

function envOffline(): boolean {
  const value = process.env['ARNIKO_OFFLINE']?.trim().toLowerCase();
  return value === '1' || value === 'true' || value === 'yes';
}

/**
 * Where cache entries live: an explicit flag, then `ARNIKO_OSV_CACHE`, then
 * `$XDG_CACHE_HOME/arniko/osv`, then `~/.cache/arniko/osv`.
 *
 * The repository is deliberately not the default. A review snapshots the tree
 * into a temporary directory, so writing beside the lockfile would either fail
 * or leak a cache into the checkout.
 */
export function resolveOsvCacheDir(explicit?: string | null): string | null {
  if (explicit === null) return null;
  if (explicit !== undefined && explicit.trim() !== '') return explicit;
  const configured = process.env['ARNIKO_OSV_CACHE']?.trim();
  if (configured) return configured;
  const xdg = process.env['XDG_CACHE_HOME']?.trim();
  return join(xdg && xdg !== '' ? xdg : join(homedir(), '.cache'), 'arniko', 'osv');
}

function digestKey(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

function readCache(
  dir: string,
  key: string,
  now: Date,
  maxAgeDays: number,
  stats: OsvCacheStats,
): { value: unknown; stale: boolean } | null {
  const path = join(dir, `${digestKey(key)}.json`);
  if (!existsSync(path)) {
    stats.misses += 1;
    return null;
  }
  let parsed: CacheEnvelope;
  try {
    parsed = JSON.parse(readFileSync(path, 'utf8')) as CacheEnvelope;
  } catch {
    stats.rejected += 1;
    stats.misses += 1;
    return null;
  }
  if (!parsed || parsed.version !== 1 || parsed.key !== key) {
    stats.rejected += 1;
    stats.misses += 1;
    return null;
  }
  const storedAt = Date.parse(parsed.storedAt);
  if (!Number.isFinite(storedAt)) {
    stats.rejected += 1;
    stats.misses += 1;
    return null;
  }
  const ageDays = (now.getTime() - storedAt) / (24 * 60 * 60 * 1000);
  if (ageDays > maxAgeDays) {
    stats.misses += 1;
    return { value: parsed.value, stale: true };
  }
  stats.hits += 1;
  return { value: parsed.value, stale: false };
}

function writeCache(dir: string, key: string, value: unknown, now: Date, stats: OsvCacheStats): void {
  const path = join(dir, `${digestKey(key)}.json`);
  const envelope: CacheEnvelope = { version: 1, key, storedAt: now.toISOString(), value };
  try {
    mkdirSync(dir, { recursive: true });
    const temporary = `${path}.${process.pid}.tmp`;
    writeFileSync(temporary, JSON.stringify(envelope), 'utf8');
    renameSync(temporary, path);
    stats.stored += 1;
  } catch {
    // A cache that cannot be written is a slower next run, not a failed scan.
  }
}

function errorMessage(error: unknown): string {
  if (error instanceof Error) return error.message;
  return String(error);
}

function isAbort(error: unknown): boolean {
  return error instanceof Error && (error.name === 'AbortError' || error.name === 'TimeoutError');
}

async function withTimeout<T>(
  timeoutMs: number,
  run: (signal: AbortSignal) => Promise<T>,
): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await run(controller.signal);
  } finally {
    clearTimeout(timer);
  }
}

interface BatchReply {
  results: Array<Array<OsvAdvisoryRef>>;
}

function parseBatchReply(text: string, expected: number): BatchReply | string {
  if (text.trim() === '') return 'OSV returned an empty response body';
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (error) {
    return `OSV returned malformed JSON: ${errorMessage(error)}`;
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return 'OSV returned a response that is not an object';
  }
  const results = (parsed as { results?: unknown }).results;
  if (!Array.isArray(results)) return 'OSV response has no results array';
  if (results.length !== expected) {
    return `OSV returned ${results.length} result(s) for ${expected} queried package(s)`;
  }
  const lined: Array<Array<OsvAdvisoryRef>> = [];
  for (let index = 0; index < results.length; index += 1) {
    const entry = results[index];
    if (entry === null || entry === undefined) {
      lined.push([]);
      continue;
    }
    if (typeof entry !== 'object' || Array.isArray(entry)) {
      return `OSV result ${index} is not an object`;
    }
    const vulns = (entry as { vulns?: unknown }).vulns;
    if (vulns === undefined) {
      lined.push([]);
      continue;
    }
    if (!Array.isArray(vulns)) return `OSV result ${index} has a non-array vulns field`;
    const refs: OsvAdvisoryRef[] = [];
    for (const vuln of vulns) {
      if (!vuln || typeof vuln !== 'object' || typeof (vuln as { id?: unknown }).id !== 'string') {
        return `OSV result ${index} carries an advisory with no id`;
      }
      const record = vuln as { id: string; modified?: unknown };
      refs.push({
        id: record.id,
        modified: typeof record.modified === 'string' ? record.modified : null,
      });
    }
    lined.push(refs);
  }
  return { results: lined };
}

async function postBatch(
  url: string,
  packages: readonly OsvQueryPackage[],
  fetchImpl: OsvFetch,
  timeoutMs: number,
): Promise<{ ok: true; results: Array<Array<OsvAdvisoryRef>> } | { ok: false; reason: string }> {
  const body = JSON.stringify({
    queries: packages.map((pkg) => ({
      version: pkg.version,
      package: { name: pkg.name, ecosystem: pkg.ecosystem },
    })),
  });
  try {
    const response = await withTimeout(timeoutMs, (signal) =>
      fetchImpl(`${url}/querybatch`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', accept: 'application/json' },
        body,
        signal,
      }),
    );
    if (!response.ok) return { ok: false, reason: `OSV returned HTTP ${response.status}` };
    const text = await response.text();
    const parsed = parseBatchReply(text, packages.length);
    if (typeof parsed === 'string') return { ok: false, reason: parsed };
    return { ok: true, results: parsed.results };
  } catch (error) {
    return {
      ok: false,
      reason: isAbort(error) ? `OSV did not answer within ${timeoutMs}ms` : `OSV request failed: ${errorMessage(error)}`,
    };
  }
}

async function fetchDetail(
  url: string,
  id: string,
  fetchImpl: OsvFetch,
  timeoutMs: number,
): Promise<OsvDetailAnswer> {
  try {
    const response = await withTimeout(timeoutMs, (signal) =>
      fetchImpl(`${url}/vulns/${encodeURIComponent(id)}`, {
        method: 'GET',
        headers: { accept: 'application/json' },
        signal,
      }),
    );
    if (!response.ok) {
      return { id, status: 'failed', record: null, reason: `OSV returned HTTP ${response.status}`, from: 'network', stale: false };
    }
    const text = await response.text();
    if (text.trim() === '') {
      return { id, status: 'failed', record: null, reason: 'OSV returned an empty advisory body', from: 'network', stale: false };
    }
    let record: unknown;
    try {
      record = JSON.parse(text);
    } catch (error) {
      return {
        id,
        status: 'failed',
        record: null,
        reason: `OSV returned malformed advisory JSON: ${errorMessage(error)}`,
        from: 'network',
        stale: false,
      };
    }
    if (!record || typeof record !== 'object' || Array.isArray(record)) {
      return { id, status: 'failed', record: null, reason: 'OSV returned an advisory that is not an object', from: 'network', stale: false };
    }
    if (typeof (record as { id?: unknown }).id !== 'string') {
      return { id, status: 'failed', record: null, reason: 'OSV returned an advisory with no id', from: 'network', stale: false };
    }
    if ((record as { id: string }).id !== id) {
      return {
        id,
        status: 'failed',
        record: null,
        reason: `OSV returned advisory ${(record as { id: string }).id} for a request for ${id}`,
        from: 'network',
        stale: false,
      };
    }
    return { id, status: 'ok', record, reason: null, from: 'network', stale: false };
  } catch (error) {
    return {
      id,
      status: 'failed',
      record: null,
      reason: isAbort(error) ? `OSV did not answer within ${timeoutMs}ms` : `OSV advisory request failed: ${errorMessage(error)}`,
      from: 'network',
      stale: false,
    };
  }
}

function packageKey(pkg: OsvQueryPackage): string {
  return `pkg\u0000${pkg.ecosystem}\u0000${pkg.name}\u0000${pkg.version}`;
}

/**
 * Ask OSV about every package, then fetch the full record for every advisory id
 * the batch named. The batch is the expensive call; details are cached by id, so
 * two packages sharing a CVE cost one record fetch.
 */
export async function queryOsvPackages(
  packages: readonly OsvQueryPackage[],
  options: OsvQueryOptions = {},
): Promise<OsvQueryResult> {
  const now = options.now ?? new Date();
  const offline = options.offline ?? envOffline();
  const timeoutMs = options.timeoutMs ?? DEFAULT_OSV_TIMEOUT_MS;
  const maxAgeDays = options.maxCacheAgeDays ?? DEFAULT_OSV_CACHE_MAX_AGE_DAYS;
  const batchSize = Math.max(1, Math.min(options.batchSize ?? DEFAULT_OSV_BATCH_SIZE, 1000));
  const fetchImpl = options.fetchImpl ?? defaultFetch;
  const cacheDir = resolveOsvCacheDir(options.cacheDir);
  const stats: OsvCacheStats = {
    dir: cacheDir,
    offline,
    hits: 0,
    misses: 0,
    staleHits: 0,
    stored: 0,
    rejected: 0,
  };
  const warnings: string[] = [];

  const unique = new Map<string, OsvQueryPackage>();
  for (const pkg of packages) {
    const key = packageKey(pkg);
    if (!unique.has(key)) unique.set(key, pkg);
  }

  const answers: OsvPackageAnswer[] = [];
  const pending: OsvQueryPackage[] = [];

  for (const pkg of unique.values()) {
    const key = packageKey(pkg);
    let cached: { value: unknown; stale: boolean } | null = null;
    if (cacheDir) cached = readCache(cacheDir, key, now, maxAgeDays, stats);
    else stats.misses += 1;
    if (cached && (!cached.stale || offline)) {
      if (cached.stale) {
        stats.staleHits += 1;
        warnings.push(`${pkg.name}@${pkg.version}: the cached OSV answer is older than ${maxAgeDays} day(s)`);
      }
      if (!Array.isArray(cached.value) || !cached.value.every((entry) => entry && typeof (entry as { id?: unknown }).id === 'string')) {
        answers.push({
          package: pkg,
          status: 'failed',
          vulns: [],
          reason: 'the cached OSV answer is malformed, so this package is unchecked rather than clean',
          from: null,
          stale: false,
        });
        continue;
      }
      answers.push({
        package: pkg,
        status: 'answered',
        vulns: cached.value as OsvAdvisoryRef[],
        reason: cached.stale ? `cached OSV answer older than ${maxAgeDays} day(s)` : null,
        from: 'cache',
        stale: cached.stale,
      });
      continue;
    }
    if (offline) {
      answers.push({
        package: pkg,
        status: 'failed',
        vulns: [],
        reason: cacheDir
          ? `offline mode and no cached OSV answer for ${pkg.name}@${pkg.version} in ${cacheDir}`
          : 'offline mode with the OSV cache disabled, so no answer can be read',
        from: null,
        stale: false,
      });
      continue;
    }
    pending.push(pkg);
  }

  for (let start = 0; start < pending.length; start += batchSize) {
    const chunk = pending.slice(start, start + batchSize);
    const reply = await postBatch(OSV_API_BASE, chunk, fetchImpl, timeoutMs);
    if (!reply.ok) {
      warnings.push(reply.reason);
      for (const pkg of chunk) {
        answers.push({ package: pkg, status: 'failed', vulns: [], reason: reply.reason, from: null, stale: false });
      }
      continue;
    }
    for (let index = 0; index < chunk.length; index += 1) {
      const pkg = chunk[index] as OsvQueryPackage;
      const vulns = reply.results[index] ?? [];
      answers.push({ package: pkg, status: 'answered', vulns, reason: null, from: 'network', stale: false });
      if (cacheDir) writeCache(cacheDir, packageKey(pkg), vulns, now, stats);
    }
  }

  // One detail fetch per advisory id, not per package.
  const ids = new Set<string>();
  for (const answer of answers) {
    for (const vuln of answer.vulns) ids.add(vuln.id);
  }

  const details: OsvDetailAnswer[] = [];
  for (const id of ids) {
    const key = `vuln\u0000${id}`;
    let cached: { value: unknown; stale: boolean } | null = null;
    if (cacheDir) cached = readCache(cacheDir, key, now, maxAgeDays, stats);
    else stats.misses += 1;
    if (cached && (!cached.stale || offline)) {
      if (cached.stale) {
        stats.staleHits += 1;
        warnings.push(`${id}: the cached OSV advisory is older than ${maxAgeDays} day(s)`);
      }
      if (
        !cached.value ||
        typeof cached.value !== 'object' ||
        Array.isArray(cached.value) ||
        (cached.value as { id?: unknown }).id !== id
      ) {
        details.push({
          id,
          status: 'failed',
          record: null,
          reason: 'the cached OSV advisory is malformed or names another advisory, so this advisory is unchecked',
          from: null,
          stale: false,
        });
        continue;
      }
      details.push({ id, status: 'ok', record: cached.value, reason: null, from: 'cache', stale: cached.stale });
      continue;
    }
    if (offline) {
      details.push({
        id,
        status: 'failed',
        record: null,
        reason: cacheDir ? `offline mode and no cached OSV advisory for ${id} in ${cacheDir}` : 'offline mode with the OSV cache disabled',
        from: null,
        stale: false,
      });
      continue;
    }
    const detail = await fetchDetail(OSV_API_BASE, id, fetchImpl, timeoutMs);
    if (detail.status === 'ok' && cacheDir) writeCache(cacheDir, key, detail.record, now, stats);
    details.push(detail);
  }

  if (offline) {
    warnings.push('OSV ran in offline mode: only cached answers were used, and a cache miss is reported as unchecked');
  }

  return { answers, details, cache: stats, warnings };
}
