/**
 * A content-addressed cache for per-file scan answers.
 *
 * An entry is keyed by everything that can change the answer: the tool's name
 * and version, the rule pack or data snapshot version, the configuration, and
 * the bytes of the file that was scanned. Nothing else is in the key, so an
 * entry is reused only when re-running the scanner on the same input would
 * produce the same answer. A tool upgrade, a rule change, an option change or
 * an edited file each produce a different key, which is a miss rather than a
 * stale hit.
 *
 * The cache is bounded (least recently used is evicted), persists to one JSON
 * file with an atomic replace, and treats a cache it cannot trust as an empty
 * one. A corrupt file, an unknown format version, a digest that does not match
 * its entries, or one malformed entry never fails a scan: the affected entries
 * are dropped and the scanner runs.
 *
 * Nothing here decides what may be stored. A caller caching findings must
 * store the normalised finding - the redacted, reportable form - and never a
 * credential or other raw matched text.
 */

import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';

/**
 * The on-disk format's version.
 *
 * It is part of the artefact, not a comment: a file written by a different
 * shape is discarded rather than read with fields that no longer mean what
 * they did. Bump it when the envelope changes.
 */
export const CACHE_FORMAT_VERSION = 1;

/** Entries one cache keeps before evicting the least recently used. */
export const DEFAULT_MAX_ENTRIES = 10_000;

export interface CacheKeyParts {
  /** The producer's name and version, e.g. `arniko-secrets@0.2.1`. */
  tool: string;
  /** The rule pack or data snapshot the answer came from. */
  ruleset: string;
  /** Options that change the answer. Canonicalised, so key order is not a change. */
  config?: unknown;
  /** The bytes the answer is about. */
  content: string | Uint8Array;
}

/**
 * JSON with object keys sorted, so two equal values hash the same.
 *
 * `JSON.stringify` keeps insertion order, which means the same configuration
 * built two ways would produce two keys and a cache that never hits. Values
 * JSON cannot carry are rendered as `null` rather than dropped, so a change
 * from `undefined` to `null` does not silently collide.
 */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value) ?? 'null';
  }
  if (Array.isArray(value)) {
    return `[${value.map((entry) => canonicalJson(entry)).join(',')}]`;
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record)
    .filter((key) => record[key] !== undefined)
    .sort();
  return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`).join(',')}}`;
}

function sha256(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

/**
 * The key for one file's answer.
 *
 * Each field is length-prefixed before hashing, so two different tuples cannot
 * produce the same byte stream by moving a separator around: `("ab", "c")` and
 * `("a", "bc")` are distinct.
 */
export function cacheKey(parts: CacheKeyParts): string {
  const hash = createHash('sha256');
  const feedText = (label: string, value: string): void => {
    const bytes = Buffer.from(value, 'utf8');
    hash.update(`${label}:${bytes.length}:`);
    hash.update(bytes);
  };

  feedText('tool', parts.tool);
  feedText('ruleset', parts.ruleset);
  feedText('config', canonicalJson(parts.config ?? null));
  const content = typeof parts.content === 'string' ? Buffer.from(parts.content, 'utf8') : Buffer.from(parts.content);
  hash.update(`content:${content.length}:`);
  hash.update(content);
  return hash.digest('hex');
}

export interface CacheOptions<T> {
  /** Entries kept in memory and on disk. Defaults to `DEFAULT_MAX_ENTRIES`. */
  maxEntries?: number;
  /** Where the cache persists. Omitted means an in-memory cache. */
  file?: string;
  /**
   * Reads a stored value back into the caller's type, or returns null to
   * reject it. A rejected entry is dropped, never handed out.
   */
  validate?: (value: unknown) => T | null;
}

/** What the cache did, for a report or a test. */
export interface CacheStats {
  hits: number;
  misses: number;
  evictions: number;
  writes: number;
  loads: number;
  /** Entries in a readable file that failed their shape or `validate`. */
  rejectedEntries: number;
  /** Files that could not be read as a cache at all. */
  corruptLoads: number;
  /** Saves that could not be written. A cache is best-effort; a scan is not. */
  saveFailures: number;
}

interface CacheEnvelope {
  version: number;
  /** sha256 of the canonical entries, so a tampered file is refused whole. */
  digest: string;
  entries: Array<{ key: string; value: unknown }>;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export class ContentAddressedCache<T = unknown> {
  private readonly entries = new Map<string, T>();
  private readonly maxEntries: number;
  private readonly file: string | undefined;
  private readonly validate: ((value: unknown) => T | null) | undefined;
  readonly stats: CacheStats = {
    hits: 0,
    misses: 0,
    evictions: 0,
    writes: 0,
    loads: 0,
    rejectedEntries: 0,
    corruptLoads: 0,
    saveFailures: 0,
  };

  constructor(options: CacheOptions<T> = {}) {
    const requested = Math.floor(options.maxEntries ?? DEFAULT_MAX_ENTRIES);
    this.maxEntries = Number.isFinite(requested) && requested >= 1 ? requested : DEFAULT_MAX_ENTRIES;
    this.file = options.file;
    this.validate = options.validate;
    if (this.file !== undefined) this.load();
  }

  get size(): number {
    return this.entries.size;
  }

  /** Where this cache persists, if anywhere. */
  get location(): string | undefined {
    return this.file;
  }

  /** The cached answer for `key`, marking it as recently used. */
  get(key: string): T | undefined {
    if (!this.entries.has(key)) {
      this.stats.misses += 1;
      return undefined;
    }
    const value = this.entries.get(key) as T;
    // Re-insert so Map's iteration order is the recency order and eviction
    // takes the entry nobody has asked for.
    this.entries.delete(key);
    this.entries.set(key, value);
    this.stats.hits += 1;
    return value;
  }

  has(key: string): boolean {
    return this.entries.has(key);
  }

  set(key: string, value: T): void {
    if (this.entries.has(key)) this.entries.delete(key);
    this.entries.set(key, value);
    this.stats.writes += 1;
    while (this.entries.size > this.maxEntries) {
      const oldest = this.entries.keys().next();
      if (oldest.done === true) break;
      this.entries.delete(oldest.value);
      this.stats.evictions += 1;
    }
  }

  delete(key: string): boolean {
    return this.entries.delete(key);
  }

  clear(): void {
    this.entries.clear();
  }

  /** Keys from least to most recently used. */
  keys(): string[] {
    return [...this.entries.keys()];
  }

  /**
   * Writes the cache to its file, atomically.
   *
   * The temporary file is renamed over the target, so a reader never sees half
   * a cache: it sees the previous complete file or the new one. A failure here
   * is counted and answered `false`, because a scan must not fail over a cache.
   */
  save(): boolean {
    const file = this.file;
    if (file === undefined) return false;
    const temporary = `${file}.${process.pid}.${Date.now()}.tmp`;
    try {
      mkdirSync(dirname(file), { recursive: true });
      const entries = [...this.entries].map(([key, value]) => ({ key, value }));
      const envelope: CacheEnvelope = {
        version: CACHE_FORMAT_VERSION,
        digest: sha256(canonicalJson(entries)),
        entries,
      };
      writeFileSync(temporary, JSON.stringify(envelope), { encoding: 'utf8', mode: 0o600 });
      renameSync(temporary, file);
      return true;
    } catch {
      this.stats.saveFailures += 1;
      try {
        rmSync(temporary, { force: true });
      } catch {
        // Nothing left to do about a temporary file that will not go.
      }
      return false;
    }
  }

  /**
   * Reads the cache file, keeping only entries it can trust.
   *
   * Every refusal is counted rather than thrown: a scan with a broken cache is
   * a slow scan, never a failed one. The digest check runs before any entry is
   * read, so a file edited underneath us is discarded whole rather than
   * half-trusted.
   */
  private load(): void {
    const file = this.file;
    if (file === undefined || !existsSync(file)) return;

    let parsed: unknown;
    try {
      parsed = JSON.parse(readFileSync(file, 'utf8'));
    } catch {
      this.stats.corruptLoads += 1;
      return;
    }

    if (!isRecord(parsed) || parsed['version'] !== CACHE_FORMAT_VERSION || typeof parsed['digest'] !== 'string' || !Array.isArray(parsed['entries'])) {
      this.stats.corruptLoads += 1;
      return;
    }
    const stored = parsed['entries'] as unknown[];
    if (sha256(canonicalJson(stored)) !== parsed['digest']) {
      this.stats.corruptLoads += 1;
      return;
    }

    for (const candidate of stored) {
      if (!isRecord(candidate) || typeof candidate['key'] !== 'string' || candidate['key'].length === 0 || !('value' in candidate)) {
        this.stats.rejectedEntries += 1;
        continue;
      }
      const value = this.validate ? this.validate(candidate['value']) : (candidate['value'] as T);
      if (value === null || value === undefined) {
        this.stats.rejectedEntries += 1;
        continue;
      }
      // A duplicate key keeps the last entry, the same answer the write path gives.
      this.entries.delete(candidate['key']);
      this.entries.set(candidate['key'], value);
    }

    this.stats.loads += 1;
    while (this.entries.size > this.maxEntries) {
      const oldest = this.entries.keys().next();
      if (oldest.done === true) break;
      this.entries.delete(oldest.value);
      this.stats.evictions += 1;
    }
  }
}
