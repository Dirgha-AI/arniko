/**
 * The content-addressed cache.
 *
 * The key is the whole correctness story: an answer may be reused only when
 * every input that produced it is the same. These assert that each part of
 * the key moves it, and that a cache which cannot be trusted - corrupt file,
 * wrong version, tampered entry, evicted entry - is a miss and never a wrong
 * answer.
 */

import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  CACHE_FORMAT_VERSION,
  ContentAddressedCache,
  cacheKey,
  canonicalJson,
} from '../../src/performance/cache.js';

const scratch: string[] = [];

function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'arniko-cache-'));
  scratch.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of scratch.splice(0)) rmSync(dir, { recursive: true, force: true });
});

const base = { tool: 'arniko-secrets@0.2.1', ruleset: 'arniko-secrets@2026-11-01', content: 'const key = "x";' };

describe('cache key', () => {
  it('is the same for the same inputs', () => {
    expect(cacheKey(base)).toBe(cacheKey({ ...base }));
  });

  it('changes with the tool version', () => {
    expect(cacheKey({ ...base, tool: 'arniko-secrets@0.2.2' })).not.toBe(cacheKey(base));
  });

  it('changes with the rule pack version', () => {
    expect(cacheKey({ ...base, ruleset: 'arniko-secrets@2026-12-01' })).not.toBe(cacheKey(base));
  });

  it('changes with the configuration', () => {
    expect(cacheKey({ ...base, config: { decode: true } })).not.toBe(
      cacheKey({ ...base, config: { decode: false } })
    );
  });

  it('changes with the file content', () => {
    expect(cacheKey({ ...base, content: 'const key = "y";' })).not.toBe(cacheKey(base));
  });

  it('does not depend on the order a configuration was written in', () => {
    expect(cacheKey({ ...base, config: { a: 1, b: [2, 3] } })).toBe(
      cacheKey({ ...base, config: { b: [2, 3], a: 1 } })
    );
  });

  it('does not let two fields run together', () => {
    // Without length prefixes, ("ab", "c") and ("a", "bc") would hash the same.
    expect(cacheKey({ ...base, tool: 'ab', ruleset: 'c' })).not.toBe(
      cacheKey({ ...base, tool: 'a', ruleset: 'bc' })
    );
  });

  it('reads string and byte content the same way', () => {
    expect(cacheKey({ ...base, content: Buffer.from('abc', 'utf8') })).toBe(
      cacheKey({ ...base, content: 'abc' })
    );
  });
});

describe('canonical JSON', () => {
  it('sorts object keys and keeps array order', () => {
    expect(canonicalJson({ b: 1, a: [2, 1] })).toBe('{"a":[2,1],"b":1}');
  });

  it('drops an undefined member rather than writing an invalid null', () => {
    expect(canonicalJson({ a: 1, b: undefined })).toBe('{"a":1}');
  });
});

describe('content-addressed cache', () => {
  it('answers a stored key and counts the hit and the miss', () => {
    const cache = new ContentAddressedCache<string>();
    cache.set('k', 'v');
    expect(cache.get('k')).toBe('v');
    expect(cache.get('absent')).toBeUndefined();
    expect(cache.stats.hits).toBe(1);
    expect(cache.stats.misses).toBe(1);
  });

  it('evicts the least recently used entry at its bound', () => {
    const cache = new ContentAddressedCache<number>({ maxEntries: 2 });
    cache.set('a', 1);
    cache.set('b', 2);
    expect(cache.get('a')).toBe(1); // a is now the most recent
    cache.set('c', 3);

    expect(cache.size).toBe(2);
    expect(cache.has('b')).toBe(false);
    expect(cache.get('a')).toBe(1);
    expect(cache.get('c')).toBe(3);
    expect(cache.stats.evictions).toBe(1);
  });

  it('persists its entries and reads them back in a fresh cache', () => {
    const file = join(tempDir(), 'scan-cache.json');
    const first = new ContentAddressedCache<{ findings: string[] }>({ file });
    first.set('one', { findings: ['x'] });
    first.set('two', { findings: [] });
    expect(first.save()).toBe(true);

    const second = new ContentAddressedCache<{ findings: string[] }>({ file });
    expect(second.size).toBe(2);
    expect(second.get('one')).toEqual({ findings: ['x'] });
    expect(second.get('two')).toEqual({ findings: [] });
    expect(second.stats.loads).toBe(1);
  });

  it('writes nothing beside its file', () => {
    const dir = tempDir();
    const file = join(dir, 'scan-cache.json');
    new ContentAddressedCache<string>({ file }).save();
    expect(readdirSync(dir)).toEqual(['scan-cache.json']);
  });

  it('keeps only its bound when it persists and reloads', () => {
    const file = join(tempDir(), 'scan-cache.json');
    const small = new ContentAddressedCache<number>({ file, maxEntries: 2 });
    small.set('a', 1);
    small.set('b', 2);
    small.set('c', 3);
    small.save();

    const reloaded = new ContentAddressedCache<number>({ file, maxEntries: 2 });
    expect(reloaded.keys()).toEqual(['b', 'c']);
  });

  it('treats a file that is not JSON as an empty cache', () => {
    const file = join(tempDir(), 'scan-cache.json');
    writeFileSync(file, '{not json');
    const cache = new ContentAddressedCache<string>({ file });
    expect(cache.size).toBe(0);
    expect(cache.stats.corruptLoads).toBe(1);
  });

  it('treats an unknown format version as an empty cache', () => {
    const file = join(tempDir(), 'scan-cache.json');
    const entries = [{ key: 'k', value: 'v' }];
    writeFileSync(
      file,
      JSON.stringify({ version: CACHE_FORMAT_VERSION + 1, digest: digestOf(entries), entries })
    );
    const cache = new ContentAddressedCache<string>({ file });
    expect(cache.size).toBe(0);
    expect(cache.stats.corruptLoads).toBe(1);
  });

  it('refuses a file whose entries no longer match its digest', () => {
    const file = join(tempDir(), 'scan-cache.json');
    const first = new ContentAddressedCache<string>({ file });
    first.set('k', 'original');
    first.save();

    // Same length, different value: the JSON still parses, the digest does not match.
    writeFileSync(file, readFileSync(file, 'utf8').replace('original', 'tampered'));

    const second = new ContentAddressedCache<string>({ file });
    expect(second.size).toBe(0);
    expect(second.stats.corruptLoads).toBe(1);
  });

  it('drops one malformed or rejected entry and keeps the rest', () => {
    const file = join(tempDir(), 'scan-cache.json');
    const entries = [
      { key: 'good', value: { count: 1 } },
      { key: '', value: { count: 2 } },
      { key: 'wrong-shape', value: { count: 'many' } },
      { key: 'no-value' },
    ];
    writeFileSync(file, JSON.stringify({ version: CACHE_FORMAT_VERSION, digest: digestOf(entries), entries }));

    const cache = new ContentAddressedCache<{ count: number }>({
      file,
      validate: (value) => {
        const record = value as { count?: unknown } | null;
        return record !== null && typeof record === 'object' && typeof record.count === 'number'
          ? { count: record.count }
          : null;
      },
    });

    expect(cache.size).toBe(1);
    expect(cache.get('good')).toEqual({ count: 1 });
    expect(cache.stats.rejectedEntries).toBe(3);
    expect(cache.stats.corruptLoads).toBe(0);
  });

  it('starts empty when there is no file yet, without calling it corrupt', () => {
    const cache = new ContentAddressedCache<string>({ file: join(tempDir(), 'missing.json') });
    expect(cache.size).toBe(0);
    expect(cache.stats.corruptLoads).toBe(0);
    expect(cache.stats.loads).toBe(0);
  });

  it('counts a save it could not write instead of throwing', () => {
    const dir = tempDir();
    const blocker = join(dir, 'blocker');
    writeFileSync(blocker, 'a file where a directory would have to be');
    const cache = new ContentAddressedCache<string>({ file: join(blocker, 'cache.json') });
    expect(cache.save()).toBe(false);
    expect(cache.stats.saveFailures).toBe(1);
  });

  it('forgets, clears and reports what it holds', () => {
    const cache = new ContentAddressedCache<string>();
    cache.set('a', '1');
    cache.set('b', '2');
    expect(cache.delete('a')).toBe(true);
    expect(cache.delete('a')).toBe(false);
    expect(cache.keys()).toEqual(['b']);
    cache.clear();
    expect(cache.size).toBe(0);
  });
});

function digestOf(entries: unknown): string {
  return createHash('sha256').update(canonicalJson(entries), 'utf8').digest('hex');
}
