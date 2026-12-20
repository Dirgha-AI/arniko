import { describe, it, expect } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  InputLimitError,
  assertArchiveDepth,
  assertSafeArchiveEntry,
  assertJsonDepth,
  assertInputSize,
  measureDepth,
  parseJsonLimited,
  parseYamlLimited,
  readFileLimited,
} from '../../src/safety/input-limits.js';

describe('input limits', () => {
  it('rejects absolute and traversal archive entries', () => {
    for (const name of ['../escape.txt', '/etc/passwd', 'C:\\temp\\x', 'a/../../x']) {
      expect(() => assertSafeArchiveEntry(name), name).toThrow(InputLimitError);
    }
    expect(() => assertSafeArchiveEntry('nested/file.txt')).not.toThrow();
  });

  it('caps archive nesting depth', () => {
    expect(() => assertArchiveDepth(0)).not.toThrow();
    expect(() => assertArchiveDepth(1)).not.toThrow();
    expect(() => assertArchiveDepth(2)).toThrow(/nesting depth/);
  });

  it('rejects oversized input by bytes before parsing', () => {
    expect(() => assertInputSize('x'.repeat(32), 'tiny', 16)).toThrow(/16-byte/);
    expect(() => assertInputSize('x'.repeat(8), 'tiny', 16)).not.toThrow();
  });

  it('rejects a JSON document past the depth cap', () => {
    let value: unknown = 'leaf';
    for (let i = 0; i < 12; i++) value = { nested: value };
    expect(measureDepth(value)).toBeGreaterThan(10);
    expect(() => assertJsonDepth(value, 'deep', 10)).toThrow(/depth/);
    expect(() => parseJsonLimited(JSON.stringify(value), 'deep', { maxDepth: 10 })).toThrow(/depth/);
  });

  it('accepts a shallow JSON document', () => {
    expect(parseJsonLimited('{"a":{"b":[1,2,3]}}', 'ok', { maxDepth: 10 })).toEqual({
      a: { b: [1, 2, 3] },
    });
  });

  it('rejects a YAML alias bomb at the configured alias cap', () => {
    const bomb = [
      'a: &a ["x","x","x","x","x"]',
      'b: &b [*a,*a,*a,*a,*a]',
      'c: &c [*b,*b,*b,*b,*b]',
      'd: [*c,*c,*c,*c,*c]',
    ].join('\n');
    expect(() => parseYamlLimited(bomb, 'bomb', { maxAliasCount: 5 })).toThrow(/alias|Alias/);
  });

  it('reads a file only below the byte cap', () => {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-limits-'));
    try {
      const path = join(dir, 'big.txt');
      writeFileSync(path, 'x'.repeat(64));
      expect(() => readFileLimited(path, 'big.txt', 32)).toThrow(/32-byte/);
      expect(readFileLimited(path, 'big.txt', 128)).toHaveLength(64);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
