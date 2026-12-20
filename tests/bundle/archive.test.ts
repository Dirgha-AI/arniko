/**
 * The archive the bundle is made of: one deterministic tar.gz, read back with
 * the same paths and bytes, and refusing the entry types that make extraction
 * unsafe.
 */

import { describe, expect, it } from 'vitest';
import { readArchive, writeArchive, BundleArchiveError } from '../../src/bundle/archive.js';

function tarWithTypeFlag(type: string): Buffer {
  const tar = writeArchive([{ path: 'file.txt', data: Buffer.from('payload') }], { gzip: false });
  tar[156] = type.charCodeAt(0);
  tar.fill(0x20, 148, 156);
  let sum = 0;
  for (let index = 0; index < 512; index += 1) sum += tar[index] ?? 0;
  tar.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148, 8, 'ascii');
  return tar;
}

describe('bundle archive', () => {
  it('round-trips files, nested paths, binary bytes and unicode names', () => {
    const entries = [
      { path: 'rules/first-party/java.yml', data: Buffer.from('rules: []\n') },
      { path: 'databases/advisories.sqlite', data: Buffer.from([0, 1, 2, 255, 0, 128]) },
      { path: 'docs/ünïcode.txt', data: Buffer.from('naïve') },
    ];
    const read = readArchive(writeArchive(entries));
    expect(read.map((entry) => entry.path)).toEqual([...entries.map((entry) => entry.path)].sort());
    for (const entry of entries) {
      expect(read.find((candidate) => candidate.path === entry.path)?.data.equals(entry.data)).toBe(true);
    }
  });

  it('is byte-identical for the same entries, gzipped or not', () => {
    const entries = [
      { path: 'b.txt', data: Buffer.from('b') },
      { path: 'a/c.txt', data: Buffer.from('c') },
    ];
    expect(writeArchive(entries).equals(writeArchive([...entries].reverse()))).toBe(true);
    expect(writeArchive(entries, { gzip: false }).equals(writeArchive([...entries].reverse(), { gzip: false }))).toBe(true);
  });

  it('splits a path longer than 100 bytes into the ustar prefix', () => {
    const path = `${'d'.repeat(60)}/${'e'.repeat(60)}/${'f'.repeat(60)}/file.txt`;
    const read = readArchive(writeArchive([{ path, data: Buffer.from('long') }]));
    expect(read[0]?.path).toBe(path);
  });

  it('refuses absolute, climbing, backslash and duplicate paths', () => {
    expect(() => writeArchive([{ path: '/etc/passwd', data: Buffer.from('x') }])).toThrow(BundleArchiveError);
    expect(() => writeArchive([{ path: 'a/../../b', data: Buffer.from('x') }])).toThrow(BundleArchiveError);
    expect(() => writeArchive([{ path: 'a\\b', data: Buffer.from('x') }])).toThrow(BundleArchiveError);
    expect(() =>
      writeArchive([
        { path: 'a', data: Buffer.from('1') },
        { path: 'a', data: Buffer.from('2') },
      ])
    ).toThrow(BundleArchiveError);
  });

  it('refuses a link entry instead of extracting it', () => {
    expect(() => readArchive(tarWithTypeFlag('2'))).toThrow(/type '2'/);
    expect(() => readArchive(tarWithTypeFlag('1'))).toThrow(/type '1'/);
  });

  it('refuses a truncated archive', () => {
    const archive = writeArchive([{ path: 'a', data: Buffer.alloc(2048, 1) }], { gzip: false });
    expect(() => readArchive(archive.subarray(0, 1024))).toThrow(BundleArchiveError);
  });

  it('refuses bytes that are not an archive', () => {
    expect(() => readArchive(Buffer.from('not a tar'))).toThrow(BundleArchiveError);
  });
});
