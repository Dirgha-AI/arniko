/**
 * The ZIP reader, against archives built both ways it can be built.
 *
 * The upstream npm archive is Zip64 (more than 65,535 entries), so the 64-bit
 * path is not hypothetical: a reader that only understands the 32-bit central
 * directory reads zero entries from the largest feed and reports a clean tree.
 */

import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { deflateRawSync } from 'node:zlib';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { indexZip, iterateZip, readZipEntry, ZipFormatError } from '../../src/dependencies/database/zip.js';

interface Entry {
  name: string;
  data: Buffer;
  deflate?: boolean;
  /** A deliberately wrong uncompressed size, to prove the reader checks it. */
  declaredSize?: number;
  /** A compression method to write as-is, to prove an undecodable entry fails. */
  method?: number;
  /**
   * Write the entry's offset through a Zip64 extra field with the 32-bit field
   * saturated, which is the per-entry path the upstream archives use past 4 GB.
   */
  zip64Offset?: boolean;
}

/**
 * A minimal archive writer: enough of APPNOTE to produce the two shapes the
 * reader must handle, including the Zip64 records with saturated 32-bit fields.
 */
function writeZip(entries: Entry[], options: { zip64?: boolean } = {}): Buffer {
  const locals: Buffer[] = [];
  const centrals: Buffer[] = [];
  let offset = 0;

  for (const entry of entries) {
    const body = entry.deflate ? deflateRawSync(entry.data) : entry.data;
    const method = entry.method ?? (entry.deflate ? 8 : 0);
    const name = Buffer.from(entry.name, 'utf8');

    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0, 6);
    local.writeUInt16LE(method, 8);
    local.writeUInt32LE(0, 10);
    local.writeUInt32LE(0, 14);
    local.writeUInt32LE(body.length, 18);
    local.writeUInt32LE(entry.declaredSize ?? entry.data.length, 22);
    local.writeUInt16LE(name.length, 26);
    local.writeUInt16LE(0, 28);

    const extra = entry.zip64Offset ? Buffer.alloc(4 + 8) : Buffer.alloc(0);
    if (entry.zip64Offset) {
      extra.writeUInt16LE(0x0001, 0);
      extra.writeUInt16LE(8, 2);
      extra.writeBigUInt64LE(BigInt(offset), 4);
    }

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0, 8);
    central.writeUInt16LE(method, 10);
    central.writeUInt32LE(0, 12);
    central.writeUInt32LE(0, 16);
    central.writeUInt32LE(body.length, 20);
    central.writeUInt32LE(entry.declaredSize ?? entry.data.length, 24);
    central.writeUInt16LE(name.length, 28);
    central.writeUInt16LE(extra.length, 30);
    central.writeUInt16LE(0, 32);
    central.writeUInt16LE(0, 34);
    central.writeUInt16LE(0, 36);
    central.writeUInt32LE(0, 38);
    central.writeUInt32LE(entry.zip64Offset ? 0xffffffff : offset, 42);

    locals.push(Buffer.concat([local, name, body]));
    centrals.push(Buffer.concat([central, name, extra]));
    offset += 30 + name.length + body.length;
  }

  const directory = Buffer.concat(centrals);

  if (options.zip64) {
    const zip64Offset = offset + directory.length;
    const zip64Eocd = Buffer.alloc(56);
    zip64Eocd.writeUInt32LE(0x06064b50, 0);
    zip64Eocd.writeBigUInt64LE(44n, 4);
    zip64Eocd.writeUInt16LE(45, 12);
    zip64Eocd.writeUInt16LE(45, 14);
    zip64Eocd.writeUInt32LE(0, 16);
    zip64Eocd.writeUInt32LE(0, 20);
    zip64Eocd.writeBigUInt64LE(BigInt(entries.length), 24);
    zip64Eocd.writeBigUInt64LE(BigInt(entries.length), 32);
    zip64Eocd.writeBigUInt64LE(BigInt(directory.length), 40);
    zip64Eocd.writeBigUInt64LE(BigInt(offset), 48);

    const locator = Buffer.alloc(20);
    locator.writeUInt32LE(0x07064b50, 0);
    locator.writeUInt32LE(0, 4);
    locator.writeBigUInt64LE(BigInt(zip64Offset), 8);
    locator.writeUInt32LE(1, 16);

    const eocd = Buffer.alloc(22);
    eocd.writeUInt32LE(0x06054b50, 0);
    eocd.writeUInt16LE(0xffff, 8);
    eocd.writeUInt16LE(0xffff, 10);
    eocd.writeUInt32LE(0xffffffff, 12);
    eocd.writeUInt32LE(0xffffffff, 16);

    return Buffer.concat([...locals, directory, zip64Eocd, locator, eocd]);
  }

  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(directory.length, 12);
  eocd.writeUInt32LE(offset, 16);

  return Buffer.concat([...locals, directory, eocd]);
}

const documents: Entry[] = [
  { name: 'GHSA-aaaa-bbbb-cccc.json', data: Buffer.from(JSON.stringify({ id: 'GHSA-aaaa-bbbb-cccc' })) },
  { name: 'GHSA-dddd-eeee-ffff.json', data: Buffer.from(JSON.stringify({ id: 'GHSA-dddd-eeee-ffff' })), deflate: true },
  { name: 'sub/dir/nested.json', data: Buffer.from('{"id":"NESTED"}') },
];

describe('zip reading', () => {
  let root: string;

  beforeAll(async () => {
    root = await mkdtemp(join(tmpdir(), 'arniko-deps-zip-'));
  });

  afterAll(async () => {
    await rm(root, { recursive: true, force: true });
  });

  it('reads stored and deflated entries', async () => {
    const path = join(root, 'plain.zip');
    await writeFile(path, writeZip(documents));
    const index = await indexZip(path);
    expect(index.entries.map((entry) => entry.name).sort()).toEqual([
      'GHSA-aaaa-bbbb-cccc.json',
      'GHSA-dddd-eeee-ffff.json',
      'sub/dir/nested.json',
    ]);

    const seen = new Map<string, string>();
    for await (const entry of iterateZip(path)) seen.set(entry.name, entry.data.toString('utf8'));
    expect(seen.get('GHSA-dddd-eeee-ffff.json')).toBe('{"id":"GHSA-dddd-eeee-ffff"}');
    expect(seen.get('sub/dir/nested.json')).toBe('{"id":"NESTED"}');
  });

  it('reads a Zip64 archive', async () => {
    const path = join(root, 'zip64.zip');
    await writeFile(path, writeZip(documents, { zip64: true }));
    const index = await indexZip(path);
    expect(index.entryCount).toBe(3);
    const first = index.entries[0];
    expect(first).toBeDefined();
    const data = await readZipEntry(path, first as NonNullable<typeof first>);
    expect(data.toString('utf8')).toContain('GHSA-aaaa-bbbb-cccc');
  });

  it('fails loudly on a file that is not an archive', async () => {
    const path = join(root, 'not-a-zip.zip');
    await writeFile(path, 'this is not a zip archive at all');
    await expect(indexZip(path)).rejects.toThrow(ZipFormatError);
  });

  it('fails loudly when an entry inflates to the wrong size', async () => {
    const path = join(root, 'short.zip');
    const archive = writeZip([
      { name: 'x.json', data: Buffer.from('{"id":"X"}'), deflate: true, declaredSize: 999 },
    ]);
    await writeFile(path, archive);
    const index = await indexZip(path);
    const entry = index.entries[0];
    expect(entry).toBeDefined();
    await expect(readZipEntry(path, entry as NonNullable<typeof entry>)).rejects.toThrow(ZipFormatError);
  });
});

describe('what the reader refuses', () => {
  let root: string;

  beforeAll(async () => {
    root = await mkdtemp(join(tmpdir(), 'arniko-deps-zip2-'));
  });

  afterAll(async () => {
    await rm(root, { recursive: true, force: true });
  });

  it('fails rather than skipping an entry it cannot decode', async () => {
    const path = join(root, 'bzip2.zip');
    await writeFile(
      path,
      writeZip([{ name: 'ok.json', data: Buffer.from('{"id":"OK"}') }, { name: 'odd.json', data: Buffer.from('x'), method: 12 }]),
    );
    const index = await indexZip(path);
    expect(index.unsupported).toHaveLength(1);
    await expect(async () => {
      for await (const entry of iterateZip(path)) void entry;
    }).rejects.toThrow(/cannot decode/);
  });

  it('follows a per-entry Zip64 extra field', async () => {
    const path = join(root, 'entry64.zip');
    await writeFile(
      path,
      writeZip([
        { name: 'first.json', data: Buffer.from('{"id":"ONE"}') },
        { name: 'second.json', data: Buffer.from('{"id":"TWO"}'), zip64Offset: true },
      ]),
    );
    const seen = new Map<string, string>();
    for await (const entry of iterateZip(path)) seen.set(entry.name, entry.data.toString('utf8'));
    expect(seen.get('second.json')).toBe('{"id":"TWO"}');
  });
});
