/**
 * A minimal ZIP reader for the upstream advisory archives.
 *
 * Node has no archive reader in its standard library, and the upstream bucket
 * ships one `all.zip` per ecosystem — npm's is 212 MB with more than 65,535
 * entries, so it is a Zip64 archive. This reader walks the central directory at
 * the end of the file (following the Zip64 records when the 32-bit fields are
 * saturated), then reads each entry's own local header to find its data. Only
 * `stored` and `deflate` entries occur in the upstream archives and only those
 * are accepted; anything else is reported rather than silently skipped.
 */

import { open } from 'node:fs/promises';
import { inflateRawSync } from 'node:zlib';

const EOCD_SIGNATURE = 0x06054b50;
const ZIP64_LOCATOR_SIGNATURE = 0x07064b50;
const ZIP64_EOCD_SIGNATURE = 0x06064b50;
const CENTRAL_SIGNATURE = 0x02014b50;
const LOCAL_SIGNATURE = 0x04034b50;
const MAX_COMMENT = 0xffff;

export interface ZipEntry {
  name: string;
  compressedSize: number;
  uncompressedSize: number;
  method: number;
  localHeaderOffset: number;
}

export interface ZipIndex {
  entryCount: number;
  entries: ZipEntry[];
  /** Entries whose compression method this reader cannot decode. */
  unsupported: string[];
}

export class ZipFormatError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ZipFormatError';
  }
}

async function readAt(handle: Awaited<ReturnType<typeof open>>, offset: number, length: number): Promise<Buffer> {
  const buffer = Buffer.alloc(length);
  const { bytesRead } = await handle.read(buffer, 0, length, offset);
  return buffer.subarray(0, bytesRead);
}

async function readAtBig(
  handle: Awaited<ReturnType<typeof open>>,
  offset: number,
  length: number,
): Promise<Buffer> {
  if (offset <= Number.MAX_SAFE_INTEGER) return readAt(handle, offset, length);
  throw new ZipFormatError(`archive offset ${offset} is beyond what this reader supports`);
}

interface Zip64Extra {
  uncompressedSize?: number;
  compressedSize?: number;
  localHeaderOffset?: number;
}

/** The Zip64 extended-information field, whose members appear only where the 32-bit field is saturated. */
function parseZip64Extra(extra: Buffer, needs: { size: boolean; offset: boolean }): Zip64Extra {
  const result: Zip64Extra = {};
  let cursor = 0;
  while (cursor + 4 <= extra.length) {
    const id = extra.readUInt16LE(cursor);
    const length = extra.readUInt16LE(cursor + 2);
    const body = extra.subarray(cursor + 4, cursor + 4 + length);
    if (id === 0x0001) {
      let at = 0;
      if (needs.size) {
        if (at + 8 > body.length) return result;
        result.uncompressedSize = Number(body.readBigUInt64LE(at));
        at += 8;
        if (at + 8 > body.length) return result;
        result.compressedSize = Number(body.readBigUInt64LE(at));
        at += 8;
      }
      if (needs.offset) {
        if (at + 8 > body.length) return result;
        result.localHeaderOffset = Number(body.readBigUInt64LE(at));
      }
      return result;
    }
    cursor += 4 + length;
  }
  return result;
}

/** Indexes an archive's central directory without decompressing anything. */
export async function indexZip(path: string): Promise<ZipIndex> {
  const handle = await open(path, 'r');
  try {
    const { size } = await handle.stat();
    if (size < 22) throw new ZipFormatError(`${path} is too small to be a zip archive`);

    const tailLength = Math.min(size, MAX_COMMENT + 22);
    const tail = await readAt(handle, size - tailLength, tailLength);
    let eocdAt = -1;
    for (let offset = tail.length - 22; offset >= 0; offset -= 1) {
      if (tail.readUInt32LE(offset) === EOCD_SIGNATURE) {
        eocdAt = offset;
        break;
      }
    }
    if (eocdAt < 0) throw new ZipFormatError(`${path} has no end-of-central-directory record`);

    let entryCount = tail.readUInt16LE(eocdAt + 10);
    let directorySize = tail.readUInt32LE(eocdAt + 12);
    let directoryOffset = tail.readUInt32LE(eocdAt + 16);

    if (entryCount === 0xffff || directorySize === 0xffffffff || directoryOffset === 0xffffffff) {
      const locatorAt = size - tailLength + eocdAt - 20;
      if (locatorAt < 0) throw new ZipFormatError(`${path} says Zip64 but has no locator record`);
      const locator = await readAt(handle, locatorAt, 20);
      if (locator.length < 20 || locator.readUInt32LE(0) !== ZIP64_LOCATOR_SIGNATURE) {
        throw new ZipFormatError(`${path} says Zip64 but its locator record is missing`);
      }
      const zip64Offset = Number(locator.readBigUInt64LE(8));
      const zip64 = await readAtBig(handle, zip64Offset, 56);
      if (zip64.length < 56 || zip64.readUInt32LE(0) !== ZIP64_EOCD_SIGNATURE) {
        throw new ZipFormatError(`${path} has a Zip64 locator but no Zip64 directory record`);
      }
      entryCount = Number(zip64.readBigUInt64LE(32));
      directorySize = Number(zip64.readBigUInt64LE(40));
      directoryOffset = Number(zip64.readBigUInt64LE(48));
    }

    const directory = await readAtBig(handle, directoryOffset, directorySize);
    const entries: ZipEntry[] = [];
    const unsupported: string[] = [];
    let cursor = 0;
    for (let index = 0; index < entryCount; index += 1) {
      if (cursor + 46 > directory.length) throw new ZipFormatError(`${path} central directory ends early`);
      if (directory.readUInt32LE(cursor) !== CENTRAL_SIGNATURE) {
        throw new ZipFormatError(`${path} central directory entry ${index} has a bad signature`);
      }
      const method = directory.readUInt16LE(cursor + 10);
      const compressed = directory.readUInt32LE(cursor + 20);
      const uncompressed = directory.readUInt32LE(cursor + 24);
      const nameLength = directory.readUInt16LE(cursor + 28);
      const extraLength = directory.readUInt16LE(cursor + 30);
      const commentLength = directory.readUInt16LE(cursor + 32);
      let localHeaderOffset = directory.readUInt32LE(cursor + 42);
      const name = directory.subarray(cursor + 46, cursor + 46 + nameLength).toString('utf8');
      const extra = directory.subarray(cursor + 46 + nameLength, cursor + 46 + nameLength + extraLength);
      let entryCompressed = compressed;
      let entryUncompressed = uncompressed;

      const needs64 =
        compressed === 0xffffffff || uncompressed === 0xffffffff || localHeaderOffset === 0xffffffff;
      if (needs64) {
        const zip64 = parseZip64Extra(extra, {
          size: compressed === 0xffffffff || uncompressed === 0xffffffff,
          offset: localHeaderOffset === 0xffffffff,
        });
        if (zip64.uncompressedSize !== undefined) entryUncompressed = zip64.uncompressedSize;
        if (zip64.compressedSize !== undefined) entryCompressed = zip64.compressedSize;
        if (zip64.localHeaderOffset !== undefined) localHeaderOffset = zip64.localHeaderOffset;
      }

      if (!name.endsWith('/')) {
        if (method === 0 || method === 8) {
          entries.push({
            name,
            compressedSize: entryCompressed,
            uncompressedSize: entryUncompressed,
            method,
            localHeaderOffset,
          });
        } else {
          unsupported.push(`${name}: compression method ${method}`);
        }
      }
      cursor += 46 + nameLength + extraLength + commentLength;
    }

    return { entryCount: entries.length, entries, unsupported };
  } finally {
    await handle.close();
  }
}

/** The decompressed bytes of one indexed entry. */
export async function readZipEntry(path: string, entry: ZipEntry): Promise<Buffer> {
  const handle = await open(path, 'r');
  try {
    const header = await readAt(handle, entry.localHeaderOffset, 30);
    if (header.length < 30 || header.readUInt32LE(0) !== LOCAL_SIGNATURE) {
      throw new ZipFormatError(`${entry.name}: no local file header at ${entry.localHeaderOffset}`);
    }
    const nameLength = header.readUInt16LE(26);
    const extraLength = header.readUInt16LE(28);
    const dataOffset = entry.localHeaderOffset + 30 + nameLength + extraLength;
    const data = await readAtBig(handle, dataOffset, entry.compressedSize);
    if (entry.method === 0) return data;
    const inflated = inflateRawSync(data);
    if (entry.uncompressedSize !== 0 && inflated.length !== entry.uncompressedSize) {
      throw new ZipFormatError(
        `${entry.name}: inflated to ${inflated.length} bytes, the directory says ${entry.uncompressedSize}`,
      );
    }
    return inflated;
  } finally {
    await handle.close();
  }
}

/**
 * Every entry of an archive, decompressed, in central-directory order.
 *
 * An entry whose compression method this reader cannot decode throws rather than
 * being skipped. Skipping is how a feed loses records silently: the build would
 * record a smaller count, the freshness check would pass, and the missing
 * advisories would become false negatives. The upstream archives are stored and
 * deflated, so a method this reader does not handle means the reader is wrong,
 * and that is worth failing on.
 */
export async function* iterateZip(path: string): AsyncGenerator<{ name: string; data: Buffer }> {
  const index = await indexZip(path);
  if (index.unsupported.length > 0) {
    throw new ZipFormatError(
      `${path} holds ${index.unsupported.length} entries this reader cannot decode (${index.unsupported
        .slice(0, 3)
        .join('; ')}), so reading it would lose records`,
    );
  }
  for (const entry of index.entries) {
    yield { name: entry.name, data: await readZipEntry(path, entry) };
  }
}
