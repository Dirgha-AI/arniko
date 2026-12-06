/**
 * A deterministic ZIP writer for export bundles.
 *
 * Node has no ZIP writer and this module takes no dependency for one. The
 * format written here is the common subset every reader accepts: deflate
 * entries, UTF-8 names, no extra fields and no Zip64. Timestamps are fixed at
 * 1980-01-01, so two bundles over one document are byte-identical.
 *
 * Refusing is part of the contract. A name that could escape the archive, a
 * duplicate name, or a size the small format cannot express raises rather than
 * producing a file that a reader would open wrongly.
 */

import { deflateRawSync } from 'node:zlib';

const LOCAL_SIGNATURE = 0x04034b50;
const CENTRAL_SIGNATURE = 0x02014b50;
const EOCD_SIGNATURE = 0x06054b50;
const VERSION_NEEDED = 20;
const UTF8_FLAG = 0x0800;
const DEFLATE = 8;
/** 1980-01-01, the earliest DOS date. Fixed so the archive stays reproducible. */
const DOS_DATE = 0x0021;
const DOS_TIME = 0;
const UINT32_MAX = 0xffffffff;
const UINT16_MAX = 0xffff;

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let index = 0; index < 256; index += 1) {
    let value = index;
    for (let bit = 0; bit < 8; bit += 1) {
      value = value & 1 ? 0xedb88320 ^ (value >>> 1) : value >>> 1;
    }
    table[index] = value >>> 0;
  }
  return table;
})();

/** The standard CRC-32 of a buffer, as ZIP stores it. */
export function crc32(data: Buffer): number {
  let value = 0xffffffff;
  for (const byte of data) {
    value = (CRC_TABLE[(value ^ byte) & 0xff] as number) ^ (value >>> 8);
  }
  return (value ^ 0xffffffff) >>> 0;
}

export interface ZipInput {
  name: string;
  data: Buffer;
}

export class ZipWriteError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ZipWriteError';
  }
}

function checkName(name: string): Buffer {
  if (name === '') throw new ZipWriteError('a zip entry needs a name');
  if (name.startsWith('/') || name.includes('\\')) {
    throw new ZipWriteError(`zip entry '${name}' is not a relative POSIX path`);
  }
  if (name.split('/').some((segment) => segment === '..')) {
    throw new ZipWriteError(`zip entry '${name}' escapes the archive root`);
  }
  const encoded = Buffer.from(name, 'utf8');
  if (encoded.length > UINT16_MAX) throw new ZipWriteError(`zip entry name '${name}' is too long`);
  return encoded;
}

interface Prepared {
  name: Buffer;
  body: Buffer;
  crc: number;
  rawSize: number;
  offset: number;
}

/** Builds the archive. Entry order is the caller's, and is preserved. */
export function zipBuffer(entries: readonly ZipInput[]): Buffer {
  if (entries.length > UINT16_MAX) {
    throw new ZipWriteError(`${entries.length} entries is more than the archive format stores without Zip64`);
  }
  const seen = new Set<string>();
  const locals: Buffer[] = [];
  const prepared: Prepared[] = [];
  let offset = 0;

  for (const entry of entries) {
    if (seen.has(entry.name)) throw new ZipWriteError(`zip entry '${entry.name}' is recorded twice`);
    seen.add(entry.name);
    const name = checkName(entry.name);
    const body = deflateRawSync(entry.data, { level: 9 });
    if (body.length > UINT32_MAX || entry.data.length > UINT32_MAX || offset > UINT32_MAX) {
      throw new ZipWriteError(`zip entry '${entry.name}' is beyond the archive format's 32-bit limits`);
    }
    const crc = crc32(entry.data);

    const local = Buffer.alloc(30 + name.length);
    local.writeUInt32LE(LOCAL_SIGNATURE, 0);
    local.writeUInt16LE(VERSION_NEEDED, 4);
    local.writeUInt16LE(UTF8_FLAG, 6);
    local.writeUInt16LE(DEFLATE, 8);
    local.writeUInt16LE(DOS_TIME, 10);
    local.writeUInt16LE(DOS_DATE, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(body.length, 18);
    local.writeUInt32LE(entry.data.length, 22);
    local.writeUInt16LE(name.length, 26);
    local.writeUInt16LE(0, 28);
    name.copy(local, 30);

    locals.push(local, body);
    prepared.push({ name, body, crc, rawSize: entry.data.length, offset });
    offset += local.length + body.length;
  }

  const centralParts: Buffer[] = [];
  for (const entry of prepared) {
    const central = Buffer.alloc(46 + entry.name.length);
    central.writeUInt32LE(CENTRAL_SIGNATURE, 0);
    central.writeUInt16LE(VERSION_NEEDED, 4);
    central.writeUInt16LE(VERSION_NEEDED, 6);
    central.writeUInt16LE(UTF8_FLAG, 8);
    central.writeUInt16LE(DEFLATE, 10);
    central.writeUInt16LE(DOS_TIME, 12);
    central.writeUInt16LE(DOS_DATE, 14);
    central.writeUInt32LE(entry.crc, 16);
    central.writeUInt32LE(entry.body.length, 20);
    central.writeUInt32LE(entry.rawSize, 24);
    central.writeUInt16LE(entry.name.length, 28);
    central.writeUInt16LE(0, 30);
    central.writeUInt16LE(0, 32);
    central.writeUInt16LE(0, 34);
    central.writeUInt16LE(0, 36);
    central.writeUInt32LE(0, 38);
    central.writeUInt32LE(entry.offset, 42);
    entry.name.copy(central, 46);
    centralParts.push(central);
  }

  const directory = Buffer.concat(centralParts);
  if (directory.length > UINT32_MAX) throw new ZipWriteError('the central directory is too large for the archive format');
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(EOCD_SIGNATURE, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(prepared.length, 8);
  eocd.writeUInt16LE(prepared.length, 10);
  eocd.writeUInt32LE(directory.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...locals, directory, eocd]);
}
