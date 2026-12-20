/**
 * A deterministic tar.gz writer and reader, with no dependency.
 *
 * Node has gzip in `node:zlib` and no tar at all, and a bundle has to be one
 * archive that can be copied across an air gap and rebuilt byte for byte. So
 * this module writes POSIX ustar itself: sorted entries, zeroed times and
 * owners, and a fixed mode. The gzip member Node produces has a zero mtime and
 * no file name, so the same entries give the same bytes on every run.
 *
 * The reader accepts only regular files. A symlink, hard link, device or
 * directory entry is refused with its type rather than skipped: an archive
 * that can plant a link is an archive that can write outside the directory it
 * is extracted into, and a bundle is exactly the untrusted input that must not.
 */

import { gzipSync, gunzipSync } from 'node:zlib';

const BLOCK = 512;
const NAME_MAX = 100;
const PREFIX_MAX = 155;

export class BundleArchiveError extends Error {
  readonly code: 'unreadable' | 'unsafe_path' | 'unsupported_entry' | 'too_large';

  constructor(code: BundleArchiveError['code'], message: string) {
    super(message);
    this.name = 'BundleArchiveError';
    this.code = code;
  }
}

/** One file to write. `path` is POSIX-relative; `data` is the exact bytes. */
export interface ArchiveEntry {
  path: string;
  data: Buffer;
  /** Permission bits. Defaults to 0o644. */
  mode?: number;
}

/** One file read back. */
export interface ArchiveReadEntry {
  path: string;
  data: Buffer;
  mode: number;
}

export interface WriteArchiveOptions {
  /** Gzip the tar. On by default; `false` writes a plain tar for a diff. */
  gzip?: boolean;
  /** The mtime every entry records. Zero by default, for reproducibility. */
  mtime?: number;
}

/**
 * The one form of a path this module writes or accepts.
 *
 * Absolute paths, `..`, empty segments and backslashes are refused. A bundle
 * path that could escape its extraction directory is not a bundle path.
 */
export function normaliseEntryPath(input: string): string {
  if (input.length === 0) throw new BundleArchiveError('unsafe_path', 'an archive entry has an empty path');
  if (input.includes('\0')) throw new BundleArchiveError('unsafe_path', `${input} contains a NUL byte`);
  if (input.includes('\\')) throw new BundleArchiveError('unsafe_path', `${input} uses a backslash; bundle paths are POSIX`);
  if (input.startsWith('/') || /^[A-Za-z]:/.test(input)) {
    throw new BundleArchiveError('unsafe_path', `${input} is absolute; bundle paths are relative`);
  }
  const segments = input.split('/').filter((segment) => segment !== '' && segment !== '.');
  if (segments.includes('..')) throw new BundleArchiveError('unsafe_path', `${input} climbs out of the bundle with '..'`);
  if (segments.length === 0) throw new BundleArchiveError('unsafe_path', `${input} names no file`);
  return segments.join('/');
}

function writeOctal(buffer: Buffer, value: number, offset: number, length: number): void {
  const text = value.toString(8);
  if (text.length > length - 1) {
    throw new BundleArchiveError('too_large', `${value} does not fit in a ${length}-byte tar field`);
  }
  buffer.write(text.padStart(length - 1, '0'), offset, length - 1, 'ascii');
  buffer[offset + length - 1] = 0;
}

function readOctal(buffer: Buffer, offset: number, length: number): number {
  const text = buffer.toString('ascii', offset, offset + length).replace(/\0.*$/s, '').trim();
  if (text === '') return 0;
  if (!/^[0-7]+$/.test(text)) throw new BundleArchiveError('unreadable', `tar field '${text}' is not octal`);
  return Number.parseInt(text, 8);
}

function writeString(buffer: Buffer, value: string, offset: number, length: number): void {
  const bytes = Buffer.from(value, 'utf8');
  if (bytes.length > length) throw new BundleArchiveError('too_large', `'${value}' does not fit in a ${length}-byte tar field`);
  bytes.copy(buffer, offset);
}

function readString(buffer: Buffer, offset: number, length: number): string {
  const slice = buffer.subarray(offset, offset + length);
  const end = slice.indexOf(0);
  return slice.subarray(0, end === -1 ? slice.length : end).toString('utf8');
}

function splitName(path: string): { name: string; prefix: string } {
  if (Buffer.byteLength(path, 'utf8') <= NAME_MAX) return { name: path, prefix: '' };
  for (let at = path.lastIndexOf('/'); at > 0; at = path.lastIndexOf('/', at - 1)) {
    const prefix = path.slice(0, at);
    const name = path.slice(at + 1);
    if (Buffer.byteLength(name, 'utf8') <= NAME_MAX && Buffer.byteLength(prefix, 'utf8') <= PREFIX_MAX) {
      return { name, prefix };
    }
  }
  throw new BundleArchiveError('too_large', `${path} is too long for a ustar header`);
}

function header(entry: ArchiveEntry, mtime: number): Buffer {
  const { path } = entry;
  const { name, prefix } = splitName(path);
  const buffer = Buffer.alloc(BLOCK, 0);
  writeString(buffer, name, 0, NAME_MAX);
  writeOctal(buffer, entry.mode ?? 0o644, 100, 8);
  writeOctal(buffer, 0, 108, 8); // uid
  writeOctal(buffer, 0, 116, 8); // gid
  writeOctal(buffer, entry.data.length, 124, 12);
  writeOctal(buffer, mtime, 136, 12);
  buffer.fill(0x20, 148, 156); // checksum field is spaces while the sum is computed
  buffer.write('0', 156, 1, 'ascii'); // regular file
  buffer.write('ustar', 257, 6, 'ascii'); // magic and NUL
  buffer.write('00', 263, 2, 'ascii'); // version
  writeString(buffer, 'root', 265, 32);
  writeString(buffer, 'root', 297, 32);
  if (prefix !== '') writeString(buffer, prefix, 345, PREFIX_MAX);

  let sum = 0;
  for (const byte of buffer) sum += byte;
  buffer.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148, 8, 'ascii');
  return buffer;
}

function padding(size: number): number {
  const rest = size % BLOCK;
  return rest === 0 ? 0 : BLOCK - rest;
}

/** Sorted, deduplicated, deterministic tar (optionally gzipped). */
export function writeArchive(entries: readonly ArchiveEntry[], options: WriteArchiveOptions = {}): Buffer {
  const normalised = entries.map((entry) => ({ ...entry, path: normaliseEntryPath(entry.path) }));
  normalised.sort((left, right) => (left.path < right.path ? -1 : left.path > right.path ? 1 : 0));
  for (let index = 1; index < normalised.length; index += 1) {
    if (normalised[index - 1]?.path === normalised[index]?.path) {
      throw new BundleArchiveError('unsafe_path', `${normalised[index]?.path} appears twice in the archive`);
    }
  }

  const mtime = options.mtime ?? 0;
  const blocks: Buffer[] = [];
  for (const entry of normalised) {
    blocks.push(header(entry, mtime));
    blocks.push(entry.data);
    const pad = padding(entry.data.length);
    if (pad > 0) blocks.push(Buffer.alloc(pad, 0));
  }
  blocks.push(Buffer.alloc(BLOCK * 2, 0));
  const tar = Buffer.concat(blocks);
  return options.gzip === false ? tar : gzipSync(tar, { level: 9 });
}

function isGzip(input: Buffer): boolean {
  return input.length >= 2 && input[0] === 0x1f && input[1] === 0x8b;
}

/**
 * Every regular file in the archive, in stored order.
 *
 * The whole archive is held in memory. A bundle is an install artifact, not a
 * stream, and the signature check has to see the manifest before any file is
 * trusted anyway.
 */
export function readArchive(input: Buffer): ArchiveReadEntry[] {
  let tar: Buffer;
  try {
    tar = isGzip(input) ? gunzipSync(input) : input;
  } catch (error) {
    throw new BundleArchiveError('unreadable', `the archive is not readable gzip: ${error instanceof Error ? error.message : String(error)}`);
  }

  const entries: ArchiveReadEntry[] = [];
  const seen = new Set<string>();
  let offset = 0;
  let zeroBlocks = 0;
  while (offset + BLOCK <= tar.length) {
    const block = tar.subarray(offset, offset + BLOCK);
    offset += BLOCK;
    if (block.every((byte) => byte === 0)) {
      zeroBlocks += 1;
      if (zeroBlocks >= 2) break;
      continue;
    }
    if (zeroBlocks > 0) throw new BundleArchiveError('unreadable', 'a tar header follows an end-of-archive block');

    const stored = block.toString('ascii', 148, 156).replace(/\0.*$/s, '').trim();
    let sum = 0;
    for (let index = 0; index < BLOCK; index += 1) {
      sum += index >= 148 && index < 156 ? 0x20 : (block[index] ?? 0);
    }
    if (!/^[0-7]+$/.test(stored) || Number.parseInt(stored, 8) !== sum) {
      throw new BundleArchiveError('unreadable', 'a tar header checksum does not match its bytes');
    }

    const name = readString(block, 0, NAME_MAX);
    const prefix = readString(block, 345, PREFIX_MAX);
    const path = normaliseEntryPath(prefix === '' ? name : `${prefix}/${name}`);
    const type = String.fromCharCode(block[156] ?? 0);
    if (type !== '0' && type !== '\0') {
      throw new BundleArchiveError('unsupported_entry', `${path} is a tar entry of type '${type}', and a bundle holds regular files only`);
    }
    const size = readOctal(block, 124, 12);
    if (offset + size > tar.length) throw new BundleArchiveError('unreadable', `${path} is truncated`);
    const data = Buffer.from(tar.subarray(offset, offset + size));
    offset += size + padding(size);
    if (seen.has(path)) throw new BundleArchiveError('unsafe_path', `${path} appears twice in the archive`);
    seen.add(path);
    entries.push({ path, data, mode: readOctal(block, 100, 8) });
  }
  if (entries.length === 0) throw new BundleArchiveError('unreadable', 'the archive holds no files');
  return entries;
}
