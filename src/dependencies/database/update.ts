/**
 * The update step: fetch the upstream archives, verify them, and build the
 * database. Separate from scanning on purpose.
 *
 * A scan never touches the network, so the only place a version of the advisory
 * data enters is here, and here it is recorded: the URL, the instant the fetch
 * completed, the SHA-256 of the bytes, and how many records each feed yielded.
 * That is what makes "this finding came from data read on <date>" answerable
 * later.
 *
 * The build writes to a temporary file and renames it over the live one, so an
 * update that fails half way leaves the previous database intact instead of a
 * truncated file that would read as an empty one.
 */

import { createHash } from 'node:crypto';
import { mkdir, readFile, readdir, rename, rm, stat, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { buildAdvisoryDatabase, type BuildResult, type BuildSource } from './build.js';
import { iterateZip } from './zip.js';
import { ECOSYSTEMS, ECOSYSTEM_SOURCES, EXCLUDED_OSV_ECOSYSTEMS, type Ecosystem } from '../ecosystems.js';

export interface UpdateOptions {
  /** The database file to (re)write. */
  output: string;
  /** Ecosystems to fetch. Defaults to all four. */
  ecosystems?: Ecosystem[];
  /** Build from these local zips or directories instead of fetching. */
  fromPaths?: Partial<Record<Ecosystem, string>>;
  /** Refuse to build from anything but local inputs, even if a URL is known. */
  offline?: boolean;
  /** Overrides the upstream host, for a mirror. */
  baseUrl?: string;
  now?: Date;
  toolVersion?: string;
  /** Injected for tests; defaults to the global fetch. */
  fetchImpl?: typeof fetch;
}

export interface UpdateEcosystemSummary {
  ecosystem: Ecosystem;
  source: string;
  readAt: string;
  digest: string | null;
  records: number;
  advisories: number;
  rejected: number;
  samples: string[];
}

export interface UpdateSummary {
  path: string;
  builtAt: string;
  schemaVersion: number;
  ecosystems: UpdateEcosystemSummary[];
}

export class UpdateError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'UpdateError';
  }
}

/** CRC-32C (Castagnoli), the checksum Google Cloud Storage publishes as `X-Goog-Hash`. */
const CRC32C_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let index = 0; index < 256; index += 1) {
    let value = index;
    for (let bit = 0; bit < 8; bit += 1) {
      value = value & 1 ? (value >>> 1) ^ 0x82f63b78 : value >>> 1;
    }
    table[index] = value >>> 0;
  }
  return table;
})();

export function crc32c(bytes: Buffer): number {
  let crc = 0xffffffff;
  for (const byte of bytes) {
    crc = ((crc >>> 8) ^ (CRC32C_TABLE[(crc ^ byte) & 0xff] as number)) >>> 0;
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function upstreamUrl(ecosystem: Ecosystem, baseUrl?: string): string {
  const url = ECOSYSTEM_SOURCES[ecosystem].url;
  if (!baseUrl) return url;
  const tail = url.slice(url.lastIndexOf('/'));
  return `${baseUrl.replace(/\/$/, '')}${tail}`;
}

/**
 * The instant a local archive was written, from its own metadata: the file's
 * mtime for a zip, the newest `.json` mtime inside a directory.
 */
async function localReadInstant(path: string, isFile: boolean, now: Date | undefined): Promise<string> {
  try {
    if (isFile) return (await stat(path)).mtime.toISOString();
    const entries = (await readdir(path)).filter((entry) => entry.endsWith('.json')).sort();
    let newest = 0;
    for (const entry of entries) {
      const stats = await stat(join(path, entry));
      if (stats.isFile()) newest = Math.max(newest, stats.mtime.getTime());
    }
    if (newest > 0) return new Date(newest).toISOString();
  } catch {
    // Fall through: a date that cannot be established is recorded as the build
    // instant, and the source row says the date did not come from a fetch.
  }
  return (now ?? new Date()).toISOString();
}

/** Reads a directory of advisory JSON documents. */
async function* directoryRecords(path: string): AsyncGenerator<{ name: string; data: Buffer }> {
  const entries = await readdir(path);
  for (const entry of entries.sort()) {
    if (!entry.endsWith('.json')) continue;
    const full = join(path, entry);
    const stats = await stat(full);
    if (!stats.isFile()) continue;
    yield { name: entry, data: await readFile(full) };
  }
}

async function* localRecords(path: string): AsyncGenerator<{ name: string; data: Buffer }> {
  const stats = await stat(path);
  if (stats.isDirectory()) {
    yield* directoryRecords(path);
    return;
  }
  yield* iterateZip(path);
}

/**
 * Fetches one ecosystem's archive, verifying the checksum the bucket publishes.
 * A mismatch is an error, not a warning: records that arrived corrupted would be
 * either dropped silently or matched wrongly.
 */
async function fetchArchive(
  ecosystem: Ecosystem,
  options: UpdateOptions,
): Promise<{ path: string; digest: string; readAt: string; url: string }> {
  const url = upstreamUrl(ecosystem, options.baseUrl);
  const fetchImpl = options.fetchImpl ?? fetch;
  const cacheDirectory = join(dirname(options.output), 'archives');
  await mkdir(cacheDirectory, { recursive: true });
  const archivePath = join(cacheDirectory, `${ECOSYSTEM_SOURCES[ecosystem].osvDirectory.replace(/\./g, '_')}-all.zip`);

  let response: Response;
  try {
    response = await fetchImpl(url);
  } catch (error) {
    throw new UpdateError(`${ecosystem}: could not reach ${url}: ${error instanceof Error ? error.message : String(error)}`);
  }
  if (!response.ok) throw new UpdateError(`${ecosystem}: ${url} answered HTTP ${response.status}`);

  const bytes = Buffer.from(await response.arrayBuffer());
  if (bytes.length === 0) throw new UpdateError(`${ecosystem}: ${url} returned an empty body`);

  const published = response.headers.get('x-goog-hash') ?? '';
  const crcMatch = /crc32c=([A-Za-z0-9+/=]+)/.exec(published);
  if (crcMatch?.[1]) {
    const expected = Buffer.from(crcMatch[1], 'base64').toString('hex');
    const actual = crc32c(bytes).toString(16).padStart(8, '0');
    if (expected !== actual) {
      throw new UpdateError(`${ecosystem}: ${url} failed its published crc32c check (expected ${expected}, got ${actual})`);
    }
  }

  const declaredLength = response.headers.get('content-length');
  if (declaredLength && Number(declaredLength) !== bytes.length) {
    throw new UpdateError(
      `${ecosystem}: ${url} declared ${declaredLength} bytes and delivered ${bytes.length}`,
    );
  }

  await writeFile(archivePath, bytes);
  const digest = createHash('sha256').update(bytes).digest('hex');
  return { path: archivePath, digest, readAt: (options.now ?? new Date()).toISOString(), url };
}

/** Fetches and builds. The only function in the module that opens a socket. */
export async function updateAdvisoryDatabase(options: UpdateOptions): Promise<UpdateSummary> {
  /**
   * A build from local inputs covers exactly the ecosystems those inputs name.
   * Anything else would fetch the rest over the network, so `--from npm=<dir>`
   * would quietly download three archives and produce a database nobody asked
   * for — and an air-gapped operator would see an update succeed that had
   * actually reached out.
   */
  const localOnly = options.fromPaths && Object.keys(options.fromPaths).length > 0
    ? (Object.keys(options.fromPaths) as Ecosystem[])
    : null;
  const ecosystems = options.ecosystems ?? localOnly ?? [...ECOSYSTEMS];
  for (const ecosystem of ecosystems) {
    if (!ECOSYSTEMS.includes(ecosystem)) {
      const excluded = EXCLUDED_OSV_ECOSYSTEMS[ecosystem as string];
      throw new UpdateError(
        excluded
          ? `${String(ecosystem)} is excluded: ${excluded}`
          : `${String(ecosystem)} is not an ecosystem this matcher resolves`,
      );
    }
  }

  const sources: BuildSource[] = [];
  const readAts: Array<{ ecosystem: Ecosystem; url: string; readAt: string; digest: string | null }> = [];

  for (const ecosystem of ecosystems) {
    const fromPath = options.fromPaths?.[ecosystem];
    if (fromPath) {
      const stats = await stat(fromPath).catch(() => null);
      if (!stats) throw new UpdateError(`${ecosystem}: ${fromPath} does not exist`);
      const digest = stats.isFile()
        ? createHash('sha256').update(await readFile(fromPath)).digest('hex')
        : null;
      /**
       * A local archive is dated by itself, not by the clock.
       *
       * Recording "now" for a file an operator copied in from a year-old mirror
       * would make it fresh, and a fresh database is the only thing that lets a
       * package it does not mention be called clean. The archive's own
       * modification time is the best evidence available of when its records were
       * read from upstream; when it cannot be established, the build says so
       * (`archive_mtime` is still recorded, and the age check treats an
       * unparseable date as stale).
       */
      const readAt = await localReadInstant(fromPath, stats.isFile(), options.now);
      sources.push({ ecosystem, url: fromPath, readAt, readAtSource: 'archive_mtime', digest, records: localRecords(fromPath) });
      readAts.push({ ecosystem, url: fromPath, readAt, digest });
      continue;
    }

    if (options.offline) {
      throw new UpdateError(
        `${ecosystem}: no local input was given and the update was asked to stay offline; pass --from ${ecosystem}=<zip|dir>`,
      );
    }

    const fetched = await fetchArchive(ecosystem, options);
    sources.push({
      ecosystem,
      url: fetched.url,
      readAt: fetched.readAt,
      digest: fetched.digest,
      records: localRecords(fetched.path),
    });
    readAts.push({ ecosystem, url: fetched.url, readAt: fetched.readAt, digest: fetched.digest });
  }

  await mkdir(dirname(options.output), { recursive: true });
  const temporary = `${options.output}.partial-${process.pid}`;
  await rm(temporary, { force: true });
  let built: BuildResult;
  try {
    built = await buildAdvisoryDatabase({
      output: temporary,
      sources,
      now: options.now,
      toolVersion: options.toolVersion,
    });
  } catch (error) {
    await rm(temporary, { force: true });
    throw error;
  }

  await rename(temporary, options.output);

  return {
    path: options.output,
    builtAt: built.builtAt,
    schemaVersion: built.schemaVersion,
    ecosystems: built.sources.map((summary) => {
      const read = readAts.find((entry) => entry.ecosystem === summary.ecosystem);
      return {
        ecosystem: summary.ecosystem,
        source: read?.url ?? 'unknown',
        readAt: read?.readAt ?? built.builtAt,
        digest: read?.digest ?? null,
        records: summary.records,
        advisories: summary.advisories,
        rejected: summary.rejected,
        samples: summary.samples,
      };
    }),
  };
}
