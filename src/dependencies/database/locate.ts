/**
 * Where the advisory database comes from when the caller names none.
 *
 * The default install has to answer a dependency question with no setup step,
 * and the scan path must not open a socket. Both hold when a compact snapshot
 * of the OSV data ships with the package (`data/advisories/`) and is unpacked
 * once into the user's cache directory. The resolution order is:
 *
 * 1. a path the caller named (`--db`, or the scanner's `databasePath` config);
 * 2. `ARNIKO_ADVISORY_DB`;
 * 3. `~/.arniko/advisories.sqlite`, the file `arniko deps update` writes;
 * 4. the bundled snapshot, unpacked to `~/.arniko/bundled-advisories.sqlite`.
 *
 * The snapshot is Brotli-compressed: the advisory rows are mostly text, and
 * Brotli's static dictionary and context modelling halve the size gzip gives on
 * the same file (about 17 MiB against 34 MiB for the seven feeds), which is what
 * makes committing it to the package reasonable. Unpacking takes well under a
 * second and happens once per snapshot version.
 *
 * A database the operator updated wins over the bundled snapshot, because it is
 * newer by construction. A missing snapshot is reported as missing, never as an
 * empty database.
 */

import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { brotliDecompressSync } from 'node:zlib';

export const UPDATED_DATABASE_FILE = 'advisories.sqlite';
export const BUNDLED_SNAPSHOT_FILE = 'arniko-advisories.sqlite.br';
export const BUNDLED_CACHE_FILE = 'bundled-advisories.sqlite';

export interface DatabaseLocation {
  /** The database file to open, or null when none is available. */
  path: string | null;
  /** Which of the four answered. */
  source: 'flag' | 'environment' | 'updated' | 'bundled' | 'none';
  detail: string;
}

/** The package root, which holds `data/` in a checkout and in an install alike. */
function packageRoot(): string {
  return resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
}

/** `<package root>/data/advisories/arniko-advisories.sqlite.br`. */
export function bundledSnapshotPath(root: string = packageRoot()): string {
  return resolve(root, 'data', 'advisories', BUNDLED_SNAPSHOT_FILE);
}

/** The path `arniko deps update` writes when no `--db` is given. */
export function defaultDatabasePath(env: NodeJS.ProcessEnv = process.env, home: string = homedir()): string {
  return env['ARNIKO_ADVISORY_DB'] || join(home, '.arniko', UPDATED_DATABASE_FILE);
}

function unpack(snapshot: string, target: string): boolean {
  try {
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, brotliDecompressSync(readFileSync(snapshot)));
    return true;
  } catch {
    return false;
  }
}

function materialiseBundledSnapshot(
  root: string,
  home: string,
): { path: string | null; detail: string } {
  const snapshot = bundledSnapshotPath(root);
  if (!existsSync(snapshot)) {
    return {
      path: null,
      detail: `no advisory database at ${join(home, '.arniko', UPDATED_DATABASE_FILE)} and no bundled snapshot at ${snapshot}; run \`arniko deps update\` to build one`,
    };
  }
  const cache = join(home, '.arniko', BUNDLED_CACHE_FILE);
  try {
    if (existsSync(cache) && statSync(cache).mtimeMs >= statSync(snapshot).mtimeMs) {
      return { path: cache, detail: `bundled advisory snapshot unpacked at ${cache}` };
    }
  } catch {
    // Fall through and unpack again.
  }
  if (unpack(snapshot, cache)) {
    return { path: cache, detail: `bundled advisory snapshot unpacked at ${cache}` };
  }
  const fallback = join(tmpdir(), `arniko-${BUNDLED_CACHE_FILE}`);
  if (unpack(snapshot, fallback)) {
    return { path: fallback, detail: `bundled advisory snapshot unpacked at ${fallback}` };
  }
  return { path: null, detail: `the bundled advisory snapshot at ${snapshot} could not be unpacked` };
}

/**
 * Resolves the advisory database path.
 *
 * `explicit` is the caller's own choice: a string is used as given, `null`
 * means the caller asked for no database at all, and `undefined` asks for the
 * default resolution.
 */
export function resolveAdvisoryDatabasePath(
  explicit?: string | null,
  options: { env?: NodeJS.ProcessEnv; home?: string; root?: string } = {},
): DatabaseLocation {
  if (explicit === null) {
    return { path: null, source: 'none', detail: 'no advisory database path was given' };
  }
  if (explicit !== undefined) {
    return { path: explicit, source: 'flag', detail: `advisory database named by the caller: ${explicit}` };
  }
  const env = options.env ?? process.env;
  const home = options.home ?? homedir();
  const root = options.root ?? packageRoot();
  const fromEnv = env['ARNIKO_ADVISORY_DB'];
  if (fromEnv) {
    return { path: fromEnv, source: 'environment', detail: `advisory database from ARNIKO_ADVISORY_DB: ${fromEnv}` };
  }
  const updated = join(home, '.arniko', UPDATED_DATABASE_FILE);
  if (existsSync(updated)) {
    return { path: updated, source: 'updated', detail: `advisory database updated by arniko deps update: ${updated}` };
  }
  const bundled = materialiseBundledSnapshot(root, home);
  if (bundled.path !== null) return { path: bundled.path, source: 'bundled', detail: bundled.detail };
  return { path: null, source: 'none', detail: bundled.detail };
}
