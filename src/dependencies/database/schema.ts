/**
 * The advisory database file: schema, version, and the connection loader.
 *
 * The schema version is a constant that everything which *derives* data from the
 * file checks. A database built by an older build has rows laid out by the old
 * rules — a different normalisation, a different severity precedence — and
 * reading it with the new code answers questions with stale derivations. The
 * version is therefore refused rather than migrated, and a refusal is reported
 * as an unreadable database, never as an empty one.
 */

import { createRequire } from 'node:module';
import type { DatabaseSync as DatabaseSyncType } from 'node:sqlite';

/**
 * Bump whenever a build-time derivation changes: name normalisation, severity
 * precedence, which parts of a record become rows, or what a source row records
 * about its own reliability (v2 added the contributed-advisory count and the
 * provenance of the read date; v3 added Maven, RubyGems and Packagist, folded
 * crates.io `_` into `-` and accepted OSV ecosystem suffixes; v4 dropped the
 * columns the matcher never reads — `name_raw`, `purl`, `ecosystem_specific` —
 * and the advisory index, so the bundled snapshot carries only what a scan
 * uses, and stopped ingesting RustSec's informational maintenance notices). A
 * rebuild test in `tests/dependencies/database.test.ts` asserts that a version
 * bump rejects an already-built file.
 */
export const DEPENDENCY_DB_SCHEMA_VERSION = 4;

export const DEPENDENCY_DB_FILE_NAME = 'arniko-advisories.sqlite';

export const SCHEMA = `
CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS source (
  ecosystem TEXT PRIMARY KEY,
  osv_ecosystem TEXT NOT NULL,
  url TEXT NOT NULL,
  licence TEXT NOT NULL,
  attribution TEXT NOT NULL,
  read_at TEXT NOT NULL,
  read_at_source TEXT NOT NULL,
  digest TEXT,
  records INTEGER NOT NULL,
  advisories INTEGER NOT NULL,
  rejected INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS advisory (
  id TEXT PRIMARY KEY,
  summary TEXT,
  severity TEXT NOT NULL,
  severity_source TEXT NOT NULL,
  severity_basis TEXT,
  published TEXT,
  modified TEXT,
  withdrawn TEXT,
  aliases TEXT NOT NULL,
  reference_urls TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS affected (
  advisory_id TEXT NOT NULL,
  ecosystem TEXT NOT NULL,
  name_norm TEXT NOT NULL,
  ranges TEXT NOT NULL,
  versions TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_affected_lookup ON affected(ecosystem, name_norm);
`;

const nodeRequire = createRequire(import.meta.url);
let databaseSyncCtor: (new (path: string) => DatabaseSyncType) | null | undefined;

/**
 * `node:sqlite` is loaded lazily through `createRequire`, for the same two
 * reasons the code graph store does it: Vite rewrites `node:` imports against a
 * builtin list that predates the module, and Arniko still supports Node 20 where
 * it does not exist. A missing builtin must not break importing the CLI.
 */
export function loadDatabaseSync(): new (path: string) => DatabaseSyncType {
  if (databaseSyncCtor === undefined) {
    try {
      const mod = nodeRequire('node:sqlite') as { DatabaseSync: new (path: string) => DatabaseSyncType };
      databaseSyncCtor = mod.DatabaseSync;
    } catch {
      databaseSyncCtor = null;
    }
  }
  if (!databaseSyncCtor) {
    throw new Error(
      `the dependency matcher needs \`node:sqlite\` (Node 22.13+, or 22.5+ with --experimental-sqlite); this process is ${process.version}`,
    );
  }
  return databaseSyncCtor;
}

/** False on Node versions without `node:sqlite`, where no advisory database can be read. */
export function sqliteAvailable(): boolean {
  try {
    loadDatabaseSync();
    return true;
  } catch {
    return false;
  }
}
