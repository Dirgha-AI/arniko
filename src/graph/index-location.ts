/**
 * Where the graph index lives.
 *
 * One rule, and every command honours it: the index belongs to the repository
 * it indexes, not to the shell that happened to run last. Its root defaults to
 * `<target>/.arniko`, so `graph build --target src` writes
 * `src/.arniko/graph.db` and `graph trace --target src` reads that same file
 * instead of resolving `./.arniko` against the working directory. A scan of a
 * directory reuses the index a build of that directory produced, because both
 * go through this function.
 *
 * The working directory is allowed to matter in exactly one place: an explicit
 * root — `--graph-index <dir>`, `--db <file>`, or `ARNIKO_GRAPH_INDEX` — is
 * resolved against it, the way every other relative path on a command line is.
 */

import path from 'node:path';

/** Directory Arniko keeps its index under, beside the code it indexes. */
export const GRAPH_INDEX_DIR = '.arniko';

/** The index file inside a root. */
export const GRAPH_DB_FILE = 'graph.db';

/** An explicit index root, for callers that need the file out of the code tree. */
export const GRAPH_INDEX_ENV = 'ARNIKO_GRAPH_INDEX';

export interface IndexLocationOptions {
  /** The repository being indexed. Absolute, or resolved against the cwd. */
  root: string;
  /** An explicit index file. Wins over every root. */
  db?: string | null;
  /** An explicit index directory. Wins over the environment and the default. */
  indexRoot?: string | null;
  /** The environment to read `ARNIKO_GRAPH_INDEX` from. */
  env?: NodeJS.ProcessEnv;
}

export interface IndexLocation {
  /** The SQLite file to write and read. */
  dbPath: string;
  /** The directory holding it. */
  indexRoot: string;
}

/**
 * The index file for a repository.
 *
 * Precedence: an explicit file, then an explicit root, then
 * `ARNIKO_GRAPH_INDEX`, then `<root>/.arniko`.
 */
export function indexLocation(options: IndexLocationOptions): IndexLocation {
  const env = options.env ?? process.env;

  const db = options.db?.trim();
  if (db) {
    const dbPath = path.resolve(db);
    return { dbPath, indexRoot: path.dirname(dbPath) };
  }

  const requested = options.indexRoot?.trim() || env[GRAPH_INDEX_ENV]?.trim();
  const indexRoot = requested ? path.resolve(requested) : path.join(path.resolve(options.root), GRAPH_INDEX_DIR);
  return { dbPath: path.join(indexRoot, GRAPH_DB_FILE), indexRoot };
}
