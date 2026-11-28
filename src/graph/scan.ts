/**
 * Turning the code graph on for a scan.
 *
 * One place decides, so the CLI and the MCP server cannot disagree about
 * whether the graph ran or where its index is.
 *
 * The default is on when an index can be built: `node:sqlite` is present and
 * the scan has findings carrying locations. What makes that affordable is that
 * indexing is incremental — a repository already indexed pays only for the
 * files whose SHA changed — so the second scan of a tree costs a re-derive, not
 * a re-parse.
 */

import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { GRAPH_DB_FILE, GRAPH_INDEX_DIR, GRAPH_INDEX_ENV, indexLocation, type IndexLocation } from './index-location.js';
import { openGraphProvider, type GraphReachabilityProvider } from './provider.js';
import { sqliteAvailable } from './store.js';

export type { GraphReachabilityProvider } from './provider.js';

/** `on`, `off`, or the default. The flag wins; the environment comes next. */
export type GraphMode = 'on' | 'off' | 'auto';

/** Set to `0`/`off` to keep a scan from touching the graph index at all. */
export const GRAPH_ENV = 'ARNIKO_GRAPH';

const ON = new Set(['1', 'true', 'on', 'yes', 'all']);
const OFF = new Set(['0', 'false', 'off', 'no', 'none']);

/** Reads a flag or environment value; anything unrecognised means the default. */
export function graphMode(value: string | boolean | undefined): GraphMode {
  if (value === true) return 'on';
  if (value === false) return 'off';
  const text = (value ?? '').trim().toLowerCase();
  if (ON.has(text)) return 'on';
  if (OFF.has(text)) return 'off';
  return 'auto';
}

export interface GraphChoice {
  enabled: boolean;
  /** Why, in a finite vocabulary a log line can print: flag, environment, default, sqlite_missing. */
  reason: 'flag' | 'environment' | 'default' | 'sqlite_missing';
}

/**
 * Whether this run analyses reachability, and why.
 *
 * `--graph` is honoured even where SQLite is unavailable: the provider then
 * refuses with a reason every finding records, which is more useful to a reader
 * than silently not trying.
 */
export function resolveGraph(mode: GraphMode, env: NodeJS.ProcessEnv = process.env): GraphChoice {
  if (mode === 'off') return { enabled: false, reason: 'flag' };
  const fromEnv = graphMode(env[GRAPH_ENV]);
  if (mode === 'auto' && fromEnv === 'off') return { enabled: false, reason: 'environment' };
  if (mode === 'on' || fromEnv === 'on') return { enabled: true, reason: mode === 'on' ? 'flag' : 'environment' };
  return sqliteAvailable() ? { enabled: true, reason: 'default' } : { enabled: false, reason: 'sqlite_missing' };
}

export interface ScanGraphOptions {
  /** The repository being scanned, absolute. The index is keyed to it. */
  target: string;
  /** An explicit index root; otherwise `ARNIKO_GRAPH_INDEX`, otherwise `<target>/.arniko`. */
  indexRoot?: string | null;
  mode?: GraphMode;
  env?: NodeJS.ProcessEnv;
  full?: boolean;
}

/**
 * A path with its symlinks followed, falling back to the nearest ancestor that
 * exists for a path that is not there yet — which is the normal case for an
 * index directory before the first build.
 */
export function realPath(target: string): string {
  let current = path.resolve(target);
  const tail: string[] = [];
  for (;;) {
    try {
      const real = fs.realpathSync(current);
      return tail.length === 0 ? real : path.join(real, ...tail);
    } catch {
      const parent = path.dirname(current);
      // Nothing on this path exists: the lexical answer is the only one there is.
      if (parent === current) return path.resolve(target);
      tail.unshift(path.basename(current));
      current = parent;
    }
  }
}

/**
 * True when `child` is `parent` or sits under it, physically.
 *
 * Compared after following symlinks, because a scan target can be a link to the
 * directory that holds the cache, and segment by segment, because `..cache` is a
 * name and `../cache` is a directory above.
 */
export function isInside(child: string, parent: string): boolean {
  const rel = path.relative(realPath(parent), realPath(child));
  return rel === '' || (rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel));
}

/** Why a read-only caller could not index: its cache is inside the scan target. */
export const INDEX_INSIDE_TARGET = 'mcp_index_inside_target';

/** Where a read-only caller keeps its derived indexes, when it can have a home. */
export function graphCacheRoot(env: NodeJS.ProcessEnv = process.env): string {
  const configured = env['XDG_CACHE_HOME']?.trim();
  return configured ? path.resolve(configured) : path.join(os.homedir(), '.cache');
}

/**
 * The index for a caller that promised not to write in the analysed tree.
 *
 * The MCP tools are advertised read-only, so they cannot drop a database inside
 * the directory they were asked to read. They index into the user's own cache
 * directory instead — `$XDG_CACHE_HOME/arniko/graph`, else `~/.cache/...` — one
 * directory per target, which keeps repeated scans of the same tree incremental
 * without touching it.
 *
 * The cache and not the shared temp directory on purpose: a path under `os
 * .tmpdir()` is world-writable and predictable, so another local user could
 * create it first and leave a symlinked `graph.db` for this process to write
 * through. A directory only its owner can create has no such window.
 * `ARNIKO_GRAPH_INDEX` still wins, so a caller that wants both surfaces on one
 * index can say so.
 */
export function processIndexLocation(target: string, env: NodeJS.ProcessEnv = process.env): IndexLocation {
  if (env[GRAPH_INDEX_ENV]?.trim()) return indexLocation({ root: target, env });
  const key = createHash('sha256').update(path.resolve(target), 'utf8').digest('hex').slice(0, 16);
  return indexLocation({ root: target, indexRoot: path.join(graphCacheRoot(env), 'arniko', 'graph', key) });
}

/**
 * The index a `graph build` already wrote beside the code, if there is one.
 *
 * A scan uses it rather than deriving a second answer to the same question, and
 * it is the only case where the scan reads from inside the tree: the file is
 * already there because an operator asked for it there.
 */
function builtIndexInTree(target: string): string | null {
  const candidate = path.join(path.resolve(target), GRAPH_INDEX_DIR, GRAPH_DB_FILE);
  return fs.existsSync(candidate) ? candidate : null;
}

/**
 * The provider for a scan, or null when the graph is off.
 *
 * The scan does not write its index inside the tree it is reading. A scan target
 * is ordinary someone else's repository, sometimes a read-only mount, and
 * dropping `.arniko/` into it is both a surprise and, on a read-only mount, the
 * reason the analysis fails. So a scan uses, in order: an explicit index root
 * (`--graph-index`, `ARNIKO_GRAPH_INDEX`), the index a `graph build` already
 * wrote in the tree, or the per-target directory under the user cache.
 *
 * The provider loads lazily, so a scan with no findings never builds an index.
 */
export function openScanGraph(options: ScanGraphOptions): GraphReachabilityProvider | null {
  const env = options.env ?? process.env;
  const choice = resolveGraph(options.mode ?? 'auto', env);
  if (!choice.enabled) return null;
  const explicit = options.indexRoot?.trim() || env[GRAPH_INDEX_ENV]?.trim();
  const dbPath = explicit
    ? indexLocation({ root: options.target, indexRoot: explicit, env }).dbPath
    : (builtIndexInTree(options.target) ?? processIndexLocation(options.target, env).dbPath);
  return openGraphProvider({ root: options.target, dbPath, full: options.full });
}
