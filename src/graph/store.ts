/**
 * SQLite store.
 *
 * Two layers. `parsed` holds one JSON record per file — what tree-sitter
 * produced — which is the only expensive thing to compute, so an unchanged file
 * is never parsed again. The derived tables (`fn_node`, `entry`, `sink`,
 * `call_edge`, `value_edge`) are the resolved graph, rewritten per file, and
 * are what `trace` reads. A trace therefore never parses anything.
 *
 * `node:sqlite` is built into Node 22.5+ and needs no native module, which
 * keeps the spike to one dependency: tree-sitter.
 */

import { createRequire } from 'node:module';
import path from 'node:path';
import fs from 'node:fs';
import type { DatabaseSync as DatabaseSyncType } from 'node:sqlite';
import type { CallEdge, CallRec, EntryPoint, FuncRec, Graph, GraphStats, ParsedFile, Sink, ValueEdge } from './types.js';

/**
 * `node:sqlite` is loaded through `createRequire`, lazily, rather than a static
 * import. Two reasons:
 *
 *  - Vite (and therefore vitest) rewrites `node:` imports against a builtin
 *    list that predates `node:sqlite`, and resolves it to a bare `sqlite`
 *    module that does not exist.
 *  - `node:sqlite` only exists on Node 22.5 and later, while Arniko supports
 *    Node 20. A top-level require made every `arniko` invocation crash on 20 the
 *    moment this module was imported, even for `arniko scan`. Now the module
 *    loads everywhere and only the graph commands need the builtin.
 */
const nodeRequire = createRequire(import.meta.url);
let databaseSyncCtor: (new (path: string) => DatabaseSyncType) | null | undefined;

function loadDatabaseSync(): new (path: string) => DatabaseSyncType {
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
      `the code graph store needs \`node:sqlite\` (Node 22.13+, or 22.5+ with --experimental-sqlite); this process is ${process.version}`,
    );
  }
  return databaseSyncCtor;
}

/** False on Node versions without `node:sqlite`, where the graph cannot be stored. */
export function sqliteAvailable(): boolean {
  try {
    loadDatabaseSync();
    return true;
  } catch {
    return false;
  }
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS file (
  path TEXT PRIMARY KEY, lang TEXT, sha TEXT, bytes INTEGER, lines INTEGER, parse_error TEXT, indexed_at TEXT
);
CREATE TABLE IF NOT EXISTS parsed (path TEXT PRIMARY KEY, lang TEXT, records TEXT);
CREATE TABLE IF NOT EXISTS fn_node (
  id TEXT PRIMARY KEY, file TEXT, qname TEXT, kind TEXT, start_line INTEGER, end_line INTEGER, data TEXT
);
CREATE TABLE IF NOT EXISTS entry (
  fn_id TEXT, file TEXT, line INTEGER, kind TEXT, detail TEXT, params_tainted INTEGER DEFAULT 1
);
CREATE TABLE IF NOT EXISTS sink (
  id TEXT PRIMARY KEY, file TEXT, line INTEGER, fn_id TEXT, kind TEXT, cwe TEXT, text TEXT, dynamic INTEGER
);
CREATE TABLE IF NOT EXISTS call_edge (caller TEXT, callee TEXT, file TEXT, line INTEGER, inferred INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS value_edge (src TEXT, dst TEXT, kind TEXT, file TEXT, line INTEGER, func TEXT);
CREATE INDEX IF NOT EXISTS idx_fn_file ON fn_node(file);
CREATE INDEX IF NOT EXISTS idx_entry_file ON entry(file);
CREATE INDEX IF NOT EXISTS idx_entry_fn ON entry(fn_id);
CREATE INDEX IF NOT EXISTS idx_sink_file ON sink(file, line);
CREATE INDEX IF NOT EXISTS idx_call_caller ON call_edge(caller);
CREATE TABLE IF NOT EXISTS unresolved_call (
  call_id TEXT, file TEXT, line INTEGER, callee TEXT, caller TEXT, candidates TEXT
);
CREATE INDEX IF NOT EXISTS idx_value_src ON value_edge(src);
CREATE INDEX IF NOT EXISTS idx_unresolved_file ON unresolved_call(file);
CREATE INDEX IF NOT EXISTS idx_value_file ON value_edge(file);
`;

export interface FileRecord {
  path: string;
  lang: string;
  sha: string;
  bytes: number;
  lines: number;
  parseError: string | null;
}

export class GraphStore {
  private readonly db: DatabaseSyncType;

  constructor(dbPath: string) {
    const DatabaseSync = loadDatabaseSync();
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    this.db = new DatabaseSync(dbPath);
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA synchronous = NORMAL;');
    this.db.exec(SCHEMA);
    // An index written before inference was recorded keeps its rows: the column
    // is added in place rather than forcing a rebuild, and a missing value reads
    // as `static`, which is what those rows were.
    try {
      this.db.exec('ALTER TABLE call_edge ADD COLUMN inferred INTEGER DEFAULT 0');
    } catch {
      // Already present.
    }
    try {
      this.db.exec('ALTER TABLE entry ADD COLUMN params_tainted INTEGER DEFAULT 1');
    } catch {
      // Already present.
    }
  }

  close(): void {
    this.db.close();
  }

  deleteMeta(key: string): void {
    this.db.prepare('DELETE FROM meta WHERE key = ?').run(key);
  }

  setMeta(key: string, value: string): void {
    this.db.prepare('INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(key, value);
  }

  getMeta(key: string): string | null {
    const row = this.db.prepare('SELECT value FROM meta WHERE key = ?').get(key) as { value?: string } | undefined;
    return row?.value ?? null;
  }

  files(): Map<string, FileRecord> {
    const rows = this.db.prepare('SELECT path, lang, sha, bytes, lines, parse_error FROM file').all() as Array<{
      path: string;
      lang: string;
      sha: string;
      bytes: number;
      lines: number;
      parse_error: string | null;
    }>;
    return new Map(rows.map((r) => [r.path, { path: r.path, lang: r.lang, sha: r.sha, bytes: r.bytes, lines: r.lines, parseError: r.parse_error }]));
  }

  writeFile(parsed: ParsedFile, sha: string, bytes: number): void {
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO file(path, lang, sha, bytes, lines, parse_error, indexed_at) VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(path) DO UPDATE SET lang=excluded.lang, sha=excluded.sha, bytes=excluded.bytes,
           lines=excluded.lines, parse_error=excluded.parse_error, indexed_at=excluded.indexed_at`,
      )
      .run(parsed.path, parsed.lang, sha, bytes, parsed.lines, parsed.parseError ?? null, now);
    this.db
      .prepare('INSERT INTO parsed(path, lang, records) VALUES (?, ?, ?) ON CONFLICT(path) DO UPDATE SET lang=excluded.lang, records=excluded.records')
      .run(parsed.path, parsed.lang, JSON.stringify(parsed));
  }

  deleteFiles(paths: string[]): void {
    if (paths.length === 0) return;
    const delFile = this.db.prepare('DELETE FROM file WHERE path = ?');
    const delParsed = this.db.prepare('DELETE FROM parsed WHERE path = ?');
    for (const p of paths) {
      delFile.run(p);
      delParsed.run(p);
    }
  }

  loadParsed(only?: Set<string>): Map<string, ParsedFile> {
    const rows = this.db.prepare('SELECT path, records FROM parsed').all() as Array<{ path: string; records: string }>;
    const out = new Map<string, ParsedFile>();
    for (const row of rows) {
      if (only && !only.has(row.path)) continue;
      out.set(row.path, JSON.parse(row.records) as ParsedFile);
    }
    return out;
  }

  /** Replaces every derived row owned by `paths`. */
  writeDerived(graph: Graph, paths: Set<string>): void {
    const fnIds = new Set<string>();
    for (const fn of graph.fns.values()) {
      if (paths.has(fn.file)) fnIds.add(fn.id);
    }
    const del = (table: string) => {
      const stmt = this.db.prepare(`DELETE FROM ${table} WHERE file = ?`);
      for (const p of paths) stmt.run(p);
    };
    for (const table of ['fn_node', 'entry', 'sink', 'call_edge', 'value_edge', 'unresolved_call']) del(table);

    const insertFn = this.db.prepare('INSERT OR REPLACE INTO fn_node(id, file, qname, kind, start_line, end_line, data) VALUES (?, ?, ?, ?, ?, ?, ?)');
    const insertEntry = this.db.prepare('INSERT INTO entry(fn_id, file, line, kind, detail, params_tainted) VALUES (?, ?, ?, ?, ?, ?)');
    const insertSink = this.db.prepare('INSERT OR REPLACE INTO sink(id, file, line, fn_id, kind, cwe, text, dynamic) VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
    const insertCall = this.db.prepare('INSERT INTO call_edge(caller, callee, file, line, inferred) VALUES (?, ?, ?, ?, ?)');
    const insertValue = this.db.prepare('INSERT INTO value_edge(src, dst, kind, file, line, func) VALUES (?, ?, ?, ?, ?, ?)');
    const insertUnresolved = this.db.prepare('INSERT INTO unresolved_call(call_id, file, line, callee, caller, candidates) VALUES (?, ?, ?, ?, ?, ?)');

    this.db.exec('BEGIN');
    try {
      for (const fn of graph.fns.values()) {
        if (!paths.has(fn.file)) continue;
        insertFn.run(fn.id, fn.file, fn.qname, fn.kind, fn.startLine, fn.endLine, JSON.stringify(fn));
      }
      for (const entry of graph.entries) {
        if (!paths.has(entry.file)) continue;
        insertEntry.run(entry.fnId, entry.file, entry.line, entry.kind, entry.detail, entry.paramsTainted ? 1 : 0);
      }
      for (const sink of graph.sinks) {
        if (!paths.has(sink.file)) continue;
        insertSink.run(sink.id, sink.file, sink.line, sink.fnId, sink.kind, sink.cwe, sink.text, sink.dynamic ? 1 : 0);
      }
      for (const edge of graph.callEdges) {
        if (!paths.has(edge.file)) continue;
        insertCall.run(edge.caller, edge.callee, edge.file, edge.line, edge.inferred ? 1 : 0);
      }
      for (const edge of graph.valueEdges) {
        if (!paths.has(edge.file)) continue;
        insertValue.run(edge.src, edge.dst, edge.kind, edge.file, edge.line, edge.func);
      }
      for (const item of graph.unresolved ?? []) {
        if (!paths.has(item.call.file)) continue;
        insertUnresolved.run(item.call.id, item.call.file, item.call.line, item.call.calleeText, item.call.caller, JSON.stringify(item.candidates));
      }
      this.db.exec('COMMIT');
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
  }

  writeStats(stats: GraphStats, root: string): void {
    this.setMeta('stats', JSON.stringify(stats));
    this.setMeta('root', root);
    this.setMeta('built_at', new Date().toISOString());
  }

  stats(): GraphStats | null {
    const raw = this.getMeta('stats');
    return raw ? (JSON.parse(raw) as GraphStats) : null;
  }

  /** Unresolved repo-internal calls, with the candidate targets by name. */
  unresolvedCalls(): Array<{ callId: string; file: string; line: number; callee: string; caller: string; candidates: string[] }> {
    const rows = this.db.prepare('SELECT call_id, file, line, callee, caller, candidates FROM unresolved_call').all() as Array<{
      call_id: string;
      file: string;
      line: number;
      callee: string;
      caller: string;
      candidates: string;
    }>;
    return rows.map((r) => ({
      callId: r.call_id,
      file: r.file,
      line: r.line,
      callee: r.callee,
      caller: r.caller,
      candidates: JSON.parse(r.candidates) as string[],
    }));
  }

  /**
   * The unresolved call sites, as `Graph.unresolved` wants them. Candidate ids
   * are filtered against the functions that still exist, so an index carried
   * across a deletion names no function that is gone.
   */
  private unresolvedGraphItems(fns: Map<string, FuncRec>): Array<{ call: CallRec; candidates: string[] }> {
    return this.unresolvedCalls().map((row) => ({
      call: {
        id: row.callId,
        caller: row.caller,
        calleeText: row.callee,
        root: row.callee,
        prop: null,
        file: row.file,
        line: row.line,
        args: [],
      },
      candidates: row.candidates.filter((id) => fns.has(id)),
    }));
  }

  /** Rebuilds the in-memory graph shape `trace` needs from the derived tables. */
  loadGraph(root: string): Graph {
    const fnRows = this.db.prepare('SELECT data FROM fn_node').all() as Array<{ data: string }>;
    const fns = new Map<string, FuncRec>();
    const fnByFile = new Map<string, Map<string, FuncRec[]>>();
    for (const row of fnRows) {
      const fn = JSON.parse(row.data) as FuncRec;
      fns.set(fn.id, fn);
      const byName = fnByFile.get(fn.file) ?? new Map<string, FuncRec[]>();
      const list = byName.get(fn.qname) ?? [];
      list.push(fn);
      byName.set(fn.qname, list);
      fnByFile.set(fn.file, byName);
    }

    const entries = (this.db.prepare('SELECT fn_id, file, line, kind, detail, params_tainted FROM entry').all() as Array<{
      fn_id: string;
      file: string;
      line: number;
      kind: string;
      detail: string;
      params_tainted: number | null;
    }>).map<EntryPoint>((r) => ({
      fnId: r.fn_id,
      file: r.file,
      line: r.line,
      kind: r.kind as EntryPoint['kind'],
      detail: r.detail,
      paramsTainted: r.params_tainted !== 0,
    }));

    const sinks = (this.db.prepare('SELECT id, file, line, fn_id, kind, cwe, text, dynamic FROM sink').all() as Array<{
      id: string;
      file: string;
      line: number;
      fn_id: string;
      kind: string;
      cwe: string;
      text: string;
      dynamic: number;
    }>).map<Sink>((r) => ({
      id: r.id,
      file: r.file,
      line: r.line,
      fnId: r.fn_id,
      kind: r.kind as Sink['kind'],
      cwe: r.cwe,
      text: r.text,
      dynamic: r.dynamic === 1,
    }));

    const callRows = this.db.prepare('SELECT caller, callee, file, line, inferred FROM call_edge').all() as Array<{
      caller: string;
      callee: string;
      file: string;
      line: number;
      inferred: number | null;
    }>;
    const callEdges: CallEdge[] = callRows.map((row) => ({
      caller: row.caller,
      callee: row.callee,
      file: row.file,
      line: row.line,
      inferred: row.inferred === 1 ? true : undefined,
    }));
    const callEdgeByCaller = new Map<string, CallEdge[]>();
    for (const edge of callEdges) {
      const list = callEdgeByCaller.get(edge.caller) ?? [];
      list.push(edge);
      callEdgeByCaller.set(edge.caller, list);
    }

    const valueEdges = this.db.prepare('SELECT src, dst, kind, file, line, func FROM value_edge').all() as unknown as ValueEdge[];
    const edgesBySrc = new Map<string, ValueEdge[]>();
    for (const edge of valueEdges) {
      const list = edgesBySrc.get(edge.src) ?? [];
      list.push(edge);
      edgesBySrc.set(edge.src, list);
    }

    const parseFailures = new Set(
      (this.db.prepare('SELECT path FROM file WHERE parse_error IS NOT NULL').all() as Array<{ path: string }>).map(
        (row) => row.path,
      ),
    );

    return {
      root,
      files: new Map(),
      parseFailures,
      fns,
      fnByFile,
      calls: [],
      callEdges,
      callEdgeByCaller,
      valueEdges,
      edgesBySrc,
      entries,
      sinks,
      // Unresolved call sites travel with the graph: a sink nothing reaches is
      // only `unreachable` when no unbound call could have reached it.
      unresolved: this.unresolvedGraphItems(fns),
      stats: this.stats() ?? {
        files: 0,
        lines: 0,
        functions: fns.size,
        classes: 0,
        calls: 0,
        resolvedCalls: 0,
        internalCalls: 0,
        resolvedInternal: 0,
        entries: entries.length,
        sinks: sinks.length,
        valueEdges: valueEdges.length,
        parseErrors: 0,
        byLang: {},
      },
    };
  }
}
