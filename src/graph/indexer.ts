/**
 * Indexer: walk a repository, parse what changed, resolve, persist.
 *
 * The expensive step is tree-sitter. Everything else — SHA comparison,
 * resolution, derivation, SQLite writes — runs on every build, which is why the
 * incremental number in the report is parse time saved plus a full re-derive
 * rather than a pure delta. The measurements are returned, not estimated.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { AnalysisCoverage, UnanalysedReason } from '../contract/types.js';
import { isSourceFile, langOf, shouldSkipDir, shouldSkipFile } from './languages.js';
import { parseTsFile } from './parse/typescript.js';
import { parsePyFile } from './parse/python.js';
import { parseJavaFile } from './parse/java.js';
import { parseGoFile } from './parse/go.js';
import { parseRubyFile } from './parse/ruby.js';
import { parsePhpFile } from './parse/php.js';
import { parseCFile, parseCHeaderFile, parseCppFile } from './parse/c.js';
import { parseCSharpFile } from './parse/csharp.js';
import { parseSwiftFile } from './parse/swift.js';
import { parseRustFile } from './parse/rust.js';
import { parseBashFile } from './parse/bash.js';
import { parseLuaFile } from './parse/lua.js';
import { parseHackFile } from './parse/hack.js';
import { parseDartFile } from './parse/dart.js';
import { parseJsonFile } from './parse/json.js';
import { parseXmlFile } from './parse/xml.js';
import { parseSolidityFile } from './parse/solidity.js';
import { parseJuliaFile } from './parse/julia.js';
import { parseOcamlFile } from './parse/ocaml.js';
import { parseHtmlFile } from './parse/html.js';
import { parseYamlFile } from './parse/yaml.js';
import { parseRFile } from './parse/r.js';
import { parseLispFile } from './parse/lisp.js';
import { parseClojureFile } from './parse/clojure.js';
import { parseSchemeFile } from './parse/scheme.js';
import { parseCairoFile } from './parse/cairo.js';
import { parseCircomFile } from './parse/circom.js';
import { parseJsonnetFile } from './parse/jsonnet.js';
import { parseMoveFile } from './parse/move.js';
import { assembleGraph, resolveBindings } from './build.js';
import { GraphStore } from './store.js';
import type { Graph, GraphStats, Lang, ParsedFile } from './types.js';

export interface IndexTimings {
  walkMs: number;
  parseMs: number;
  resolveMs: number;
  storeMs: number;
  totalMs: number;
}

export interface IndexResult {
  incremental: boolean;
  reparsed: number;
  reused: number;
  changed: string[];
  removed: string[];
  dependents: string[];
  timings: IndexTimings;
  stats: GraphStats;
  dbPath: string;
  /** Every source file the walk saw, and what happened to the ones it did not index. */
  census: AnalysisCoverage;
}

export interface IndexOptions {
  root: string;
  dbPath: string;
  /** Ignore the existing index and parse everything. */
  full?: boolean;
  maxFileBytes?: number;
  /**
   * Bind unbound calls when exactly one function in the repo has that name.
   * On unless explicitly disabled: this is the default resolution every caller
   * gets, so `arniko scan` and `arniko graph build` cannot disagree.
   */
  uniqueNames?: boolean;
  /**
   * Bindings to apply before falling back to resolution, keyed by call id and
   * valued by function id. This is the seam a model writes into: its choices
   * are data, and the graph still has to find a path through them.
   */
  bindings?: Map<string, string>;
}

const DEFAULT_MAX_BYTES = 2 * 1024 * 1024;

/**
 * Bump when resolution or derivation changes which edges or entries it produces.
 * The signature it takes part in decides whether existing derived rows are
 * rewritten, so an entry whose shape changed (a start that seeds its parameters
 * or no longer does) needs this bumped or every unchanged file keeps the old row.
 *
 * 4 merges two histories that each bumped it from a different base — this
 * branch's Python starts and unresolved-edge handling, and the Java parser —
 * so every index written before either is rewritten rather than half-reused.
 * 5 records the call sites that name no function at all (a callee read from a
 * table or held in a local). An index built before it has no such rows, so its
 * tracer would keep answering `unreachable` from an open reachable set.
 * 6 records a parenthesised callee — `(table[k] ?? fallback)(x)` — as a call
 * through a value rather than an immediately-invoked function.
 * 7 merges two histories that each bumped this to 6: one binds Go's
 * package-scoped calls, a name defined in a sibling file of the same directory
 * and a receiver method named by the receiver variable; the other is the
 * parenthesised callee above.
 * 8 binds Ruby's and PHP's cross-file calls: a constant-named class reached
 * through `require_relative`, a namespace-qualified class reached through
 * `use`, and a method on a value whose class the file declared. An index built
 * before it has those calls unresolved, so every finding behind one would keep
 * the answer of a graph that never saw the edge.
 * 9 binds C and C++: a name in the one global namespace, a function pointer the
 * file assigned, a method through its receiver's declared type, and a
 * repository-wide library entry for a tree with no `main`. An index built
 * before it has none of those edges or entries, so every C finding would keep
 * the answer of a graph that could not read the file at all.
 * 10 merges two histories that each reached 9: one binds C and C++ above, the
 * other binds Kotlin's and Scala's package-level functions — `import demo.run`
 * and a same-package `run`, declared by a file whose name says nothing about
 * them, which need a package index of their own. An index built before either is
 * rewritten rather than half-reused.
 *
 * 11 binds C#'s calls: a method on a field whose declared type the file writes
 * down, the class that serves an interface through a dependency-injection
 * registration, a constructor, and a receiver written `this._svc` or
 * `new Service()`. It also stops a registration from being lent across
 * namespaces, and marks a delegate field called through `this.` as the runaway
 * invocation it is, which turns an `unreachable` sink into `unknown`. None of it
 * is derivable from the records an index built before it holds, because the field
 * types and the registrations are new records.
 *
 * 12 binds Swift, on top of C#'s 11: a method on a type the repository
 * declares, a route handler named by the label in the class that registered the
 * route, and the entries an app delegate, `@main` and a library's public
 * functions give. An index built before it has no Swift records at all, so
 * every Swift file the walk now counts would keep the answer of a graph that
 * could not read it.
 *
 * 13 adds Rust: `crate::module::fn` and `Type::method` call bindings, `self`
 * method calls in an `impl`, and the entries an attribute, a router, a Warp
 * map, a Tonic trait method, `fn main` and a `pub extern "C" fn` give. An index
 * built before it has no Rust records at all, so every Rust file the walk now
 * counts would keep the answer of a graph that never read it.
 *
 * 14 reads two Express shapes in TypeScript and JavaScript. A call made on the
 * result of another call, `db.query(sql).then(cb)`, now records the inner call,
 * so the line has its sink and the call its edge. A route registered with a
 * handler factory, `app.post('/login', login())`, now makes the functions
 * `login` returns its entry points. An index built before it has neither the
 * calls nor the `returnedBy` records, so it would keep answering `not_modelled`
 * and `unknown` for code a request reaches.
 * 15 places a method called on a call's result, `readFile(p).then(cb)`, as
 * external when the repository defines no function by that name. It was a call
 * through a value, so one reachable promise chain kept every absence claim in a
 * JavaScript repository `unknown`. It also draws an edge from the caller to a
 * function handed by name to a call it does not place, `rows.forEach(fn)`.
 * 16 does the same for a method on an array literal, `[…].sort`, which is
 * Array code, and on an element, `table[...].indexOf`, which is library code
 * unless the repository defines the method's name.
 * 17 reads a method on an object built on the spot, `new Date(…).getTime`, as
 * library code, and binds `new Runner(…).perform` to the repository's class.
 * 18 reads `next()` in an Express entry as the router (decision 0028), and
 * resolves a handler or factory named through a module, `security.isAuthorized`.
 * 19 narrows the open sites: a call through a value that the repository's own
 * assignments show can only hold library code — a C function-pointer field no
 * assignment points at a repository function, a method on a value the
 * repository never puts a function into — is external, not unknown. It also
 * binds PHP's typed properties, return types and `new X` constructors, and
 * follows an alias or a closure a call is made through before giving up.
 * 20 binds Lua's table calls, `M.run(...)` and `M:run(...)`, to the function
 * whose qualified name they spell.
 * 21 binds a Lua call through a `require`d module to the function in that file,
 * and keeps an unbound Lua dotted call open when the repository defines the
 * method's name.
 * 22 binds Clojure: a bare call to the `defn` of the same name in its own
 * namespace, a namespace-qualified call `demo.core/run` through the file that
 * declares that namespace, and a `:refer`red name through its import.
 * 23 binds a Julia module-qualified call to the function the repository
 * declares under that name, and keeps an unbound module-qualified call open
 * when the repository defines the member's name.
 * 24 adds OCaml: a module-qualified call binds to the function the repository
 * declares under that name, and an unbound module-qualified call stays open
 * when the repository defines the member's name.
 * 25 binds a Common Lisp call to the one function in the repository with that
 * name — Lisp has no per-file namespace, so a call in one file reaches a
 * `defun` in another — and keeps an unbound one open when a function of the
 * name exists. An implementation package (`cl`, `uiop`, `sb-ext`) is external.
 * 26 adds Move: a bare call binds only to the exact declared function in its
 * own file and module, generic arguments are syntax evidence, and other-file
 * names are not address, object or generic evidence.
 */
const RESOLVER_VERSION = 26;

/**
 * Bump when a parse produces different records for the same bytes — a new field,
 * a fixed grammar bug. Reuse is keyed on the file's SHA, so without this an
 * upgraded install keeps the old parser's output for every unchanged file: the
 * relative-import fix and the Python starts would silently not apply to any
 * repository that had already been indexed once. 4 adds the Go, Ruby and PHP
 * extractors. 5 adds the C and C++ extractors, which produce records for a
 * file no earlier parser read: without the bump every `.c` file the walk now
 * counts stays absent from the index it was reused from.
 * 6 adds the Kotlin and Scala extractors and reads Jakarta REST annotations as
 * routes in all three JVM languages. 7 adds the C# extractor, and keeps a
 * field's type and a registration's service name as they were written, dots
 * included, because a reduced name is a different record for the same bytes. It
 * also records a delegate field invoked through `this.` as `dynamic`.
 * 8 records the two entry shapes the Kotlin and Scala extractors first dropped: a
 * no-argument Kotlin `fun main` and Scala 3's `@main def`, whose parameters come
 * from the command line. A parser that reused 7's records keeps reporting the
 * program's own entry point as unreached. 9 adds the Swift extractor, for the
 * same reason as the C and C++ one, on top of the same number taken twice.
 * 10 adds the Rust extractor, for the same reason: a `.rs` file the walk now
 * counts was previously left unmodelled and has no parsed row to reuse.
 * 11 records the call a chained call is made on (`db.query(sql)` in
 * `db.query(sql).then(cb)`), and a function literal's `returnedBy` and a route's
 * `handlerFactory`. The same TypeScript bytes now parse to more records, so a
 * row 10 wrote would keep the sink and the entry out of the graph.
 * 12 writes such a callee as `readFile(…).then`, receiver and method, where it
 * was the source text with the arguments in it, and records a name passed as an
 * argument in `fnArgs`. The record shape is unchanged, but the resolver reads
 * both, and a row 11 wrote has neither.
 * 13 writes an array literal in such a chain as `[…]` and an index on a call's
 * result as `[...]`, `rows(…)[...].id`, where both were source text.
 * 14 writes `new Date().getTime` as `new Date(…).getTime` and walks the
 * constructor's arguments. It also takes the right-most operand as the callee
 * of `'a' + config.get<T>(k)`, which tree-sitter parses with the whole
 * concatenation as the function, and walks the operands before it.
 * 15 records every handler of an Express registration, a factory with or
 * without a path, a factory called as a method, and `app.route(path)` chains;
 * marks the arrow an arrow returns, `() => (req, res) => …`; and keeps a
 * destructured parameter in its position, so later parameters keep theirs.
 * 16 records PHP's parameter, return and property types (from type hints and
 * `@var`/`@return` docblocks), and marks every assignment whose value holds a
 * function literal or a named function, so the resolver can tell a call
 * through a value that can only be library code from one that can reach the
 * repository.
 * 17 adds Bash: `.sh` and `.bash` files are parsed by `parse/bash.ts` instead
 * of being filed under `language_not_modelled`, so a row written before it has
 * no functions, calls or sinks for those files.
 * 18 adds Lua: `.lua` files are parsed by `parse/lua.ts` instead of being filed
 * under `language_not_modelled`.
 * 19 records Lua's `require` imports, so a module local names the file it loads.
 * 20 adds JSON: `.json` files are parsed by `parse/json.ts` instead of being
 * left outside the denominator, and a document the grammar rejects becomes a
 * parse failure rather than an unread file.
 * 21 adds Solidity: `.sol` files are parsed by `parse/solidity.ts` instead of
 * being filed under `language_not_modelled`.
 * 22 adds XML: `.xml` files are parsed by `parse/xml.ts` instead of being left
 * outside the denominator, and a document the grammar rejects becomes a parse
 * failure rather than an unread file.
 * 23 adds Clojure: `.clj`, `.cljs` and `.cljc` files are parsed by
 * `parse/clojure.ts` instead of being filed under `language_not_modelled`.
 * 24 adds YAML: `.yaml` and `.yml` files are parsed by `parse/yaml.ts` instead
 * of being outside the denominator, so a row written before it has no
 * assignments, sinks or entry for those files.
 * 25 adds HTML: `.html` and `.htm` files are parsed by `parse/html.ts` instead
 * of being left outside the denominator, and a document the grammar rejects
 * becomes a parse failure rather than an unread file.
 * 26 adds Scheme: `.scm`, `.ss` and `.sld` files are parsed by `parse/scheme.ts`
 * instead of being filed under `language_not_modelled`.
 * 27 adds R: `.r` files are parsed by `parse/r.ts` instead of being filed under
 * `language_not_modelled`, so a row written before it has no functions, calls or
 * sinks for those files.
 * 28 adds Julia: `.jl` files are parsed by `parse/julia.ts` instead of being
 * filed under `language_not_modelled`.
 * 29 adds OCaml: `.ml` files are parsed by `parse/ocaml.ts` instead of being
 * filed under `language_not_modelled`.
 * 30 adds Common Lisp: `.lisp`, `.lsp` and `.asd` files are parsed by
 * `parse/lisp.ts` instead of being filed under `language_not_modelled`.
 * 31 adds Jsonnet: `.jsonnet` and `.libsonnet` files are parsed by
 * `parse/jsonnet.ts` instead of being filed under `language_not_modelled`.
 * 32 adds Circom: `.circom` files are parsed by `parse/circom.ts` instead of
 * being filed under `language_not_modelled`.
 * 33 adds Cairo: `.cairo` files are parsed by `parse/cairo.ts` instead of
 * being filed under `language_not_modelled`.
 * 34 adds Move, Hack and Dart: `.move` files are parsed by `parse/move.ts`
 * (including Sui visibility-prefixed structs, canonical scoped function
 * visibility and literal struct abilities), `.hack` files by `parse/hack.ts`
 * and `.dart` files by `parse/dart.ts`, instead of being filed under
 * `language_not_modelled`.
 */
const PARSER_VERSION = 34;

/**
 * Bump when a persisted record's *shape* changes.
 *
 * Rows are reused by SHA, so a field added to `ParsedFile` is absent from every
 * record written before it and never backfilled: the edge that depends on it
 * would be missing for exactly the files nobody touched. A mismatch here makes
 * the build reparse everything, which is the only way a new field reaches old
 * rows. 5 adds `ParsedFile.fields` and `ParsedFile.diRegistrations`, and
 * `ClassRec.isInterface`, which no record written before it carries. 6 adds
 * `RouteRec.handlerClass`, the type whose body registered a route: without it
 * every Swift route re-resolves against whichever method of that name the file
 * happens to declare first. 7 adds `FuncRec.returnedBy` and
 * `RouteRec.handlerFactory`: without them a route registered as
 * `app.post('/x', login())` has no entry in any file nobody has touched.
 * 8 adds `ParamRec.type`, `FuncRec.returnType`, `AssignRec.closureId` and
 * `AssignRec.holdsClosure`, and `ParsedFile.fields` for PHP: without them a
 * row written before it has no type for a receiver and no record of what a
 * value was assigned.
 * 9 adds `ClassRec.abilities`: a row written before it carries no literal Move
 * `has` evidence even when its source SHA is unchanged.
 */
const RECORD_VERSION = 9;

interface Scanned {
  path: string;
  abs: string;
  lang: Lang;
  size: number;
}

/** A source file the walk saw and the indexer will not analyse, and why. */
export interface UnanalysedSource {
  path: string;
  reason: Exclude<UnanalysedReason, 'parse_failure' | 'analysis_not_run'>;
}

export interface Walk {
  /** Source files in a modelled language, with their size. */
  modelled: Scanned[];
  /** Source files the indexer deliberately does not read. */
  unanalysed: UnanalysedSource[];
  /** Excluded directories, collapsed to one entry each with the file count inside. */
  excludedDirs: Array<{ path: string; count: number }>;
}

/** Source files inside an excluded directory, so an asset cannot inflate the denominator. */
function countSourceFiles(dir: string): number {
  let total = 0;
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return 0;
  }
  for (const entry of entries) {
    if (entry.isDirectory()) total += countSourceFiles(path.join(dir, entry.name));
    else if (entry.isFile() && isSourceFile(entry.name)) total += 1;
  }
  return total;
}

/**
 * Every source file under `root`, sorted into what will be parsed and what will
 * not, with the reason for each file that will not. The census is the point:
 * a walk that returns only the files it can read cannot say how many it left
 * behind, and a silent skip is what a coverage claim must never be.
 */
export function walkRepository(root: string, maxFileBytes = DEFAULT_MAX_BYTES): Walk {
  const modelled: Scanned[] = [];
  const unanalysed: UnanalysedSource[] = [];
  const excludedDirs: Array<{ path: string; count: number }> = [];

  // A scan can name one file. Walking it as a directory would swallow ENOTDIR
  // and report that no source file was seen about the file it just analysed.
  try {
    if (fs.statSync(root).isFile()) {
      const name = path.basename(root);
      const lang = langOf(name);
      if (!lang) {
        if (isSourceFile(name)) unanalysed.push({ path: name, reason: 'language_not_modelled' });
      } else if (shouldSkipFile(name)) {
        unanalysed.push({ path: name, reason: 'excluded' });
      } else if (fs.statSync(root).size > maxFileBytes) {
        unanalysed.push({ path: name, reason: 'excluded' });
      } else {
        modelled.push({ path: name, abs: root, lang, size: fs.statSync(root).size });
      }
      return { modelled, unanalysed, excludedDirs };
    }
  } catch {
    // A path that does not exist yields the empty walk the caller already reports.
  }
  const walk = (dir: string, rel: string): void => {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const abs = path.join(dir, entry.name);
      const relPath = rel ? `${rel}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        // Hidden directories are metadata (.git, .venv, .arniko), not source a
        // coverage claim is about, so they are outside the denominator.
        if (entry.name.startsWith('.')) continue;
        if (shouldSkipDir(entry.name)) {
          const count = countSourceFiles(abs);
          if (count > 0) excludedDirs.push({ path: `${relPath}/`, count });
          continue;
        }
        walk(abs, relPath);
        continue;
      }
      if (!entry.isFile()) continue;
      const lang = langOf(entry.name);
      if (!lang) {
        // Not code at all — a README, a lockfile, an image — is outside the
        // denominator. Code in a language the graph has no grammar for is not.
        if (isSourceFile(entry.name)) unanalysed.push({ path: relPath, reason: 'language_not_modelled' });
        continue;
      }
      if (shouldSkipFile(relPath)) {
        unanalysed.push({ path: relPath, reason: 'excluded' });
        continue;
      }
      let size = 0;
      try {
        size = fs.statSync(abs).size;
      } catch {
        continue;
      }
      if (size > maxFileBytes) {
        unanalysed.push({ path: relPath, reason: 'excluded' });
        continue;
      }
      modelled.push({ path: relPath, abs, lang, size });
    }
  };
  walk(root, '');
  return { modelled, unanalysed, excludedDirs };
}

/** The files a modelled-language walk would parse. */
export function scanRepository(root: string, maxFileBytes = DEFAULT_MAX_BYTES): Scanned[] {
  return walkRepository(root, maxFileBytes).modelled;
}

/**
 * The walk's census in contract form.
 *
 * `indexed` is the count of files the analysis actually read; every other file
 * the walk saw lands in a group with the reason it was not. A file whose parse
 * reported an error is counted as a parse failure rather than an indexed file:
 * the part the parser rejected is the part nothing analysed.
 */
export function censusOf(walk: Walk, parseFailures: readonly string[]): AnalysisCoverage {
  const failures = [...new Set(parseFailures)];
  const groups = new Map<UnanalysedReason, string[]>([['parse_failure', [...failures]]]);
  for (const item of walk.unanalysed) push(groups, item.reason, item.path);
  for (const dir of walk.excludedDirs) push(groups, 'excluded', dir.path);
  return assemble(walk, groups, walk.modelled.length - failures.length);
}

/** The census for a walk whose files nothing analysed, because no analysis ran. */
export function notRunCensus(walk: Walk): AnalysisCoverage {
  const groups = new Map<UnanalysedReason, string[]>();
  groups.set('analysis_not_run', walk.modelled.map((file) => file.path));
  for (const item of walk.unanalysed) push(groups, item.reason, item.path);
  for (const dir of walk.excludedDirs) push(groups, 'excluded', dir.path);
  return assemble(walk, groups, 0);
}

function push(groups: Map<UnanalysedReason, string[]>, reason: UnanalysedReason, file: string): void {
  const list = groups.get(reason) ?? [];
  list.push(file);
  groups.set(reason, list);
}

function assemble(walk: Walk, groups: Map<UnanalysedReason, string[]>, indexed: number): AnalysisCoverage {
  const dirCounts = new Map(walk.excludedDirs.map((dir) => [dir.path, dir.count]));
  const notAnalysed = [...groups.entries()]
    .map(([reason, files]) => {
      const sorted = [...new Set(files)].sort();
      const count = sorted.reduce((total, file) => total + (dirCounts.get(file) ?? 1), 0);
      return { reason, files: sorted, count };
    })
    .filter((group) => group.count > 0)
    .sort((a, b) => (a.reason < b.reason ? -1 : a.reason > b.reason ? 1 : 0));

  return {
    seen: walk.modelled.length + walk.unanalysed.length + walk.excludedDirs.reduce((total, dir) => total + dir.count, 0),
    indexed,
    notAnalysed,
    // The walk never fails: a graph that could not open is recorded by the caller
    // that knows, which is `src/graph/coverage.ts`.
    graph: { status: 'ready', reason: null },
  };
}

function sha1(buffer: Buffer): string {
  return crypto.createHash('sha1').update(buffer).digest('hex');
}

export async function buildIndex(options: IndexOptions): Promise<IndexResult> {
  const started = Date.now();
  const root = path.resolve(options.root);
  const store = new GraphStore(options.dbPath);
  try {
    const walkStart = Date.now();
    const walk = walkRepository(root, options.maxFileBytes);
    const files = walk.modelled;
    const walkMs = Date.now() - walkStart;

    const known = store.files();
    const priorParser = store.getMeta('parser_version');
    const recordVersion = store.getMeta('record_version');
    // An index with no version row was written before the row existed, so its
    // parsed records came from an older parser: a populated index with no row is
    // stale, not current. The same reading applies to `record_version`, whose
    // absent case is the one that matters — a database written before the field
    // existed has rows that predate it.
    const parserChanged = known.size > 0 && priorParser !== String(PARSER_VERSION);
    const shapeChanged = recordVersion !== String(RECORD_VERSION);
    store.setMeta('parser_version', String(PARSER_VERSION));
    const incremental = !options.full && !parserChanged && !shapeChanged && known.size > 0;
    const changed: Scanned[] = [];
    const reused: string[] = [];
    const seen = new Set<string>();

    for (const file of files) {
      seen.add(file.path);
      const sha = sha1(fs.readFileSync(file.abs));
      const prior = known.get(file.path);
      if (incremental && prior && prior.sha === sha) {
        reused.push(file.path);
        continue;
      }
      changed.push(file);
      (file as Scanned & { sha: string }).sha = sha;
    }
    const removed = [...known.keys()].filter((p) => !seen.has(p));

    const parseStart = Date.now();
    const parsedNow: ParsedFile[] = [];
    const parseErrors: string[] = [];
    for (const file of changed) {
      const sha = (file as Scanned & { sha: string }).sha;
      let source = '';
      try {
        source = fs.readFileSync(file.abs, 'utf8');
      } catch {
        continue;
      }
      try {
        const parsed =
          file.lang === 'py'
            ? await parsePyFile(file.path, source)
            : file.lang === 'java'
              ? await parseJavaFile(file.path, source)
              : file.lang === 'kt'
                // Loaded on first use. A Kotlin extractor is 36 KB of code that a
                // TypeScript-only tree never runs, and the CLI's startup budget is
                // measured on that tree.
                ? await (await import('./parse/kotlin.js')).parseKotlinFile(file.path, source)
                : file.lang === 'scala'
                  ? await (await import('./parse/scala.js')).parseScalaFile(file.path, source)
                  : file.lang === 'go'
                    ? await parseGoFile(file.path, source)
                    : file.lang === 'rb'
                      ? await parseRubyFile(file.path, source)
                      : file.lang === 'php'
                        ? await parsePhpFile(file.path, source)
                        : file.lang === 'c'
                          ? await parseCFile(file.path, source)
                          : file.lang === 'cpp'
                            ? file.path.toLowerCase().endsWith('.h')
                              ? await parseCHeaderFile(file.path, source)
                              : await parseCppFile(file.path, source)
                            : file.lang === 'cs'
                              ? await parseCSharpFile(file.path, source)
                              : file.lang === 'swift'
                                ? await parseSwiftFile(file.path, source)
                                : file.lang === 'rs'
                                  ? await parseRustFile(file.path, source)
                                  : file.lang === 'sh'
                                    ? await parseBashFile(file.path, source)
                                    : file.lang === 'lua'
                                      ? await parseLuaFile(file.path, source)
                                      : file.lang === 'json'
                                        ? await parseJsonFile(file.path, source)
                                        : file.lang === 'sol'
                                          ? await parseSolidityFile(file.path, source)
                                          : file.lang === 'xml'
                                            ? await parseXmlFile(file.path, source)
                                            : file.lang === 'html'
                                              ? await parseHtmlFile(file.path, source)
                                              : file.lang === 'yaml'
                                                ? await parseYamlFile(file.path, source)
                                                : file.lang === 'jl'
                                                  ? await parseJuliaFile(file.path, source)
                                                  : file.lang === 'r'
                                                    ? await parseRFile(file.path, source)
                                                    : file.lang === 'lisp'
                                                      ? await parseLispFile(file.path, source)
                                                      : file.lang === 'clj'
                                                        ? await parseClojureFile(file.path, source)
                                                        : file.lang === 'scm'
                                                          ? await parseSchemeFile(file.path, source)
                                                          : file.lang === 'ml'
                                                            ? await parseOcamlFile(file.path, source)
                                                            : file.lang === 'circom'
                                                              ? parseCircomFile(file.path, source)
                                                              : file.lang === 'jsonnet'
                                                                ? parseJsonnetFile(file.path, source)
                                                                : file.lang === 'cairo'
                                                                  ? parseCairoFile(file.path, source)
                                                                  : file.lang === 'move'
                                                                    ? await parseMoveFile(file.path, source)
                                                                    : file.lang === 'hack'
                                                                      ? await parseHackFile(file.path, source)
                                                                      : file.lang === 'dart'
                                                                        ? await parseDartFile(file.path, source)
                                                                        : await parseTsFile(file.path, source, file.lang as 'ts' | 'js');
        parsed.sha = sha;
        if (parsed.parseError) parseErrors.push(file.path);
        parsedNow.push(parsed);
      } catch (error) {
        parseErrors.push(file.path);
        void error;
      }
    }
    const parseMs = Date.now() - parseStart;

    const storeStart0 = Date.now();
    if (removed.length > 0) store.deleteFiles(removed);
    const sizes = new Map(changed.map((f) => [f.path, f.size]));
    for (const parsed of parsedNow) {
      store.writeFile(parsed, parsed.sha, sizes.get(parsed.path) ?? 0);
    }
    // Stamped only now, after the rows it vouches for are written: an
    // interrupted rebuild must leave the old stamp behind, so the next run
    // reparses instead of trusting rows that never got the new shape.
    store.setMeta('record_version', String(RECORD_VERSION));

    const allParsed = store.loadParsed();
    const resolveStart = Date.now();
    const { resolver, callBinding } = resolveBindings(root, allParsed, {
      uniqueNames: options.uniqueNames,
      bindings: options.bindings,
    });
    const graph: Graph = assembleGraph(root, allParsed, parseErrors.length, resolver, callBinding);
    const resolveMs = Date.now() - resolveStart;

    const changedSet = new Set(changed.map((c) => c.path));
    const dependents: string[] = [];
    for (const file of allParsed.values()) {
      if (changedSet.has(file.path)) continue;
      if (resolver.resolvedImportTargets(file.path).some((target) => changedSet.has(target))) {
        dependents.push(file.path);
      }
    }

    // Resolution inputs decide every derived edge, so a change to them (a new
    // flag, a new bindings file, a new tool version) invalidates everything.
    // Everything that can change a derived edge goes in the signature: the
    // mode, every binding key *and* its target, and the resolver version, which
    // is bumped whenever resolution logic changes shape.
    const bindingSignature = options.bindings
      ? [...options.bindings.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([k, v]) => `${k}=${v}`).join(',')
      : '';
    const signature = [`resolver-v${RESOLVER_VERSION}`, options.uniqueNames === false ? 'plain' : 'unique', bindingSignature].join('|');
    const priorSignature = store.getMeta('resolver_signature');
    // A populated index with no signature row was written before the row
    // existed, so its derived edges came from an older resolver: that is staleness,
    // not currency. The parser version above is read the same way, and for the
    // same reason — an absent row is the case that matters.
    const resolverChanged = priorSignature !== signature;
    store.setMeta('resolver_signature', signature);

    const affected =
      options.full || !incremental || resolverChanged || parserChanged
        ? new Set([...allParsed.keys(), ...removed])
        : new Set([...changedSet, ...dependents, ...removed]);
    store.writeDerived(graph, affected);
    store.writeStats(graph.stats, root);
    const storeMs = Date.now() - storeStart0;

    // Parse failures come from the index, not from this run's parse pass: an
    // incremental build reparses nothing and still has to report the files that
    // failed before.
    const parseFailures = [
      ...new Set([
        ...[...store.files().values()].filter((record) => record.parseError).map((record) => record.path),
        // A parse that threw wrote no record at all, so the stored rows cannot
        // name it — and counting it as indexed would claim coverage of a file
        // nothing read.
        ...parseErrors,
      ]),
    ];

    return {
      incremental,
      reparsed: parsedNow.length,
      reused: reused.length,
      changed: changed.map((c) => c.path),
      removed,
      dependents,
      timings: {
        walkMs,
        parseMs,
        resolveMs,
        storeMs,
        totalMs: Date.now() - started,
      },
      stats: graph.stats,
      dbPath: options.dbPath,
      census: censusOf(walk, parseFailures),
    };
  } finally {
    store.close();
  }
}
