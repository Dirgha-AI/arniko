/**
 * Reachability and taint tracing.
 *
 * Two questions, answered separately so the answer never overstates itself:
 *
 *  1. Call graph — can control reach the function that contains the finding
 *     starting from some entry point? Breadth-first over resolved call edges.
 *  2. Value flow — can a *value* from the entry's inputs reach the sink
 *     argument? Breadth-first over value edges, with member-path expansion so
 *     `req` implies `req.query.cmd`.
 *
 * Only (2) earns `exploitable`. (1) alone earns `reachable`. Neither earns
 * `unreachable` unless entry points exist, the function is genuinely outside
 * every entry's call closure, **and** no unresolved call site in reachable code
 * names it as a candidate — a call the resolver could not bind may be the edge
 * that reaches it — **and** no call site in reachable code is a call through a
 * value, which could be the edge whatever it names. A line no sink kind models is `not_modelled`: there is no
 * path to walk, so there is none to exclude either. Everything else is
 * `not_analysed`, with the reason spelled out — the graph says unknown rather
 * than guessing.
 */

import { isCFamilyPath } from './languages.js';
import type { CallEdge, EntryPoint, FuncRec, Graph, PathHop, ReachState, Sink, TraceResult, ValueEdge } from './types.js';
import { cweNumber, SINK_CWE, sinkKindsForCwe } from './sinks.js';

/**
 * Framework objects whose fields carry attacker input, beyond handler params.
 *
 * The environment is deliberately absent. `process.env.X` is configuration an
 * operator sets, not input an attacker sends; seeding it made two of the three
 * "exploitable" results on Directus hang off env reads, which is noise in a
 * triage queue. argv and stdin stay because they *are* the attacker's input
 * channel for a CLI.
 */
const TS_SOURCE_PREFIXES = ['req', 'request', 'event', 'ctx', 'c.req', 'this.req', 'process.argv', 'process.stdin'];
const PY_SOURCE_PREFIXES = ['request', 'flask.request', 'sys.argv', 'sys.stdin', 'req'];
/**
 * The JVM languages' own names for an attacker's input: a servlet's `request`,
 * the `args` array a `main` is handed, and a stream a CLI reads.
 */
const JVM_SOURCE_PREFIXES = ['request', 'args', 'input'];
/** The languages that list shares: Java, Kotlin and Scala all name the request `request`. */
const JVM_SOURCE_EXTENSIONS = ['.java', '.kt', '.kts', '.scala'];
/**
 * Go's own names for an attacker's input. `os.Args` and the `flag` package are
 * the process boundary; the rest are the request accessors of `net/http`, gin
 * and echo, which hand a request value back through a method on the request.
 */
const GO_SOURCE_PREFIXES = ['os.Args', 'flag.Arg', 'r.URL', 'r.Form', 'r.PostForm', 'r.Header', 'r.Body', 'c.Query', 'c.Param', 'c.PostForm', 'c.Bind'];

/**
 * Ruby's own names for an attacker's input: a Rails or Sinatra request's
 * parameters, cookies and session, and the `ARGV` a task is handed.
 */
const RB_SOURCE_PREFIXES = ['params', 'request', 'cookies', 'session', 'ARGV', '$stdin', 'STDIN'];
/**
 * PHP reads its input out of superglobals rather than a request object, and
 * `$argv` is the same stream for a CLI script.
 */
const PHP_SOURCE_PREFIXES = ['$_GET', '$_POST', '$_REQUEST', '$_COOKIE', '$_FILES', '$argv', '$request', '$req'];
/**
 * C and C++ seed nothing by name.
 *
 * A C program's input arrives as `main`'s parameters, and the entry point seeds
 * the parameters it was given. There is no request object and no process-global
 * equivalent of `argv` that is not a local someone declared, so a name-based
 * prefix here would taint a variable because of how it was spelled.
 */
const C_SOURCE_PREFIXES: string[] = [];

/**
 * C#'s own names for an attacker's input: the `Request` property an MVC
 * controller inherits, the request object a minimal-API handler is handed, and
 * the `args` a `Main` is given.
 */
const CS_SOURCE_PREFIXES = ['Request', 'req', 'HttpContext', 'context.Request', 'args'];

/**
 * Swift seeds nothing by name.
 *
 * A Vapor handler's request is the handler's parameter, and the entry point
 * seeds the parameters it is given; `req.parameters.get(…)` is recorded as a
 * source call at parse time. So `req` and `request` are absent here: a prefix
 * would taint a local because of how its author spelled it, which is a path
 * nothing in the program put there. `CommandLine` is the standard library's own
 * name for the process boundary, the same way `sys.argv` is Python's, and it is
 * seeded undotted: a dotted prefix only seeds the member paths below it, so
 * `let args = CommandLine.arguments` would seed nothing at all.
 */
const SWIFT_SOURCE_PREFIXES = ['CommandLine', 'readLine'];

/**
 * Rust seeds the request value a handler was handed and the process arguments a
 * binary was started with. `std::env::args` is a call the extractor records as
 * a source, so the exact key is seeded; `req` and `request` cover the accessors
 * Actix, Axum and Rocket hand back from a handler's parameters.
 */
const RUST_SOURCE_PREFIXES = ['std::env::args', 'env::args', 'req', 'request'];

/**
 * Bash seeds the builtins that read the standard input. The positional
 * parameters are the function's own parameters, seeded by the entry point; no
 * variable name is seeded, because a shell script's variables are its own.
 */
const SH_SOURCE_PREFIXES = ['read', 'mapfile', 'readarray'];

/**
 * Lua seeds the `arg` table (the command line) and the `io` table, whose
 * `io.read`/`io.lines` calls are the stdin sources the extractor records. A
 * function's parameters are seeded by the entry point that hands them over.
 */
const LUA_SOURCE_PREFIXES = ['arg', 'io'];

/**
 * OCaml seeds `Sys.argv` (the command line), `stdin` and the stdin readers the
 * extractor records as source calls. A function's parameters are seeded by the
 * entry point that hands them over.
 */
const ML_SOURCE_PREFIXES = ['Sys.argv', 'stdin', 'input_line', 'read_line'];

/**
 * Julia seeds `ARGS` (the command line), `stdin` and `readline` (the stdin
 * source the extractor records as a call). A function's parameters are seeded
 * by the entry point that hands them over.
 */
const JL_SOURCE_PREFIXES = ['ARGS', 'stdin', 'readline'];

/**
 * Jsonnet seeds `std.extVar`: the call reads a value supplied by whoever
 * evaluates the file, and the state is keyed on the callee text the extractor
 * records.
 */
const JSONNET_SOURCE_PREFIXES = ['std.extVar'];

/**
 * Scheme seeds the command line and stdin: `(command-line)` returns argv, and
 * `read-line` / `read-char` read the current input port.
 */
const SCM_SOURCE_PREFIXES = ['command-line', 'read-line', 'read-char'];

/**
 * YAML seeds nothing. A workflow expression such as `inputs.title` is recorded
 * as a reference by the extractor, but whether an event field is attacker data
 * depends on the trigger, which this graph does not model. Seeding it would
 * turn an unproven shell interpolation into a proven injection.
 */
const YAML_SOURCE_PREFIXES: string[] = [];

/**
 * R seeds the process boundary: `commandArgs` is what `Rscript` hands the
 * program, and `readline`/`scan` read stdin. A function's parameters are seeded
 * by the entry point that calls it, not by name.
 */
const R_SOURCE_PREFIXES = ['commandArgs', 'readline', 'scan', 'base::commandArgs', 'base::readline', 'base::scan'];

/**
 * Common Lisp seeds the two process boundaries directly: the symbol the
 * implementation spells the command line with, and the standard-input readers.
 * The readers are calls the extractor records as sources; the command line is a
 * symbol, so the exact key is seeded. A function's parameters are seeded by the
 * entry point that hands them over.
 */
const LISP_SOURCE_PREFIXES = [
  'read-line',
  'read',
  'uiop:command-line-arguments',
  'uiop:*command-line-arguments*',
  'sb-ext:*posix-argv*',
  'ext:*posix-argv*',
  '*posix-argv*',
  'command-line-arguments',
];

/**
 * Clojure seeds the command line: `*command-line-args*` is a var every
 * namespace reads, so the exact key is seeded. Stdin arrives through
 * `read-line`, which the extractor records as a source call.
 */
const CLJ_SOURCE_PREFIXES = ['*command-line-args*'];

/** Move entry evidence is not inferred from another language's source names. */
const MOVE_SOURCE_PREFIXES: string[] = [];

const MAX_PATH = 64;

interface Step {
  state: string;
  edge?: ValueEdge;
}

export interface TraceInput {
  file: string;
  line: number;
  cwe?: unknown;
}

function ownerOf(state: string): string {
  const idx = state.indexOf('::');
  return idx === -1 ? state : state.slice(0, idx);
}

function textOf(state: string): string {
  const idx = state.indexOf('::');
  return idx === -1 ? '' : state.slice(idx + 2);
}

export class Tracer {
  private readonly entryByFn = new Map<string, EntryPoint>();
  private readonly tainted = new Set<string>();
  private readonly taintPrev = new Map<string, Step>();
  private readonly taintSeeds = new Set<string>();
  private readonly callReachable = new Set<string>();
  private readonly callPrev = new Map<string, CallEdge>();
  private readonly childByPrefix = new Map<string, string[]>();
  private readonly sinksByFile = new Map<string, Sink[]>();
  /**
   * Function ids a reachable-but-unresolved call site could have named. When a
   * sink's function appears here, the graph does not know that nothing reaches
   * it: the missing edge may be the one that does.
   */
  private readonly unresolvedInto = new Map<string, Array<{ file: string; line: number; callee: string }>>();
  /**
   * Call sites in reachable code that name no function at all: a callee read
   * out of a table, an attribute, or a local holding something the graph could
   * not follow. Any of them could call any function in the repository, so while
   * one exists no function is established outside every path.
   */
  private readonly openSites: Array<{ file: string; line: number; callee: string }> = [];

  constructor(private readonly graph: Graph) {
    for (const entry of graph.entries) {
      if (!this.entryByFn.has(entry.fnId)) this.entryByFn.set(entry.fnId, entry);
    }
    for (const sink of graph.sinks) {
      const list = this.sinksByFile.get(sink.file) ?? [];
      list.push(sink);
      this.sinksByFile.set(sink.file, list);
    }
    this.buildMemberPrefixIndex();
    this.propagateCalls();
    this.indexUnresolvedCalls();
    this.propagateTaint();
  }

  /**
   * Records which functions an unresolved call site could have meant, for the
   * sites that sit in code an entry point reaches. A site nothing reaches could
   * not carry control anywhere, so it cannot weaken an absence claim.
   */
  private indexUnresolvedCalls(): void {
    for (const item of this.graph.unresolved ?? []) {
      if (!this.callReachable.has(item.call.caller)) continue;
      const site = { file: item.call.file, line: item.call.line, callee: item.call.calleeText };
      if (item.candidates.length === 0) {
        this.openSites.push(site);
        continue;
      }
      // The site protects the candidate and everything the resolved graph
      // reaches from it. Keying it by the candidate alone left the code below
      // the candidate unguarded, so a sink one call deeper read `unreachable`.
      for (const candidate of item.candidates) {
        for (const fnId of this.callClosure(candidate)) {
          const list = this.unresolvedInto.get(fnId) ?? [];
          if (list.some((existing) => existing.file === site.file && existing.line === site.line)) continue;
          list.push(site);
          this.unresolvedInto.set(fnId, list);
        }
      }
    }
  }

  /** A function and every function the resolved call graph reaches from it. */
  private callClosure(rootId: string): Set<string> {
    const seen = new Set<string>();
    const queue: string[] = [rootId];
    while (queue.length > 0) {
      const fnId = queue.shift() as string;
      if (seen.has(fnId)) continue;
      seen.add(fnId);
      for (const edge of this.graph.callEdgeByCaller.get(fnId) ?? []) queue.push(edge.callee);
    }
    return seen;
  }

  /**
   * For every value key `F::a.b.c`, register it under each parent path so that
   * tainting `F::a` reaches `F::a.b.c` in one lookup. Linear in path segments.
   */
  private buildMemberPrefixIndex(): void {
    const register = (prefix: string, key: string): void => {
      const list = this.childByPrefix.get(prefix) ?? [];
      list.push(key);
      this.childByPrefix.set(prefix, list);
    };
    const add = (key: string): void => {
      const owner = ownerOf(key);
      const raw = textOf(key);
      // `args[...]` is an element of `args`, so tainting the container taints
      // the element. Without this an entry's `String[] args` would never reach
      // the indexing expression that reads it, which is the whole of a Java
      // `main`'s input. A literal key — PHP's `$_POST['payload']` — is an
      // element too.
      const base = raw.replace(/\[(?:\.\.\.|'[^']*'|"[^"]*")\]/g, '');
      // PHP writes a member as `->` and Ruby a constant as `::`; both are a
      // path separator, so a source seeded at `$request` reaches
      // `$request->getParam` the way a dot-separated one does.
      const parts = base.split(/\.|->/);
      for (let i = 1; i < parts.length; i++) register(`${owner}::${parts.slice(0, i).join('.')}`, key);
      if (base !== raw) register(`${owner}::${base}`, key);
    };
    for (const edge of this.graph.valueEdges) {
      add(edge.src);
      if (!edge.dst.startsWith('sink:')) add(edge.dst);
    }
    for (const [fnId, byName] of this.graph.fnByFile) {
      void byName;
      void fnId;
    }
  }

  private propagateCalls(): void {
    const queue: string[] = [...this.entryByFn.keys()];
    this.drainCalls(queue);
    // A file the program reaches is a file it imports, and importing it runs
    // the module body before any function in it is called. Seeding the module
    // function of every reached file keeps module-level sinks and module-level
    // dynamic call sites inside the analysis instead of below it.
    const reached = new Set<string>();
    for (const fnId of this.callReachable) {
      const fn = this.graph.fns.get(fnId);
      if (fn) reached.add(fn.file);
    }
    for (const fn of this.graph.fns.values()) {
      if (fn.kind === 'module' && reached.has(fn.file) && !this.callReachable.has(fn.id)) queue.push(fn.id);
    }
    this.drainCalls(queue);
  }

  private drainCalls(queue: string[]): void {
    while (queue.length > 0) {
      const fnId = queue.shift() as string;
      if (this.callReachable.has(fnId)) continue;
      this.callReachable.add(fnId);
      for (const edge of this.graph.callEdgeByCaller.get(fnId) ?? []) {
        if (this.callReachable.has(edge.callee)) continue;
        if (!this.callPrev.has(edge.callee)) this.callPrev.set(edge.callee, edge);
        queue.push(edge.callee);
      }
    }
  }

  private seedsFor(fn: FuncRec, paramsTainted: boolean): string[] {
    const seeds: string[] = [];
    if (paramsTainted) {
      for (const param of fn.params) seeds.push(`${fn.id}::${param.name}`);
    }
    const prefixes = fn.file.endsWith('.py')
      ? PY_SOURCE_PREFIXES
      : JVM_SOURCE_EXTENSIONS.some((ext) => fn.file.endsWith(ext))
        ? JVM_SOURCE_PREFIXES
        : fn.file.endsWith('.go')
          ? GO_SOURCE_PREFIXES
          : fn.file.endsWith('.rb')
          ? RB_SOURCE_PREFIXES
          : fn.file.endsWith('.php')
            ? PHP_SOURCE_PREFIXES
            : fn.file.endsWith('.swift')
              ? SWIFT_SOURCE_PREFIXES
              : fn.file.endsWith('.rs')
                ? RUST_SOURCE_PREFIXES
                : fn.file.endsWith('.sh') || fn.file.endsWith('.bash')
                  ? SH_SOURCE_PREFIXES
                  : fn.file.endsWith('.lua')
                    ? LUA_SOURCE_PREFIXES
                    : fn.file.endsWith('.yaml') || fn.file.endsWith('.yml')
                      ? YAML_SOURCE_PREFIXES
                      : fn.file.endsWith('.jl')
                        ? JL_SOURCE_PREFIXES
                      : fn.file.endsWith('.ml')
                        ? ML_SOURCE_PREFIXES
                    : fn.file.toLowerCase().endsWith('.r')
                      ? R_SOURCE_PREFIXES
                    : fn.file.endsWith('.lisp') || fn.file.endsWith('.lsp') || fn.file.endsWith('.asd')
                      ? LISP_SOURCE_PREFIXES
                    : fn.file.endsWith('.clj') || fn.file.endsWith('.cljs') || fn.file.endsWith('.cljc')
                      ? CLJ_SOURCE_PREFIXES
                      : fn.file.endsWith('.scm') || fn.file.endsWith('.ss') || fn.file.endsWith('.sld')
                        ? SCM_SOURCE_PREFIXES
                      : fn.file.endsWith('.jsonnet') || fn.file.endsWith('.libsonnet')
                        ? JSONNET_SOURCE_PREFIXES
                        : fn.file.endsWith('.move')
                          ? MOVE_SOURCE_PREFIXES
                          : isCFamilyPath(fn.file)
                      ? C_SOURCE_PREFIXES
                      : fn.file.endsWith('.cs')
                        ? CS_SOURCE_PREFIXES
                        : TS_SOURCE_PREFIXES;
    for (const prefix of prefixes) {
      if (prefix.includes('.')) continue;
      seeds.push(`${fn.id}::${prefix}`);
    }
    const dotted = prefixes.filter((p) => p.includes('.'));
    for (const key of this.childByPrefix.keys()) {
      if (ownerOf(key) !== fn.id) continue;
      const text = textOf(key);
      if (dotted.some((p) => text.startsWith(p) || p.startsWith(`${text}.`))) seeds.push(key);
    }
    return seeds;
  }

  private propagateTaint(): void {
    const queue: string[] = [];
    for (const entry of this.entryByFn.values()) {
      const fn = this.graph.fns.get(entry.fnId);
      if (!fn) continue;
      for (const seed of this.seedsFor(fn, entry.paramsTainted)) {
        if (this.taintSeeds.has(seed)) continue;
        this.taintSeeds.add(seed);
        queue.push(seed);
      }
    }
    while (queue.length > 0) {
      const state = queue.shift() as string;
      if (this.tainted.has(state)) continue;
      this.tainted.add(state);
      for (const child of this.childByPrefix.get(state) ?? []) {
        if (this.tainted.has(child)) continue;
        if (!this.taintPrev.has(child)) this.taintPrev.set(child, { state });
        queue.push(child);
      }
      for (const edge of this.graph.edgesBySrc.get(state) ?? []) {
        if (this.tainted.has(edge.dst)) continue;
        if (!this.taintPrev.has(edge.dst)) this.taintPrev.set(edge.dst, { state, edge });
        queue.push(edge.dst);
      }
    }
  }

  get entryCount(): number {
    return this.entryByFn.size;
  }

  /**
   * Why a reachability answer could not be given, in terms of what was indexed.
   *
   * "No entry points were discovered in this repository" was false for a tree
   * that plainly has handlers, and it named nothing a reader could act on: the
   * handler was there, the graph simply does not model that framework's
   * registration. The reason now says which languages were indexed, how many,
   * and what the graph counts as an entry point, so the gap is visible.
   */
  private noEntryPointReason(): string {
    const byLang = this.graph.stats?.byLang ?? {};
    const languages = Object.keys(byLang).sort();
    const files = languages.reduce((total, lang) => total + (byLang[lang] ?? 0), 0);
    const subject =
      files > 0
        ? `the ${files} file(s) the graph indexed (${languages.join(', ')})`
        : 'the code the graph indexed';

    return (
      `unknown: no entry point was found in ${subject}, so reachability cannot be decided; ` +
      'reachability is modelled from Spring MVC and Jakarta REST annotations, a servlet override, ' +
      'a Play controller action, `public static void main`, Kotlin `fun main` and Scala `def main` or `@main def` in ' +
      'an object, ' +
      'Flask and FastAPI decorators, Django views and urls.py routes, click commands, process input, ' +
      'JavaScript/TypeScript route registrations, Go route registrations and `func main`, ' +
      'Ruby route registrations and Rails controller actions, PHP route registrations and a script body ' +
      'that reads a superglobal, Rust `fn main`, a `pub extern "C" fn`, an Actix/Rocket route attribute, an Axum `Router::route`, a Warp `.map` handler and a Tonic trait method, and the ways a Python program starts: asyncio.run/main blocks, uvicorn ' +
      'and other ASGI servers, argparse func= dispatch, and decorator-registered tasks — a handler ' +
      'registered some other way is not an entry point here'
    );
  }

  isFunctionReachable(fnId: string): boolean {
    return this.callReachable.has(fnId);
  }

  trace(input: TraceInput): TraceResult {
    const file = normalizePath(input.file);
    const line = input.line;
    const base: TraceResult = {
      state: 'not_analysed',
      evidence: 'none',
      file,
      line,
      reason: '',
      path: [],
    };

    if (!this.graph.fnByFile.has(file)) {
      return { ...base, reason: 'unknown: file was not indexed by the graph (unsupported language, skipped directory, or parse target mismatch)' };
    }

    const enclosing = this.enclosingFunction(file, line);
    const sink = this.pickSink(file, line, input.cwe);

    if (!enclosing) {
      return { ...base, reason: 'unknown: the line is not inside any indexed function' };
    }

    if (this.entryCount === 0) {
      return {
        ...base,
        sink: sink ? this.sinkView(sink) : undefined,
        reason: this.noEntryPointReason(),
      };
    }

    if (sink) {
      if (this.tainted.has(sink.id)) {
        const path = this.taintPath(sink);
        const entry = this.entryForPath(path);
        return {
          state: 'exploitable',
          evidence: 'taint',
          file,
          line,
          reason: `a value from ${entry?.detail ?? 'an entry point'} reaches the ${sink.kind} sink at ${sink.file}:${sink.line}`,
          sink: this.sinkView(sink),
          entry: entry ? { function: this.graph.fns.get(entry.fnId)?.qname ?? entry.fnId, file: entry.file, line: entry.line, kind: entry.kind, detail: entry.detail } : undefined,
          path,
        };
      }
      if (this.callReachable.has(enclosing.id)) {
        return {
          state: 'reachable',
          evidence: 'callgraph',
          file,
          line,
          reason: `the ${sink.kind} sink is in a function reachable from an entry point, but no value path from the entry's inputs was proven`,
          sink: this.sinkView(sink),
          path: this.callPath(enclosing.id),
        };
      }
      const open = this.unresolvedSites(enclosing.id);
      if (open.length > 0) {
        // The function looks unreached only because a call the resolver could
        // not bind might be the one that reaches it. A missing edge is not an
        // absence, so the answer is "could not decide", with the sites named.
        return {
          state: 'not_analysed',
          evidence: 'none',
          file,
          line,
          reason:
            `unknown: the ${sink.kind} sink is in ${fnLabel(enclosing)}, which no resolved entry point reaches, ` +
            `but ${open.length} call site(s) inside reachable code could not be resolved and lead into it ` +
            `(${this.describeSites(open)}), so the absence of a path is not established`,
          sink: this.sinkView(sink),
          path: [],
        };
      }
      if (this.openSites.length > 0) {
        // A call site in reachable code that names no function could be the one
        // that reaches this sink, and nothing in the analysis rules it out. An
        // absence is not established by a graph whose reachable set is open.
        const shown = this.openSites.slice(0, 3).map((site) => `${site.file}:${site.line} ${site.callee}`);
        const more = this.openSites.length - shown.length;
        return {
          state: 'not_analysed',
          evidence: 'none',
          file,
          line,
          reason:
            `unknown: the ${sink.kind} sink is in ${fnLabel(enclosing)}, which no resolved entry point reaches, ` +
            `but ${this.openSites.length} call site(s) in reachable code name no function the graph can follow ` +
            `(${shown.join(', ')}${more > 0 ? ` and ${more} more` : ''}), so the absence of a path is not established`,
          sink: this.sinkView(sink),
          path: [],
        };
      }
      if (this.graph.parseFailures?.has(file)) {
        // The file is in no entry's closure, and the grammar did not read all of
        // it either. The edge that would have reached this function may be in
        // the part nobody parsed, so the absence is not established: that is
        // `unknown` with the reason, not `unreachable`.
        return {
          state: 'not_analysed',
          evidence: 'none',
          file,
          line,
          reason:
            `unknown: the ${sink.kind} sink is in ${fnLabel(enclosing)}, which no entry point reaches, ` +
            'and the file carries a parse error, so the call that would have reached it may be in the part ' +
            'the grammar could not read',
          sink: this.sinkView(sink),
          path: [],
        };
      }
      return {
        state: 'unreachable',
        evidence: 'callgraph',
        file,
        line,
        reason: `the ${sink.kind} sink is in a function that no entry point reaches (${fnLabel(enclosing)}; ${this.analysisNote()})`,
        sink: this.sinkView(sink),
        path: [],
      };
    }

    if (this.callReachable.has(enclosing.id)) {
      return {
        state: 'reachable',
        evidence: 'callgraph',
        file,
        line,
        reason: 'no known sink matches this line; its function is reachable from an entry point',
        path: this.callPath(enclosing.id),
      };
    }
    // No sink was found for this line, so no value path was walked at all: the
    // graph has nothing to say about this weakness class, and a missing call
    // path is not an exclusion. `unreachable` here would tell a reader to ignore
    // a confirmed credential.
    const wanted = cweNumber(input.cwe);
    return {
      state: 'not_modelled',
      evidence: 'none',
      file,
      line,
      reason:
        `not modelled: the graph has no sink kind for ${wanted ? `CWE-${wanted}` : 'the weakness at this line'}, ` +
        'so no path was analysed and reachability does not apply',
      path: [],
    };
  }

  /** Unresolved call sites inside reachable code that name this function. */
  private unresolvedSites(fnId: string): Array<{ file: string; line: number; callee: string }> {
    return this.unresolvedInto.get(fnId) ?? [];
  }

  private describeSites(sites: Array<{ file: string; line: number; callee: string }>): string {
    const shown = sites.slice(0, 3).map((site) => `${site.file}:${site.line} ${site.callee}`);
    const more = sites.length - shown.length;
    return more > 0 ? `${shown.join(', ')} and ${more} more` : shown.join(', ');
  }

  /** What the absence claim rests on, so `unreachable` carries its own analysis. */
  private analysisNote(): string {
    const stats = this.graph.stats;
    // A ratio of nothing is not evidence of completeness: a tree with no
    // repo-internal call site says so rather than printing 0/0.
    const bound = !stats
      ? 'call graph fully bound'
      : stats.internalCalls === 0
        ? 'the tree declares no call site the graph could bind'
        : `${stats.resolvedInternal}/${stats.internalCalls} repo-internal call sites bound`;
    return `${this.entryCount} entry point(s), ${bound}`;
  }

  private enclosingFunction(file: string, line: number): FuncRec | null {
    const byName = this.graph.fnByFile.get(file);
    if (!byName) return null;
    let best: FuncRec | null = null;
    for (const list of byName.values()) {
      for (const fn of list) {
        if (fn.startLine > line || fn.endLine < line) continue;
        if (!best) {
          best = fn;
          continue;
        }
        if (fn.kind === 'module' && best.kind !== 'module') continue;
        if (best.kind === 'module' && fn.kind !== 'module') {
          best = fn;
          continue;
        }
        if (fn.startLine > best.startLine) best = fn;
      }
    }
    return best;
  }

  private pickSink(file: string, line: number, cwe: unknown): Sink | null {
    const candidates = this.sinksByFile.get(file);
    if (!candidates || candidates.length === 0) return null;
    const kinds = sinkKindsForCwe(cwe);
    const wantedCwe = cweNumber(cwe);
    const near = candidates.filter((s) => Math.abs(s.line - line) <= 2);
    if (near.length === 0) return null;
    const score = (sink: Sink): number => {
      let s = 0;
      if (sink.line === line) s += 100;
      s -= Math.abs(sink.line - line) * 10;
      if (kinds.includes(sink.kind)) s += 50;
      if (wantedCwe && (SINK_CWE[sink.kind] ?? '').endsWith(`-${wantedCwe}`)) s += 25;
      return s;
    };
    return near.sort((a, b) => score(b) - score(a))[0] ?? null;
  }

  private sinkView(sink: Sink): TraceResult['sink'] {
    return {
      kind: sink.kind,
      cwe: sink.cwe,
      line: sink.line,
      function: this.graph.fns.get(sink.fnId)?.qname ?? sink.fnId,
      text: sink.text,
    };
  }

  private taintPath(sink: Sink): PathHop[] {
    const chain: Step[] = [];
    let cursor: string | undefined = sink.id;
    let guard = 0;
    while (cursor && guard < MAX_PATH * 4) {
      const step = this.taintPrev.get(cursor);
      if (!step) {
        chain.push({ state: cursor });
        break;
      }
      chain.push({ state: cursor, edge: step.edge });
      cursor = step.state;
      guard += 1;
    }
    chain.reverse();
    return this.hopsFromChain(chain, sink);
  }

  private hopsFromChain(chain: Step[], sink: Sink): PathHop[] {
    const hops: PathHop[] = [];
    const first = chain[0];
    if (!first) return hops;
    const firstFn = this.graph.fns.get(ownerOf(first.state));
    if (firstFn) {
      const entry = this.entryByFn.get(firstFn.id);
      hops.push({
        function: fnLabel(firstFn),
        file: firstFn.file,
        line: entry?.line ?? firstFn.startLine,
        via: 'entry',
        symbol: textOf(first.state),
      });
    }
    for (const step of chain) {
      const edge = step.edge;
      if (!edge) continue;
      if (edge.kind === 'param') {
        const dstFn = this.graph.fns.get(ownerOf(step.state));
        if (!dstFn) continue;
        const paramLine = dstFn.params.find((p) => p.name === textOf(step.state).replace(/^.*\./, ''))?.line ?? dstFn.startLine;
        hops.push({
          function: fnLabel(dstFn),
          file: dstFn.file,
          line: Math.max(paramLine, dstFn.startLine),
          via: 'param',
          symbol: textOf(step.state),
          callSite: { file: edge.file, line: edge.line },
          inferred: this.crossingIsInferred(edge.file, edge.line, dstFn.id),
        });
      } else if (edge.kind === 'return') {
        const dstFn = this.graph.fns.get(ownerOf(step.state));
        if (!dstFn) continue;
        // The value crossed at the call site the edge records, so the call that
        // produced it is what decides whether this hop was inferred.
        hops.push({
          function: fnLabel(dstFn),
          file: dstFn.file,
          line: edge.line,
          via: 'return',
          symbol: textOf(step.state),
          inferred: this.crossingIsInferred(edge.file, edge.line, ownerOf(edge.src)),
        });
      }
    }
    const sinkFn = this.graph.fns.get(sink.fnId);
    hops.push({
      function: sinkFn ? fnLabel(sinkFn) : sink.fnId,
      file: sink.file,
      line: sink.line,
      via: 'sink',
      symbol: `${sink.kind} ${sink.text}`,
    });
    return collapse(hops);
  }

  private callPath(fnId: string): PathHop[] {
    const chain: FuncRec[] = [];
    let cursor: string | undefined = fnId;
    let guard = 0;
    while (cursor && guard < MAX_PATH) {
      const fn = this.graph.fns.get(cursor);
      if (!fn) break;
      chain.push(fn);
      const edge = this.callPrev.get(cursor);
      if (!edge) break;
      cursor = edge.caller;
      guard += 1;
    }
    chain.reverse();
    const hops: PathHop[] = [];
    for (const [index, fn] of chain.entries()) {
      const next = chain[index + 1];
      const edge = next ? this.callEdgesBetween(fn.id, next.id, fn.file) : null;
      hops.push({
        function: fnLabel(fn),
        file: fn.file,
        line: index === 0 ? (this.entryByFn.get(fn.id)?.line ?? fn.startLine) : fn.startLine,
        via: index === 0 ? 'entry' : 'call',
        symbol: edge ? `${edge.file}:${edge.line}` : undefined,
        inferred: (edge?.inferred ?? false) || undefined,
      });
    }
    return hops;
  }

  /**
   * True when the call that handed a value into `callee` at `file:line` was a
   * name match rather than an import. The value edge records the call site but
   * not how it was bound, so the call graph answers that half.
   */
  private crossingIsInferred(file: string, line: number, calleeId: string): boolean | undefined {
    for (const edge of this.callEdgesAt(file, line)) {
      if (edge.callee === calleeId) return edge.inferred || undefined;
    }
    return undefined;
  }

  private callsAt = new Map<string, CallEdge[]>();

  private callEdgesAt(file: string, line: number): CallEdge[] {
    if (this.callsAt.size === 0) {
      for (const edge of this.graph.callEdges) {
        const key = `${edge.file}:${edge.line}`;
        const list = this.callsAt.get(key) ?? [];
        list.push(edge);
        this.callsAt.set(key, list);
      }
    }
    return this.callsAt.get(`${file}:${line}`) ?? [];
  }

  private callEdgesBetween(caller: string, callee: string, file: string): CallEdge | null {
    for (const edge of this.graph.callEdgeByCaller.get(caller) ?? []) {
      if (edge.callee === callee && edge.file === file) return edge;
    }
    for (const edge of this.graph.callEdgeByCaller.get(caller) ?? []) {
      if (edge.callee === callee) return edge;
    }
    return null;
  }

  private entryForPath(path: PathHop[]): EntryPoint | undefined {
    const first = path[0];
    if (!first) return undefined;
    for (const entry of this.entryByFn.values()) {
      const fn = this.graph.fns.get(entry.fnId);
      if (fn && fnLabel(fn) === first.function && fn.file === first.file) return entry;
    }
    return undefined;
  }
}

export function fnLabel(fn: FuncRec): string {
  return fn.routeLabel ?? fn.qname;
}

function collapse(hops: PathHop[]): PathHop[] {
  const out: PathHop[] = [];
  for (const hop of hops) {
    const last = out[out.length - 1];
    if (last && last.function === hop.function && last.via === hop.via) {
      last.line = hop.line;
      last.symbol = hop.symbol;
      continue;
    }
    out.push({ ...hop });
  }
  return out;
}

export function normalizePath(file: string): string {
  return file
    .split('\\')
    .join('/')
    .replace(/^\.\//, '')
    .replace(/^\/+/, '');
}

export function stateLabel(state: ReachState): string {
  switch (state) {
    case 'exploitable':
      return 'exploitable';
    case 'reachable':
      return 'reachable';
    case 'unreachable':
      return 'unreachable';
    case 'not_modelled':
      return 'not modelled';
    default:
      return 'not analysed';
  }
}
