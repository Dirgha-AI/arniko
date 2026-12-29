/**
 * Data model for the code graph spike (ARNI-16).
 *
 * Two shapes live here. `ParsedFile` is what one file yields on its own, with
 * no knowledge of any other file — it is what gets cached in SQLite so an
 * unchanged file is never reparsed. `Graph` is the resolved, repo-wide view
 * built from every `ParsedFile`: calls bound to concrete functions, value-flow
 * edges, entry points and sinks. Tracing runs on `Graph`.
 */

/**
 * A language the graph has a grammar and an extractor for.
 *
 * `go`, `rb`, `php`, `kt`, `scala`, `c`, `cpp`, `cs`, `swift`, `rs`, `sh` and
 * `yaml` are here for the same reason `java` is: a repository in one of them
 * gets the six-state treatment rather than a `language_not_modelled` line.
 *
 * `r` is the R language: `name <- function(...)` defines the function `name`,
 * `commandArgs` is the script's command line, and `system`/`system2`/`eval`
 * are effects. `parse/r.ts` reads it.
 *
 * `kt` and `scala` share Java's JVM model — package-qualified types, Spring and
 * Jakarta annotations, servlet and Play controller bases — through
 * `parse/jvm.ts`, and keep their own AST walks. Rust has its own module model:
 * `crate::module::fn` calls, `impl` methods, and handler attributes are read by
 * `parse/rust.ts` and bound by the resolver's Rust branch. Bash has positional
 * parameters (`$1`..`$9`, `$@`, `$*`) rather than declared names, and a
 * command word is a call; `parse/bash.ts` reads both. Lua names a function
 * through its table (`M.run`, `M:run`), and `parse/lua.ts` binds the call to
 * the qualified name it spells. JSON is data rather than a program:
 * `parse/json.ts` records no functions, calls or sinks, so a document is
 * analysed without pretending to be executable. XML is data for the same
 * reason: `parse/xml.ts` validates the document and records no executable
 * structure. Solidity has no free functions in the module model: a contract,
 * interface or library is a class and its public or external functions are
 * entries, read by `parse/solidity.ts`. HTML is markup rather than a program:
 * `parse/html.ts` records no functions, calls or sinks, so a document is read
 * and validated without pretending to be executable. Julia names a function
 * with `function f(x) ... end` or `f(x) = expr`, and a module qualifies it
 * (`Web.run_job`), read by `parse/julia.ts`. OCaml names a function with
 * `let f x = ...` or `let f = fun x -> ...`, and a file's module name qualifies
 * it (`Web.run_job`), read by `parse/ocaml.ts`. YAML is data: `parse/yaml.ts`
 * reads anchors and aliases as assignments and reads, and a CI document's
 * `run`/`script` text as a command sink. Common Lisp has only forms: a list
 * whose head is a symbol is a call, `defun`/`defmethod`/`lambda` define the
 * functions, and `parse/lisp.ts` reads the binding and clause forms by name.
 * Scheme is a Lisp-1 read by `parse/scheme.ts`: `(define (run cmd) ...)` is a
 * function, a quoted form is data, and `(command-line)` is the process argv.
 * Clojure has no per-file namespace: `parse/clojure.ts` reads `defn`/`-main`,
 * expands `:require` aliases for sink matching, and records `let` bindings as
 * assignments.
 * Jsonnet is a configuration language with its own tokenizer and bounded
 * native parser. `std.parseJson` is a deserialization sink, but `std.extVar`
 * alone does not establish attacker-controlled input. Unlike a JSON
 * deserializer, empty and malformed inputs are failures, not empty graphs.
 * Circom is read by `parse/circom.ts` with its own tokenizer and parser: a
 * template and a function are functions, `include` is a file read and the main
 * component is the entry.
 * Cairo has
 * the same shape in its own syntax: an `#[external(v0)]` function is an entry and
 * `library_call_syscall` is a code-injection sink, read by `parse/cairo.ts`.
 */
export type Lang =
  | 'ts' | 'js' | 'py' | 'java' | 'go' | 'rb' | 'php'
  | 'kt' | 'scala' | 'c' | 'cpp' | 'cs' | 'swift' | 'rs' | 'sh' | 'lua'
  | 'json' | 'sol' | 'xml' | 'yaml' | 'html' | 'jl' | 'r' | 'lisp' | 'clj' | 'scm' | 'ml' | 'jsonnet' | 'circom' | 'cairo';

export type FuncKind = 'function' | 'method' | 'constructor' | 'getter' | 'setter' | 'module';

export type SinkKind =
  | 'command_exec'
  | 'sql_injection'
  | 'fs_write'
  | 'fs_read'
  | 'code_injection'
  | 'deserialization'
  | 'outbound_http'
  | 'xpath_injection'
  | 'ldap_injection'
  | 'weak_crypto'
  | 'weak_random'
  /**
   * C and C++ only. A copy or format call whose destination or size is the
   * caller's value runs past the end of a buffer; CWE-787 is the out-of-bounds
   * write and CWE-120 the unbounded copy into a fixed destination.
   */
  | 'buffer_overflow'
  /** A printf-family format string built from a value rather than a literal — CWE-134. */
  | 'format_string';

export type EntryKind = 'http' | 'cli' | 'stdin' | 'env';

export interface ParamRec {
  name: string;
  index: number;
  line: number;
  /**
   * The declared type when it names one class: `IOInterface $io` in PHP.
   * Absent for builtins, unions and untyped parameters.
   */
  type?: string;
}

export interface FuncRec {
  /** Stable id: `<file>:<qname>:<startLine>`. Never reused across builds. */
  id: string;
  file: string;
  /** Qualified name within the file: `Handler.handle`, `outer.inner`, `__module`. */
  qname: string;
  name: string;
  kind: FuncKind;
  /** True only for a method directly on a Jsonnet file's outermost object expression. */
  jsonnetField?: boolean;
  className?: string;
  startLine: number;
  endLine: number;
  params: ParamRec[];
  exported: boolean;
  /** `export default` — how a pages-router API route exports its handler. */
  defaultExport?: boolean;
  async: boolean;
  decorators: string[];
  /** Human label for an anonymous handler: `POST /run` instead of `<anon@L7>`. */
  routeLabel?: string;
  /**
   * Go's receiver variable, as declared: `s` in `func (s *Server) handle()`.
   * Go has no `this`, so `s.other()` names a method on the receiver's type, and
   * without the variable name the resolver cannot tell it from a call on a
   * package.
   */
  receiver?: string;
  /** The declared return type when it names one class, as written. */
  returnType?: string;
  /**
   * The function whose `return` statement is this function literal:
   * `export function login() { return (req, res) => {...} }` marks the arrow as
   * returned by `login`. Set only for a literal written in the return statement
   * itself, so a function the factory defines and does not return is not one.
   */
  returnedBy?: string;
}

export interface ClassRec {
  name: string;
  /**
   * True when the declaration is an interface rather than a class.
   *
   * Only C# sets it today, and only C# needs it: its methods have no body, so a
   * call bound to one would end every path at a declaration instead of at the
   * code that runs.
   */
  isInterface?: boolean;
  /** The enclosing type's name when this class is nested; absent for a top-level type. */
  outer?: string;
  file: string;
  startLine: number;
  endLine: number;
  /** Base class names as written at each `extends` / `(Base)` position. */
  bases: string[];
}

/**
 * A field or auto-property with the type it declares.
 *
 * C# types a call through the field, never through the value: `_svc.Handle(x)`
 * is a call on an `IOrderService` because that is what the field says it is,
 * and the class is chosen by dependency injection rather than written down at
 * the call site. Without the declared type the resolver has nothing to follow.
 */
export interface FieldRec {
  className: string;
  name: string;
  /** The type as written: `IOrderService`, `List<Order>`, `Order?`. */
  type: string;
}

/**
 * One `services.AddScoped<IOrderService, OrderService>()` registration.
 *
 * This is the repository's own statement of which class serves an interface,
 * and it is the only evidence a C# call through an injected interface has. A
 * type with no registration and no single implementer stays unresolved.
 */
export interface DiRec {
  /** The service type, as written: `IOrderService`. */
  service: string;
  /**
   * The implementation type as the registration wrote it, when it names one.
   *
   * The dots are kept: `App.Service.OrderService` and `OrderService` are the
   * same type only where the file's namespaces say so, and reducing the name
   * here would let a same-named class elsewhere take the binding.
   */
  implementation: string | null;
  file: string;
  line: number;
}

export interface ImportName {
  imported: string;
  local: string;
}

export interface ImportRec {
  source: string;
  names: ImportName[];
  /** `importstr` reads text; `code` binds evaluated Jsonnet; absent is an older/other-language import. */
  kind?: 'code' | 'importstr';
  /** `import * as ns from 'x'` in TS, `import x` in Python. */
  namespace?: string;
  /** Lexically bound Jsonnet `import` receiver, distinct across shadowed aliases. */
  namespaceRef?: string;
  line: number;
}

/**
 * Symbol references and inner calls found inside one expression.
 *
 * `refs` are fully qualified value keys of the form `<functionId>::<path>`,
 * where path is a member chain such as `req.query.cmd`. Fixing the owning
 * function at parse time means the derivation pass never has to re-derive
 * scoping: a closure that reads an outer local already points at the outer
 * function's key.
 */
export interface RefSet {
  refs: string[];
  calls: string[];
  /** True when the expression concatenates, formats or interpolates a string. */
  built?: boolean;
}

export interface CallRec {
  id: string;
  caller: string;
  /** Callee as written: `exec`, `db.query`, `os.system`. */
  calleeText: string;
  root: string;
  /** Lexically bound Jsonnet literal `import` source; never inferred from a matching name. */
  importSource?: string;
  /** Lexical Jsonnet target; `null` keeps an ambiguous repeated binding open. */
  localTarget?: string | null;
  /** Lexical key matching `ImportRec.namespaceRef` for a direct imported field. */
  importReceiver?: string;
  /** Member or attribute name when the callee is `root.prop`, else null. */
  prop: string | null;
  file: string;
  line: number;
  args: RefSet[];
  /**
   * The call's keyword arguments, by name.
   *
   * A call's behaviour is often decided by a keyword rather than by its
   * position: `yaml.load(doc, Loader=SafeLoader)` is safe and
   * `yaml.load(doc, Loader=Loader)` is not, and `subprocess.run(cmd,
   * shell=True)` is a different call from the same thing without it. Dropping
   * the names left the graph judging the callee's name alone, which is how a
   * safe-loader parse became a deserialisation sink.
   */
  kwargs?: KwargRec[];
  /** The callee reads a request/argv/stdin source, so its result is tainted. */
  source?: boolean;
  /**
   * Arguments that name a function rather than a value: `qsort(items, n, size,
   * compare)` and `handlers_register(handle, argv[1])`.
   *
   * The name is not a value a taint path carries, but it is an edge: the
   * callee's parameter holds the function, and whatever the callee does with
   * that parameter runs it. Recording the position lets the resolver draw the
   * edge from the callee to the callback, which is the difference between a
   * sink in a callback being `reachable` and being read as unreachable.
   */
  fnArgs?: Array<{ index: number; name: string }>;
  /**
   * Indexes of arguments that are function literals — `Silencer::call(fn, …)`.
   * A call through a parameter is open only when some call site can hand it a
   * function; an argument that is a literal is the one shape the parser can
   * see without resolving the callee.
   */
  closureArgs?: Array<{ index: number; id: string }>;
  /**
   * PHP array callables passed as arguments — `[$this->runtime, 'invoke']`.
   * The object is the receiver as written and the method is the literal name;
   * the resolver types the receiver and binds the method it names.
   */
  callableArgs?: Array<{ index: number; method: string; object: string }>;
  /**
   * PHP string-literal arguments — `run('perform')`. A string is how PHP names
   * a function or a static method, so the resolver reads it as a callable name
   * rather than as an opaque value.
   */
  stringArgs?: Array<{ index: number; value: string }>;
  /**
   * A callee the language chooses at run time: Ruby's `send(name, x)` and PHP's
   * `call_user_func([$class, $method], x)`.
   *
   * The site names no function, so it is recorded as a call through a value
   * rather than as an external call. Reading it as external would let every
   * finding behind it answer `unreachable` on the strength of a missing edge.
   */
  dynamic?: boolean;
}

/** One keyword argument: its name, and the chain it was given when that is a name. */
export interface KwargRec {
  name: string;
  /** The value as written when it is a name or attribute chain, else null. */
  value: string | null;
  /** True when the value is a literal, so it carries no reference. */
  literal: boolean;
}

export interface AssignRec {
  func: string;
  /** Assignment target as written: `cmd`, `q`, `this.state`. */
  target: string;
  value: RefSet;
  /** Constructor name when the right-hand side is `new X(...)`. */
  ctor?: string;
  line: number;
  /**
   * The function the right-hand side names, when it names one: `cb = handle`
   * and `ops->read = my_read`.
   *
   * A C function pointer is a value the language calls through, so the call
   * site `cb(x)` names no function by itself. Where the assignment is in the
   * file, it does name one, and the resolver binds the call to it rather than
   * treating the site as unknowable. The name is kept out of `value.refs`
   * because a function is not a value a taint path can carry.
   */
  alias?: string;
  /**
   * The function literal the right-hand side is, when it is one: `f = lambda
   * x: x`, `$f = static function () {}`, `const f = () => {}`.
   *
   * A local holding a closure is a callable the graph can place: the call
   * `f(x)` runs the literal's body, so it is an edge rather than a call through
   * a value that could name anything.
   */
  closureId?: string;
  /**
   * True when the right-hand side contains a function literal anywhere in it,
   * as a table of handlers does: `HANDLERS = {'install': lambda cmd: ...}`.
   *
   * A call through that value can reach a function the repository wrote, so
   * the site stays open; the flag is what lets the resolver tell that apart
   * from a value that only ever holds library code.
   */
  holdsClosure?: boolean;
}

export interface ReturnRec {
  func: string;
  value: RefSet;
  line: number;
}

export interface SinkRec {
  id: string;
  file: string;
  func: string;
  line: number;
  kind: SinkKind;
  cwe: string;
  text: string;
  args: RefSet;
  /** False when every argument is a literal, so the call cannot carry user input. */
  dynamic: boolean;
}

export interface ControlRec {
  func: string;
  fromLine: number;
  toLine: number;
  kind: 'seq' | 'branch' | 'loop' | 'try';
}

/** A framework registration found in the file: `app.post('/run', handler)`. */
export interface RouteRec {
  framework: string;
  verb: string;
  path: string;
  /** Resolved at parse time for inline handlers, else the identifier text. */
  handlerId?: string;
  handlerName?: string;
  /**
   * The type whose body registered the route, when the language declares routes
   * inside one.
   *
   * `routes.get("items", use: show)` is inside a Swift controller, and two
   * controllers in one file may each declare a `show`. Without the declaring
   * type the resolver picks the first method of that name in the file, which is
   * an invented edge and reads downstream as a path that does not exist.
   */
  handlerClass?: string;
  /**
   * The function a handler factory is called by name: `login` in
   * `app.post('/login', login())`. The route's handler is what that function
   * returns, so the entries are the functions it returns directly
   * (`FuncRec.returnedBy`), never the factory itself, which runs once at
   * registration. A factory that cannot be resolved yields no entry.
   */
  handlerFactory?: string;
  router: string;
  line: number;
}

/**
 * A start a program only has when something runs it: a script body, an ASGI
 * server, a CLI dispatcher, a worker registered by a decorator.
 *
 * A module that is imported and never run has no such start, which is why these
 * live beside the framework registrations rather than being assumed: assuming
 * one would make every module a place an attacker can enter.
 */
export interface ConsoleEntryRec {
  line: number;
  /** `script` (`__main__`), `server` (`uvicorn.run(app)`), `argv` (argparse `func=`), `worker` (decorator), `ffi` (`pub extern "C" fn`). */
  kind: 'script' | 'server' | 'argv' | 'worker' | 'ffi';
  /** The function that runs, as written, when the start names one. */
  handlerName?: string;
  /** The function in this file, when the parser could place it. */
  handlerId?: string;
  /** `asyncio.run main`, `__main__ block`, `uvicorn app`, `@app.task`, `argparse func=feed`. */
  detail: string;
}

/** A read of argv, stdin or the environment, which is a source for CLI entries. */
export interface SourceRec {
  func: string;
  kind: EntryKind;
  /** The root expression, e.g. `process.argv`, `sys.argv`, `input()`. */
  root: string;
  line: number;
}

export interface ParsedFile {
  path: string;
  lang: Lang;
  /** Java's declared package. A type's identity is `package + name`, not a path. */
  pkg?: string;
  sha: string;
  lines: number;
  parseError?: string;
  imports: ImportRec[];
  functions: FuncRec[];
  classes: ClassRec[];
  calls: CallRec[];
  assigns: AssignRec[];
  returns: ReturnRec[];
  sinks: SinkRec[];
  control: ControlRec[];
  routes: RouteRec[];
  sources: SourceRec[];
  /** Starts that only exist when the program is run rather than imported. */
  console: ConsoleEntryRec[];
  /**
   * Functions passed as arguments — `exec(cmd, (e, out) => ...)`, `arr.map(x => ...)`.
   * They run when the callee runs, so they are reachable wherever their
   * enclosing function is, even though nothing in the repo "calls" them.
   */
  callbacks: { caller: string; callee: string; line: number }[];
  /**
   * C# fields and auto-properties with their declared types.
   *
   * A C# call goes through the field, and the field is what names the type:
   * `_svc.Handle(x)` cannot be bound without knowing `_svc` is an
   * `IOrderService`. Optional because every other language types a receiver
   * through a constructor or an import.
   */
  fields?: FieldRec[];
  /** C# dependency-injection registrations, which decide which class serves an interface. */
  diRegistrations?: DiRec[];
}

export interface CallEdge {
  caller: string;
  callee: string;
  file: string;
  line: number;
  /**
   * True when the edge exists because one function in the repo has the callee's
   * name, not because an import named it. The path it contributes is marked the
   * same way, so a reader can tell a walked route from a matched name.
   */
  inferred?: boolean;
}

export interface ValueEdge {
  src: string;
  dst: string;
  kind: 'assign' | 'return' | 'param' | 'sink' | 'global';
  file: string;
  line: number;
  func: string;
}

export interface EntryPoint {
  fnId: string;
  file: string;
  line: number;
  kind: EntryKind;
  detail: string;
  /**
   * True when the entry's parameters carry attacker input — a request handler,
   * whose arguments come from the request. False for a start that receives its
   * arguments from our own code: `asyncio.run(main("core"))` passes a literal,
   * and calling it attacker input is how a service's own constants become a
   * proven injection.
   */
  paramsTainted: boolean;
}

export interface Sink {
  id: string;
  file: string;
  line: number;
  fnId: string;
  kind: SinkKind;
  cwe: string;
  text: string;
  dynamic: boolean;
}

export interface GraphStats {
  files: number;
  lines: number;
  functions: number;
  classes: number;
  calls: number;
  resolvedCalls: number;
  /** Calls whose target name the repo defines somewhere — the fair denominator. */
  internalCalls: number;
  resolvedInternal: number;
  /** Bindings added by name-uniqueness inference, if that mode was on. */
  inferredCalls?: number;
  /** Bindings supplied from a file (a model's or a human's choices). */
  forcedCalls?: number;
  entries: number;
  sinks: number;
  valueEdges: number;
  parseErrors: number;
  byLang: Record<string, number>;
}

export interface Graph {
  root: string;
  files: Map<string, ParsedFile>;
  fns: Map<string, FuncRec>;
  fnByFile: Map<string, Map<string, FuncRec[]>>;
  calls: CallRec[];
  callEdges: CallEdge[];
  callEdgeByCaller: Map<string, CallEdge[]>;
  valueEdges: ValueEdge[];
  edgesBySrc: Map<string, ValueEdge[]>;
  entries: EntryPoint[];
  sinks: Sink[];
  stats: GraphStats;
  /** Calls the resolver could not bind but whose target name exists in the repo. */
  unresolved?: Array<{ call: CallRec; candidates: string[] }>;
  /**
   * Files the grammar could not read whole.
   *
   * A persisted graph keeps no `ParsedFile`, so this travels as its own field:
   * a sink in one of these files cannot be called unreachable, because the call
   * that reaches it may be in the part nobody parsed.
   */
  parseFailures?: Set<string>;
}

/**
 * What the graph can say about one line.
 *
 * `not_modelled` is the state for a weakness class the graph has no sink kind
 * for — a hard-coded credential, a missing authentication check. There is no
 * path to prove and none to exclude, so the line is neither reachable nor
 * unreachable, and saying either would be a claim about work that was never done.
 */
export type ReachState = 'exploitable' | 'reachable' | 'unreachable' | 'not_modelled' | 'not_analysed';

export interface PathHop {
  function: string;
  file: string;
  /** Line inside this hop's own file. */
  line: number;
  /** How the previous hop handed a value (or control) to this one. */
  via: 'entry' | 'call' | 'param' | 'return' | 'assign' | 'sink' | 'global';
  symbol?: string;
  /** The edge into this hop was a name-uniqueness binding, not an import. */
  inferred?: boolean;
  /** For an interprocedural hop: where the call that crossed the boundary sits. */
  callSite?: { file: string; line: number };
}

export interface TraceResult {
  state: ReachState;
  /** `taint` when a value path was proven, `callgraph` when only reachability was. */
  evidence: 'taint' | 'callgraph' | 'none';
  file: string;
  line: number;
  reason: string;
  sink?: { kind: string; cwe: string; line: number; function: string; text: string };
  entry?: { function: string; file: string; line: number; kind: string; detail: string };
  path: PathHop[];
}
