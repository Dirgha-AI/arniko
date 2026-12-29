/**
 * Calls whose return value is attacker-controlled.
 *
 * `req.query.cmd` is a member read and is handled by symbol paths. But real
 * handlers also use accessor calls: `request.args.get('cmd')`,
 * `req.get('x')`, `process.argv.slice(2)`, `input()`, `request.get_json()`.
 * Those are calls whose result carries input, so the value that comes back is
 * a taint source even though the callee is a library we cannot resolve.
 */

import type { Lang } from './types.js';

const TS_PREFIXES = ['req.', 'request.', 'event.', 'ctx.', 'c.req', 'process.argv', 'process.stdin'];
const PY_PREFIXES = ['request.', 'flask.request', 'sys.argv', 'sys.stdin'];
/**
 * Java servlet and Spring calls that hand a request's value back. A pooled
 * connection is not in here on purpose: `getConnection` is a database handle,
 * and the value it returns is a resource rather than an attacker's string.
 */
const JAVA_PREFIXES = ['request.', 'req.'];
const JAVA_EXACT = new Set([
  'request.getParameter',
  'request.getHeader',
  'request.getQueryString',
  'request.getCookies',
  'request.getInputStream',
  'request.getReader',
  'request.getPathInfo',
  'request.getRequestURI',
  'request.getRequestURL',
  'System.getenv',
  'getParameter',
  'getHeader',
]);

const PY_EXACT = new Set(['input', 'input()', 'request.get_json', 'self.request']);

/**
 * The Kotlin and Scala spellings of the same reads.
 *
 * `readLine()` is stdin in both languages, `readln()` is its Kotlin 1.6 name, and
 * `StdIn.readLine()` is Scala's. A Kotlin or Scala service reads a request
 * through the same servlet and Spring accessors Java does, so those come from the
 * Java table above.
 */
const KT_SCALA_EXACT = new Set([
  'readLine',
  'readline',
  'readln',
  'StdIn.readLine',
  'StdIn.readInt',
  'StdIn.readAllLines',
  'scala.io.StdIn.readLine',
]);

/**
 * Go's outside input, in the three shapes a Go service has it: the process
 * arguments, the `flag` package, and the request objects of the routers people
 * actually use (`net/http`, gin, echo, chi).
 */
const GO_PREFIXES = ['os.Args', 'flag.Arg', 'flag.String', 'flag.Int', 'flag.Bool', 'flag.Parse', 'r.URL', 'r.Form', 'r.PostForm', 'r.Header', 'r.Body', 'c.Query', 'c.Param', 'c.PostForm', 'c.Bind'];
const GO_EXACT = new Set(['os.Getenv', 'os.Environ', 'r.FormValue', 'r.URL.Query', 'req.URL.Query', 'gin.Context.Query']);

/**
 * Ruby's outside input. Rails and Sinatra hand a request's values back through
 * `params`, `request`, `cookies` and `session`, and a task or script reads
 * `ARGV`. `ENV` is absent on purpose: an operator sets it, an attacker does not,
 * and the same decision is recorded for every other language here.
 */
const RB_PREFIXES = ['params', 'request.', 'cookies', 'session', 'ARGV', '$stdin', 'STDIN'];
const RB_EXACT = new Set(['gets', 'readline', 'request.params', 'request.body', 'request.query_parameters']);

/**
 * PHP has no request object to speak of: the superglobals are the input, plus
 * the CLI's `$argv`.
 */
const PHP_PREFIXES = ['$_GET', '$_POST', '$_REQUEST', '$_COOKIE', '$_FILES', '$argv', '$request->', '$req->'];
/**
 * `filter_input` reads one of the superglobals by name, and the header helpers
 * hand back request headers. `$_SERVER` is deliberately absent: its keys mix
 * attacker-controlled header values with paths the program itself set, and a
 * table that cannot tell them apart would taint by accident.
 */
const PHP_EXACT = new Set(['filter_input', 'filter_input_array', 'apache_request_headers', 'getallheaders']);

/**
 * The three C calls that read the standard input without being told to.
 *
 * `fgets`, `getline` and `fscanf` name their stream, so the graph cannot say it
 * is `stdin`; treating them as input made a function that reads a config file
 * an entry point whose parameters were attacker data. `gets` and `getchar` read
 * `stdin` and nothing else, and `scanf` reads it too.
 */
const C_STDIN = new Set(['gets', 'getchar', 'scanf']);

/**
 * C# reads a request through a property chain on `Request`, and a console
 * program through `args`, `Console.ReadLine` or the command-line API.
 *
 * `Environment.GetEnvironmentVariable` is absent for the same reason every other
 * language here omits it: an operator sets the environment, an attacker does not.
 */
const CS_REQUEST_PREFIXES = [
  'Request.',
  'req.',
  'HttpContext.Request',
  'context.Request',
  'ctx.Request',
  'this.Request',
];

/**
 * Swift's outside input.
 *
 * On a server the request object is Vapor's `req`/`request`, which hands a
 * value back through `parameters.get`, `query.decode`, `content.decode` and
 * `body.string`. A command-line tool reads `CommandLine.arguments` and
 * `readLine()`. `ProcessInfo.processInfo.environment` is absent for the reason
 * every other language here gives: an operator sets the environment, an
 * attacker does not.
 */
const SWIFT_PREFIXES = ['req.', 'request.', 'CommandLine.arguments'];
const SWIFT_EXACT = new Set(['readLine', 'readLine()']);

/**
 * Rust's outside input. `std::env::args` is the process boundary; the rest are
 * the request values an Actix, Axum or Rocket handler reads back off its
 * request/extractor. The environment is absent as it is in every other table:
 * an operator sets it, an attacker does not.
 */
const RS_PROCESS_PREFIXES = ['std::env::args', 'env::args'];
const RS_REQUEST_PREFIXES = ['req.', 'request.', 'Path(', 'Query(', 'Form('];
const RS_EXACT = new Set([
  'std::env::args',
  'env::args',
  'std::io::stdin',
  'stdin',
  'req::query_string',
  'query_string',
]);

/**
 * Bash's process-level input: the builtins that read the standard input. A
 * script's positional parameters (`$1`..`$9`, `$@`, `$*`) are its parameters,
 * seeded by the entry point rather than by a name table.
 */
const SH_STDIN = new Set(['read', 'mapfile', 'readarray']);

/** Lua's process-level input: the standard library's stdin readers. */
const LUA_STDIN = new Set(['io.read', 'io.lines']);

/** OCaml's process-level input: the standard library's stdin readers. */
const ML_STDIN = new Set(['input_line', 'read_line', 'Stdlib.input_line', 'Stdlib.read_line']);

/** Julia's process-level input: `readline()` with no stream reads stdin. */
const JL_STDIN = new Set(['readline']);

/**
 * Jsonnet's external input: `std.extVar("name")` reads a value the caller
 * passed in when the file was evaluated. A file with no ext vars has no input.
 */
const JSONNET_SOURCES = new Set(['std.extVar']);

/**
 * R's process-level input: the script's arguments and the standard input.
 * `commandArgs` is what an `Rscript` invocation hands the program; `readline`
 * and a bare `scan()` read stdin. A `scan(file = ...)` or `readLines(path)` is
 * not here, because the file it names is a path the program chose rather than
 * the process boundary.
 */
const R_STDIN = new Set(['commandArgs', 'readline', 'scan']);
const R_KNOWN_NAMESPACES = /^(?:base|utils|DBI|httr|curl)::/;

/**
 * Scheme's process-level input: `(command-line)` returns the argv list, and
 * `read-line` / `read-char` read the current input port, which a script's is
 * stdin.
 */
const SCM_STDIN = new Set(['read-line', 'read-char']);
const SCM_ARGV = new Set(['command-line']);

/**
 * Common Lisp's process-level input: the stream readers that default to
 * `*standard-input*`. The command line is read through the symbol
 * `uiop:command-line-arguments` and its function spelling of the same name.
 */
const LISP_STDIN = new Set(['read', 'read-line', 'read-char']);

/** The command line read as a call (`uiop:command-line-arguments`); the
 * variable spellings (`*posix-argv*`) are recorded by the extractor. */
const LISP_ARGV = new Set(['uiop:command-line-arguments', 'uiop:raw-command-line-arguments', 'command-line-arguments']);

/**
 * Clojure's stdin reader. The command line is the var `*command-line-args*`,
 * which is a symbol rather than a call; the tracer seeds it by name.
 */
const CLJ_STDIN = new Set(['read-line', 'clojure.core/read-line']);

/**
 * Process-level inputs only: argv, stdin, `input()`. These make a function a
 * CLI entry point. Request-object calls are *not* here, because a library
 * function that happens to call `req.get(...)` is not an entry point.
 */
export function isProcessSource(lang: Lang, calleeText: string): boolean {
  if (lang === 'java' || lang === 'kt' || lang === 'scala') {
    // A `main` is the one process-level entry Java has, and the extractor
    // records it directly; nothing else here is an entry point.
    return false;
  }
  if (lang === 'go') {
    // `os.Args` and `flag` are the process-level inputs; a router's
    // `r.URL.Query()` is attacker input but not a program entry.
    return calleeText.startsWith('os.Args') || calleeText.startsWith('flag.Arg');
  }
  if (lang === 'rb') {
    // `ARGV`, a read from stdin and a line read are the process boundary;
    // `params` is attacker input but only inside a request.
    return calleeText.startsWith('ARGV') || calleeText.startsWith('$stdin') || calleeText.startsWith('STDIN') || calleeText === 'gets' || calleeText === 'readline';
  }
  if (lang === 'php') {
    return calleeText.startsWith('$argv') || calleeText.startsWith('STDIN') || calleeText === 'fgets' || calleeText === 'readline' || calleeText === 'stream_get_contents';
  }
  if (lang === 'cs') {
    return (
      calleeText.startsWith('Environment.GetCommandLineArgs') ||
      calleeText.startsWith('Console.ReadLine') ||
      calleeText.startsWith('Console.In') ||
      calleeText.startsWith('Console.OpenStandardInput')
    );
  }
  if (lang === 'py') {
    return calleeText.startsWith('sys.argv') || calleeText.startsWith('sys.stdin') || calleeText === 'input' || calleeText === 'input()';
  }
  if (lang === 'c' || lang === 'cpp') {
    // `argv` is not here: it is a parameter of `main`, and the entry point seeds
    // the parameters it is given rather than every local that shares the name.
    return C_STDIN.has(calleeText);
  }
  if (lang === 'swift') {
    // `CommandLine.arguments` and `readLine()` are the process boundary; a
    // Vapor request's accessors are attacker input but only inside a route.
    return calleeText.startsWith('CommandLine.arguments') || calleeText === 'readLine' || calleeText === 'readLine()';
  }
  if (lang === 'rs') {
    // Only argv and stdin make a function an entry point. A handler's request
    // accessors are attacker input but the attribute or router names the entry.
    return RS_PROCESS_PREFIXES.some((prefix) => calleeText.startsWith(prefix)) || RS_EXACT.has(calleeText);
  }
  if (lang === 'sh') {
    // `read`, `mapfile` and `readarray` read the standard input. A script's
    // positional parameters are its parameters, seeded by the entry point.
    return SH_STDIN.has(calleeText);
  }
  if (lang === 'lua') return LUA_STDIN.has(calleeText);
  if (lang === 'ml') return ML_STDIN.has(calleeText);
  if (lang === 'jl') return JL_STDIN.has(calleeText);
  if (lang === 'scm') return SCM_STDIN.has(calleeText) || SCM_ARGV.has(calleeText);
  if (lang === 'cairo') return false;
  if (lang === 'circom') return false;
  if (lang === 'jsonnet') return JSONNET_SOURCES.has(calleeText);
  // YAML has no process input: a workflow's expressions are read by the
  // extractor as references, not as calls, so none of them is a process start.
  if (lang === 'yaml') return false;
  if (lang === 'r') return R_STDIN.has(calleeText.replace(R_KNOWN_NAMESPACES, ''));
  if (lang === 'lisp') return LISP_STDIN.has(calleeText) || LISP_ARGV.has(calleeText);
  if (lang === 'clj') return CLJ_STDIN.has(calleeText);
  if (lang === 'dart') return calleeText === 'stdin' || calleeText.startsWith('stdin.');
  return calleeText.startsWith('process.argv') || calleeText.startsWith('process.stdin');
}

export function isSourceCall(lang: Lang, calleeText: string): boolean {
  if (lang === 'go') {
    if (GO_EXACT.has(calleeText)) return true;
    return GO_PREFIXES.some((prefix) => calleeText.startsWith(prefix));
  }
  if (lang === 'rb') {
    if (RB_EXACT.has(calleeText)) return true;
    return RB_PREFIXES.some((prefix) => calleeText.startsWith(prefix));
  }
  if (lang === 'php') {
    if (PHP_EXACT.has(calleeText)) return true;
    return PHP_PREFIXES.some((prefix) => calleeText.startsWith(prefix));
  }
  if (lang === 'java' || lang === 'kt' || lang === 'scala') {
    if (JAVA_EXACT.has(calleeText)) return true;
    if (KT_SCALA_EXACT.has(calleeText)) return true;
    return JAVA_PREFIXES.some((prefix) => calleeText.startsWith(prefix));
  }
  if (lang === 'c' || lang === 'cpp') return C_STDIN.has(calleeText);
  if (lang === 'cs') {
    return CS_REQUEST_PREFIXES.some((prefix) => calleeText.startsWith(prefix));
  }
  if (lang === 'swift') {
    if (SWIFT_EXACT.has(calleeText)) return true;
    return SWIFT_PREFIXES.some((prefix) => calleeText.startsWith(prefix));
  }
  if (lang === 'py') {
    if (PY_EXACT.has(calleeText)) return true;
    return PY_PREFIXES.some((prefix) => calleeText.startsWith(prefix));
  }
  if (lang === 'rs') {
    if (RS_EXACT.has(calleeText)) return true;
    return [...RS_PROCESS_PREFIXES, ...RS_REQUEST_PREFIXES].some((prefix) => calleeText.startsWith(prefix));
  }
  if (lang === 'sh') return SH_STDIN.has(calleeText);
  if (lang === 'lua') return LUA_STDIN.has(calleeText);
  if (lang === 'ml') return ML_STDIN.has(calleeText);
  if (lang === 'jl') return JL_STDIN.has(calleeText);
  if (lang === 'scm') return SCM_STDIN.has(calleeText) || SCM_ARGV.has(calleeText);
  if (lang === 'cairo') return false;
  if (lang === 'circom') return false;
  if (lang === 'jsonnet') return JSONNET_SOURCES.has(calleeText);
  if (lang === 'yaml') return false;
  if (lang === 'r') return R_STDIN.has(calleeText.replace(R_KNOWN_NAMESPACES, ''));
  if (lang === 'lisp') return LISP_STDIN.has(calleeText) || LISP_ARGV.has(calleeText);
  if (lang === 'clj') return CLJ_STDIN.has(calleeText);
  if (lang === 'dart') return calleeText === 'stdin' || calleeText.startsWith('stdin.');
  return TS_PREFIXES.some((prefix) => calleeText.startsWith(prefix));
}
