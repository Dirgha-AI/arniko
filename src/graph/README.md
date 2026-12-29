# Code graph and reachability (spike)

Arniko runs twenty-odd scanners and normalises what they return. Every finding
arrives flat: a rule id, a severity, a file, a line. Nothing in the pipeline
knows whether the code at that line can be reached by a request, so a
`child_process.exec` inside an uncalled admin helper and one sitting behind
`POST /run` look identical in the queue.

This directory is a self-contained spike that answers one question well: **is
this finding reachable from an entry point, and by what route?** It parses the
repository with tree-sitter, builds a call graph and a value-flow graph, stores
them in SQLite, and traces a finding to an ordered path of functions with file
and line for each hop. No model is called. Every step is deterministic and every
answer is either backed by a path or explicitly says the graph cannot tell.

The store uses `node:sqlite`, which ships with Node 22.5 and later; Arniko
requires Node 22.13 or newer, so every supported install has it. The module is
loaded lazily so commands that never touch the graph do not load the builtin.
The graph tests run on the 22 and 24 CI legs.

## Three rules, enforced

**1. An unresolved call may weaken a positive answer but can never support a
negative one.** If the resolver could not bind a call site, the graph does not
know what that call does; a missing edge is not an absent edge. So a sink
nothing reaches is `unreachable` only when entry points were found, traced from,
and every call site on the way was bound — and an unresolved site inside
reachable code that names the function as a candidate turns the answer into
`not_analysed`, with the site named. The same rule is why a weakness class with
no sink kind is `not_modelled` rather than `unreachable`: there was no path to
exclude, so there is no absence to report.

**2. A state the product cannot produce is a claim it cannot support.** Every
state in the vocabulary has a producer in this directory or in `judge/`, and the
list is short because it is meant to be checkable: `exploitable` (a value path
proven from an entry point), `reachable` (a call path only), `not_modelled` (no
sink kind), `unreachable` (rule 1 satisfied), `not_analysed` (the graph cannot
answer, with the reason). Adding a sixth means adding the branch that produces it
in the same change.

**3. Every change to a derivation bumps its record version, and ships a test
that rebuilds an index from before the change.** The graph answers are derived —
`call_edge`, `value_edge`, `entry` and `sink` rows are rewritten from parsed
records, and parsed records themselves are reused by file SHA. A fix is therefore
correct exactly where it runs and stale everywhere it does not: a repository that
was already indexed keeps the old answer until something invalidates it. Two
constants are the trigger, and both exist for this reason — `PARSER_VERSION` in
`indexer.ts` when a parse produces different records for the same bytes (a fixed
grammar bug, a new field), and `RESOLVER_VERSION` when resolution or derivation
produces different edges or entries from the same records (a new binding mode, a
start that seeds its parameters or stops). An index with no version row at all
counts as stale, because it was written before the row existed. The test is not
optional and is not "build twice": it writes the old version and the old derived
value, rebuilds incrementally with nothing re-parsed, and asserts the row came
back. In this PR that mistake was made twice — a correct fix that reached no
existing index — which is the whole argument for making it a rule.

It is wired into the scan through one seam and one direction only: the scan
asks the graph a question, the graph never asks the scan anything. Everything
else — `arniko graph build`, `trace`, `classify`, `candidates`, `stats` — is
still a self-contained command, and the section "Removing it" lists what to
delete.

```bash
arniko graph build --target .                     # index, incremental by default
arniko graph trace --finding src/db.ts:42 --cwe CWE-89
arniko graph classify --findings results.json --out annotated.json
arniko graph stats
```

## What it builds

**Parser** (`parse/typescript.ts`, `parse/python.ts`, and one extractor per
language). A grammar-based language uses one tree-sitter pass; the built-in Move
reader uses a deterministic token and declaration walk. Each pass produces a `ParsedFile`: functions (with kind, class, parameters, start and
end line), classes with base classes, calls with the symbol references in each
argument, assignments, returns, sinks, framework route registrations, and argv
/ stdin reads. Symbol references are frozen to a fully qualified key,
`<functionId>::<member path>` (`svc::req.query.cmd`), at parse time, so later
phases never re-derive scoping and a closure reading an outer local already
points at the outer function's key.

Supported: TypeScript, TSX, JavaScript, Python 3, Java, Kotlin, Scala, Go, Ruby,
PHP, C, C#, C++, Swift, Bash, Lua, JSON, Solidity, XML, YAML, HTML, Julia, R, Common Lisp, Clojure,
Scheme, OCaml, Jsonnet, Circom, Cairo, Move, Hack and Dart. A JSON or XML document is data and an HTML document is markup
rather
than a program, so all three are read and validated but contribute no function,
call, entry or sink. A YAML file is data rather than a program: `parse/yaml.ts`
reads anchors and aliases as assignments and reads, and a CI document's
`run`/`script` text as a command sink. R defines functions with
`name <- function(...)`; `commandArgs`, `readline` and `scan` are its process
inputs and `system`, `eval`, file and SQL calls its sinks, read by `parse/r.ts`.
Common Lisp defines functions with `defun`, `defmethod` and `lambda`; its command
line and standard-input readers are the process inputs and its process, eval,
file, HTTP and SQL calls are sinks, read by `parse/lisp.ts`.
Clojure is read by the WebAssembly grammar in `tree-sitter-wasm` through
`web-tree-sitter`, so it needs no compiler at install time; `defn`/`defn-`/`defmacro`
and `def` with a `fn` define functions, `-main` is the CLI entry, a `:require`
alias expands for sink matching, and `let`-style bindings are recorded as
assignments.

#### Move core, Aptos and Sui evidence (SEM-LANG-043/044)

`parse/move.ts` reads `.move` without a new dependency or build toolchain. Move
on Aptos and Move on Sui share that one `move` identity; the filename alone does
not establish a dialect. The reader records modules, attributes, `use` paths,
grouped aliases, resources, constants, functions and native signatures,
visibility and transaction-entry idioms, generic parameters and calls, local
value references, assignments, aborts and returns. Every declaration and call
anchor is 1-based. Strings, nested comments, grouping and generic/comparison
boundaries are consumed deterministically. An unterminated literal or comment,
unbalanced delimiter, malformed declaration or unsupported top-level `script`
sets `parseError`; the index reports `parse_failure` rather than an empty
successful analysis.

For Aptos, named `event`/`signer` calls are retained with their arguments and
value references. They are not promoted to filesystem or command sinks. Local
functions resolve by their declared name or exact qualified name; unique names
in other files, address linking, generic dispatch and nonlocal object flow stay
unresolved. An `entry`/`public(script)` parameter is caller-provided
transaction evidence, **not** proof of a remote attacker. Dialect-unknown files
still parse as Move core. This row claims no sink, source, taint or cross-file
maturity and no GA/Beta status. ADR-0064 records the shared-identity and
local-binding boundary.

For Sui, the same reader recognises visibility-prefixed `public struct`, keeps
canonical scoped visibility such as `public(package)` on the function record and
records literal `has` ability names on `ClassRec.abilities`. Package/friend
visibility is not global exportedness and creates no transaction entry. Ability
lists are validated as declaration syntax and are never evidence of object
ownership, authorization, execution or nonlocal object flow. The separate Sui
fixture covers `object::new` and `transfer::public_transfer` as calls, not
vulnerability sinks. ADR-0065 records this literal-evidence boundary; parser and
record versions both advance so cached rows are reparsed.

#### Hack evidence (SEM-LANG-009)

`parse/hack.ts` reads `.hack` files with the `@mmissey/tree-sitter-hacklang`
grammar (MIT, prebuilt binaries, no compiler at install time). Hack is PHP's
descendant, so the value model is PHP's: `$x` is a variable, `A\f()` a
namespaced function, `C::m()` a static call and `$o->m()` a method call. A class
body is a namespace (`C.m`); `use A\B\C;` is an import; the PHP sink and source
tables apply because the standard-library names are the same. A variable callee
stays an open call site and no cross-file binding is claimed. A syntax error is
`parseError` and `parse_failure`, never an empty analysis.

#### Dart evidence (SEM-LANG-006)

`parse/dart.ts` reads `.dart` files with the `@sengac/tree-sitter-dart` grammar
(ISC, prebuilt binaries, no compiler at install time). A `main` function's
parameters are the command line; a class method and constructor are qualified
names and `this` is a method parameter. A postfix call chain is read one call
segment at a time; a segment after a call is on the call's result and stays
dynamic. `Process.run`/`Process.start` are command sinks, `File` read/write
methods are file sinks, `stdin.readLineSync` is a stdin source, and
`import 'x' as y` names `y`. A syntax error is `parseError` and `parse_failure`,
never an empty analysis.
`arniko graph languages` prints each
language's identity, lifecycle and declared maturity (`docs/languages.md`).

Skipped: everything under
`node_modules`, `dist`,
`vendor`, `.venv`, `tests`, C#'s `bin` and `obj` (the compiler writes generated
source into `obj`), and `.d.ts` / `test_*` files — a taint path through a
dependency or a test is never the answer.

C and C++ use the upstream grammars (`tree-sitter-c` 0.24.1 and
`tree-sitter-cpp` 0.23.4, both MIT) and `parse/c.ts` for the parts that are
ours: functions, methods, declarations, calls, includes and sinks. A `.h` is
read by the C++ grammar first, because the extension does not say which language
a header is and the C grammar cannot reject a C++ one: it reads
`class Reader { … };` as a function definition named `Reader` and reports no
error. The C++ grammar reads a C header whole except for K&R parameter
declarations, so a header the C++ grammar rejects is read again with the C
grammar; the recorded language is the grammar that read it whole.

**Entry points** (`build.ts`, `entryPointsFor`). Discovered syntactically:
Express/Fastify/Hono/Koa/NestJS route registration (`app.post('/x', handler)`,
including `router.post('/', asyncHandler(fn), respond)` where the handler is
wrapped, `app.post('/x', login())` or `app.use(security.isAuthorized())` where a
factory returns the handler and the function literals it returns are the
entries, every handler of one registration, `app.route('/x').get(show)`, and
`@Controller('x')` + `@Get(':id')`), Next.js route handlers and
`pages/api` exports, Flask/FastAPI decorators (`@app.route`, `@router.post`,
`@bp.get`), Django view functions and `urls.py` `path()` registrations, Click/
Typer commands, Spring MVC mapping annotations (`@GetMapping`, `@PostMapping`,
`@RequestMapping` on a method, with the class-level prefix), a servlet's
`doGet`/`doPost` override on a class extending `HttpServlet` — the container is
what calls it — Java's `public static void main`, and any function that reads
`process.argv`, `sys.argv`, or stdin. Each entry carries the registration line and a human label
(`express POST /import`), which is what the trace prints first.

An entry's parameters count as attacker input only when the function is the
program's own start: its module body, a `main`, or something the runtime calls
with the command line. A helper that reads `process.argv` to decide whether to be
verbose is an entry for reachability, and its parameters are still its caller's.
The rule is one loop over `file.sources`, so it holds for every language.

A method called on a call's result, `readFile(p).then(cb)`, is recorded as
`readFile(…).then`: a receiver and a method name, like `res.send`. It is an
external call when the chain's first call is library code, as in
`res.status(…).send`, or when no function in the repository has the method's
name. Otherwise it stays a site the graph cannot place, and `.call` or `.apply`
on a returned value is a call through a value.

A method on an array literal, `[...xs].sort()`, is recorded as `[…].sort` and
is Array code. A method on an element, `table[k].indexOf(x)`, is recorded as
`table[...].indexOf`. It is library code unless the repository defines a
function by the method's name. Then the table may hold one of the repository's
objects, as `WORKERS[kind].perform(x)` does, and the site stays open.

A method on an object built on the spot, `new Date().getTime()`, is recorded as
`new Date(…).getTime`, and the constructor's arguments are read. It is library
code when the repository declares no class of that name. `new Runner().perform(x)`
binds to the repository's `Runner`, as a variable built from it would.

tree-sitter-typescript parses `'admin@' + config.get<string>('d')` as a call
whose function is the whole concatenation, because the type arguments bind the
operator into the callee. The parser takes the right-most operand as the callee
and reads the operands before it as values, so their calls and sinks are kept.

Express's `next` is a parameter, and a call to a parameter is a call through a
value. In a function Express calls, the third parameter of three or the fourth of
four is the router's continuation, and the router runs only registered handlers,
which are entries. So that call is read as external (decision 0028). The rule
depends on every registration being read, and the shapes that are not are listed
in `docs/defects.md` (D-039).

A function handed by name to a call the graph does not place,
`rows.forEach(processRow)` or `.then(this.onRow)`, gets an edge from the caller.
A function literal in that place always had one. A member the graph cannot bind,
`svc.onRow` on an untyped `svc`, keeps a chained call open when the repository
defines its name.

Kotlin and Scala run on the JVM and are parsed as JVM languages: they share
`parse/jvm.ts` with Java for the parts that do not depend on syntax — a type is
named by its package plus its name, so cross-file binding is one resolver for all
three; Spring and Jakarta REST annotations declare a route; a servlet override is
called by its container; a `MessageDigest.getInstance("MD5")` is the same
weakness written three ways. Each keeps its own AST walk, because `?.` in Kotlin
and `infix_expression` in Scala are not `field_access`. Kotlin's `fun main` — with
the argument array or without it — and Scala's `def main` in an object or Scala 3's
`@main def` are process entries, a Kotlin `object` and a Scala `object`
are types whose members are reached as `Type.member`, and a Play controller is a
handler because `conf/routes` — which the graph never walks — is what dispatches
to it. Three entry families are **not** modelled and are named here rather than
implied: Ktor's routing DSL, http4s and akka-http route definitions.

Ruby and PHP are discovered the same way. A route is a call whose first argument
is the path: `get '/x' do … end` and `get '/x', to: 'users#show'` in a Rails
routes file, `Route::get('/x', [C::class, 'm'])` in Laravel, `$app->get('/x', …)`
in Slim. Rails dispatches to any public method of a class that inherits from
`ApplicationController`, which is the framework's contract rather than a
registration the file writes. `__FILE__ == $0` is Ruby's script start, and a PHP
file whose top-level code reads a superglobal or `$argv` is a script: that is the
file `php-fpm` or a shell runs, and it is the only entry a legacy PHP tree has.

Scheme is read by `parse/scheme.ts` with the `scheme` WebAssembly grammar from
`tree-sitter-wasm` 2.0.5 (MIT) through `web-tree-sitter`, so no compiler runs at
install time. `(define (run cmd) ...)` and `(define run (lambda (cmd) ...))` are
functions, and `(define-library (demo lib) ...)` records the library name and its
`import` clauses; `(load "helper.scm")` is an import and a code-loading call. A
list whose head is a symbol outside the special forms is a call, and a list whose
head is not a symbol is a call through a value. `let`, `let*`, `letrec`, named
`let`, `do`, `let-values` and `set!` are assignments. `(command-line)` is the
process argv and `(read-line)` / `(read-char)` read stdin. A quoted form is data
and contributes no call. A call to a function another file defines stays unbound
until the graph can name that file, so it answers `unknown` rather than being
guessed.

Jsonnet is read by `parse/jsonnet.ts` with a tokenizer and precedence-climbing
parser written for this module: no npm package ships a prebuilt Jsonnet grammar,
so the extractor reads the language itself and no compiler or vendored binary is
needed. `local f(x) = …` defines a function and a `function(x) …` expression has its
body read for calls and assignments; `local x = …` and object fields are
assignments, and a call is an identifier or member chain followed by arguments. `import`, `importstr` and `importbin` name a file (always
a string literal) and are recorded as imports and file-read sinks.
`std.extVar("name")` reads a value the caller supplied, so it is a source, and
`std.parseJson` / `std.parseYaml` turn that text into values, so they are
deserialization sinks. A file with no external variables has no input.

Circom is read by `parse/circom.ts` with a tokenizer and a statement-level parser
written for this module: no npm package ships a prebuilt Circom grammar, so the
extractor reads the language itself and no compiler or vendored binary is
needed. `template Name(params) { … }` and `function name(params) { … }` are
functions, `include "path";` is an import and a file-read sink, and
`component main = Name();` is the circuit's entry: the template it instantiates.
Inside a body `<==`, `<--`, `=` and the compound assignments are assignments, a
call is an identifier followed by arguments, a member chain `c.in` is one symbol
reference, and `for`, `while` and `if` are recorded as control. Circom runs no
process and writes no file, so it has no command or write sink.

A Cairo contract is read by `parse/cairo.ts`, a tokenizer and parser of our own: a `mod` or `impl` names its functions by qualified name, `#[external(v0)]`, `#[constructor]` and `#[l1_handler]` functions are entries whose arguments are caller-chosen, `use` paths are imports, and `library_call_syscall` is a code-injection sink, literal or not.

Swift's starts are the platform's, not a router's. Top-level code in
`main.swift` is a program — it is legal only in that file, and a command-line
tool written that way is the whole program. `@main` on a type with a
`static func main` is the entry the Swift runtime calls, and a class that
conforms to `UIApplicationDelegate` or `NSApplicationDelegate` is entered at
`application(_:didFinishLaunchingWithOptions:)` — the method the OS calls first.
A Vapor registration (`routes.get("items", ":id", use: show)`) is an HTTP route
whose handler is the method of that name in the registering class. A tree with
none of these is a package something else links, so its `public` functions are
the entries, and their arguments are not seeded as attacker input for the reason
a C library's exports are not.

A C or C++ tree is one of two things, and the tree decides once. With a `main`,
the program is a program: `main` is the entry, its `argc`/`argv` are the
attacker's strings, and its exported symbols are ordinary functions something in
the tree calls. With no `main`, it is a library: every symbol with external
linkage is an entry, because the program that calls them is not in the tree.
A library export's arguments are *not* seeded as attacker input — the caller
decides what to pass — so a sink inside one answers `reachable` and `exploitable`
still needs a value path from a source the program itself read.

A declaration that passes arguments to a constructor, `Box b(arg);`, is the
most vexing parse — C++ itself declares a function there — so the graph records
a function declaration and leaves a call on `b` unknown rather than guessing
which reading was meant.

Two limits are stated rather than worked around. A `gets`, `getchar` or `scanf`
call reads `stdin` and is an entry; `fgets`, `getline` and `fscanf` name their
stream, so the graph cannot say it is `stdin` and does not pretend to. And a
callback whose address arrives through a parameter stops at `reachable`: the
argument reaches the parameter, and the call the parameter makes is not followed
back to the function that was passed.

C# is discovered from the framework's own registrations. An ASP.NET action is
an attribute on a method: `[HttpGet("{id}")]` is the verb and the path,
`[Route("api/[controller]")]` on the class is the prefix, and `[controller]` and
`[action]` are expanded the way the framework documents them. A minimal API
endpoint is a call whose first argument is the path,
`app.MapGet("/run", handler)`, and the handler is either a lambda in the file or
a method group. `static void Main(string[] args)` is the process start, and a
top-level-statement file is one too because the compiler builds a `Main` out of
it. A request is read out of the `Request` property chain, not out of a handler
argument, so `Request.Query["q"]` is a source at the read. What C# adds to the
resolver is the one thing no other language here needs: a call goes through a
field, `_svc.Handle(x)`, and the field's declared type is what names the class.
When that type is an interface, the class that serves it comes from the
repository's own `AddScoped<IOrderService, OrderService>()` registration, or
from the single class that implements it. Two implementations and no
registration leave the call unbound, and the answer is `unknown` with the sites
named. The type is read one field deep: `this._holder.Service.Fetch(x)` goes
through a property whose own type the resolver does not follow, so that call is
unbound and its sink `unreachable` rather than `unknown`.

**Sinks** (`sinks.ts`). A syntactic table, but resolved against the file's own
imports, so `exec` from `child_process` is a sink and `re.exec(s)` is not.
Thirteen kinds, each mapped to the CWE the normaliser already carries:

| kind | CWE | examples |
|---|---|---|
| `command_exec` | 78 | `child_process.exec/spawn`, `os.system`, `subprocess.*`, `asyncio.create_subprocess_shell`, Ruby `system` and `exec`, PHP `shell_exec` and `passthru`, C# `Process.Start` and `new ProcessStartInfo`, Swift `Process` assignments and `system`/`popen` |
| `sql_injection` | 89 | driver `.query/.execute` on a db-ish receiver, knex `.raw` and `.specificType` (DDL fragments), C# `new SqlCommand` and the other `*Command` types, `ExecuteReader` on a command-named receiver, Swift `NSPredicate(format:)` as CWE-943 |
| `fs_write` | 73 | `fs.writeFile`, `open(path, 'w')`, `shutil.copytree`, `zipfile.extractall`, `pathlib.write_text` |
| `fs_read` | 22 | `fs.readFile`, `open(path)`, `sendFile`, `FileResponse`, C# `File.ReadAllText`, `new StreamReader`, `new FileStream` (a create or append mode reclassifies it as a write), Swift `Data(contentsOf:)`, `String(contentsOfFile:)` and `FileManager.default.contents(atPath:)` |
| `code_injection` | 95 | `eval`, `new Function`, `vm.runInContext`, dynamic `import()`, `exec`/`compile` |
| `deserialization` | 502 | `pickle.load`, `yaml.load`, `marshal.loads`, `v8.deserialize`, `unserialize`, Ruby `Marshal.load` and `YAML.load`, PHP `unserialize`, C# `new BinaryFormatter`, `new SoapFormatter`, `JsonConvert.DeserializeObject`, Swift `NSKeyedUnarchiver.unarchiveObject` |
| `outbound_http` | 918 | `fetch`, `axios.*`, `session.request`, `requests.*`, `urllib.request.urlopen`, Java `URL.openConnection`, `HttpClient.send` |
| `xpath_injection` | 643 | `XPathExpression.evaluate`, `XPath.compile` |
| `ldap_injection` | 90 | `DirContext.search`, `InitialDirContext.lookup` |
| `weak_crypto` | 327 | `MessageDigest.getInstance("MD5")` when the algorithm literal is weak; the `"SHA-512"` twin is the fix, not a sink. C# `MD5.Create`, `SHA1.Create`, `new DESCryptoServiceProvider` |
| `weak_random` | 330 | `new Random()`, `Random.nextInt` |
| `buffer_overflow` | 787 | `strcpy`, `strcat`, `sprintf`, `gets`, `memcpy` with a length, `scanf("%s")`; a scanner's CWE-120, 121 or 122 maps here too |
| `format_string` | 134 | `printf`, `syslog`, `err` and the `sprintf` family when the format argument is not a literal |

The C rows carry two things no other language needs, because a C sink's danger
is positional. `strcpy(dst, src)` is dangerous through `src` and harmless
through `dst`, so the table names the argument and the extractor records only
that one as the value path. And a format string is a sink only when it is not a
literal: `printf("%s", x)` is a correct program and `printf(x)` is CWE-134. A
`scanf` format with a field width (`"%255s"`) is bounded and produces no sink.

The Java rows are in the same table rather than a second one, because a sink is a
sink: `Runtime.getRuntime().exec(cmd)` and `child_process.exec(cmd)` are the same
claim about the same CWE. What Java needs, and what the table gives it, is the
receiver's type where a method name alone is not a sink — `execute`, `getValue`
and `load` appear in every Java file ever written, so they match only when the
receiver or the constructed type says what makes them dangerous.

`CWE_TO_SINK_KINDS` is the same table read the other way: a semgrep finding that
carries `CWE-89` is matched against the SQL sinks at its line, so the two
vocabularies line up without a translation layer.

**Resolution** (`build.ts`, `Resolver`). A call is bound to one function by, in
order: same-file function of that name; `this.x` / `self.x` against the
enclosing class and its in-file base classes; a module imported as a namespace
(`import * as m`, `from pkg import mod`); a class name in scope; the class of a
variable assigned from `new X()` or `X()` when `X` is a class; or a name
imported from another file. Module resolution handles relative TypeScript paths
including the `.js`-for-`.ts` ESM convention, Python relative imports, and a
suffix index that maps `@/lib/x` and `changedetectionio.processors` to real
files without reading `tsconfig`.

**C and C++** (`build.ts`, `cFamilyCall`). Five rules, in the order the language
resolves them:

- **A name this file defines**, whether or not it is `static`.
- **A function pointer the file assigned.** `runner = install; runner(ref)` and
  `ops->read = my_read; ops->read(fd)` — including `{ .read = my_read }` in an
  initializer list — name the function, so the call site reaches it. A field
  assigned in two places stays unresolved: the pointer holds one of them, and
  the graph cannot say which.
- **One global namespace.** A free function is visible to every translation unit
  the linker joins, so a call binds to the single definition with that name — if
  that definition has external linkage. A `static` function belongs to its own
  file, and binding `helper()` in `main.c` to the `static` `helper` in
  `helper.c` is a wrong edge, not an inference. The same rule governs the
  `--bind unique` fallback, which otherwise bound exactly that.
- **A method through its receiver's declared type.** `parser->run()` binds when
  `parser` was declared `Parser*`, a parameter included; `Parser::build()` binds
  by the class it names. The body may be in another file from its class, which
  is most of C++, so the method index is keyed by the qualified name and `::`
  and `.` are compared alike.
- **A function named as an argument** (`qsort(v, n, size, cmp)`,
  `invoke(handle, value)`) is an edge from the callee to that function, because
  the callee calls it through the parameter it was passed to.

A member call the resolver cannot place in C is a call through a value: C has no
methods, so `ops->read(fd)` reads a field. In C++ the same is true only when the
class declares the field as a pointer, or when nothing in the repository
declares the receiver's type. Either way the site is recorded with no candidate,
and the tracer answers `unknown` rather than reading a missing edge as an
absence.

**Value flow** (`assembleGraph`). Edges, all keyed on `<functionId>::<path>`:

- `assign` — symbols on the right reach the assigned name, and an unresolved
  call's arguments reach its result (see approximations).
- `param` — the symbols in argument *i* reach parameter *i* of the callee
  (offset by one for Python's `self`).
- `return` — symbols in a `return` reach the function's `$ret` pseudo-symbol,
  which reaches whatever the call result is assigned to.
- `global` — a source-shaped call (`request.args.get`, `req.get`,
  `process.argv.slice`) feeds its result from the caller's own source path.
- `sink` — the symbols in a sink's arguments reach the sink node.

Member paths expand by prefix at trace time: tainting `req` taints
`req.query.cmd` through an index built in one pass over path segments, so no
points-to analysis is needed for the common `req.body.field` shape.

**Store** (`store.ts`). SQLite via `node:sqlite`, one file, `WAL`. `parsed`
holds one JSON record per file — the tree-sitter output, the only expensive
thing to compute. `file`, `fn_node`, `entry`, `sink`, `call_edge`, `value_edge`
are the derived graph, rewritten per file. A rebuild re-hashes every file, parses
only the changed ones, re-resolves the whole repository (cheap: name lookups),
and rewrites derived rows for the changed files plus their importers. A trace
reads the derived tables only and never parses.

## The four states

`arniko graph classify` keeps the normalised finding object untouched and adds a
`graph` field:

```json
{
  "tool": "semgrep", "severity": "high", "file": "api/src/services/files.ts", "line": 285, "cwe": "CWE-918",
  "graph": {
    "state": "exploitable",
    "evidence": "taint",
    "reason": "a value from express POST /import reaches the outbound_http sink at api/src/services/files.ts:285",
    "sink": { "kind": "outbound_http", "cwe": "CWE-918", "line": 285, "function": "FilesService.importOne", "text": "axios.get" },
    "entry": { "function": "POST /import", "file": "api/src/controllers/files.ts", "line": 186, "kind": "http", "detail": "express POST /import" },
    "path": [
      { "function": "POST /import", "file": "api/src/controllers/files.ts", "line": 186, "via": "entry", "symbol": "req" },
      { "function": "FilesService.importOne", "file": "api/src/services/files.ts", "line": 262, "via": "param", "symbol": "importURL", "callSite": { "file": "api/src/controllers/files.ts", "line": 200 } },
      { "function": "FilesService.importOne", "file": "api/src/services/files.ts", "line": 285, "via": "sink", "symbol": "outbound_http axios.get" }
    ]
  }
}
```

- **exploitable** — a value path from an entry point's input to the sink
  argument was proven. The path is the evidence; without it the state is never
  claimed.
- **reachable** — the sink sits in a function an entry point reaches, but the
  value path was not proven: a constant argument, a value from configuration, or
  a boundary the graph cannot see through. This is the honest middle state, and
  it is useful: it says "this code runs for a request" without claiming an
  exploit.
- **unreachable** — the analysis completed and no entry point reaches the
  function holding the finding: entry points were found, traced from, and every
  call site on the way was bound. An unresolved call site in reachable code that
  names the function as a candidate disqualifies the state — the missing edge may
  be the one that reaches it — and the answer becomes `not_analysed` with the
  site named.
- **not_modelled** — no sink kind exists for this weakness class (a hard-coded
  credential, a missing authentication check). There is no path to walk, so there
  is none to exclude either; J0 records the finding as `present`.
- **not_analysed** — the graph cannot answer: the file was not indexed, the line
  is inside no function, the repository produced no entry points at all, or an
  unresolved call could be the edge. The reason string begins with `unknown:`
  (or `not modelled:` for the state above) so a triage UI can filter it without
  parsing prose.

There is no fifth "probably" state and no scoring. A verdict with no path behind
it would be the thing this spike exists to avoid.

## Approximations, stated plainly

Every one of these can create a wrong answer; they are listed so a reviewer can
weigh them rather than trust the output.

1. **Unresolved calls pass their arguments through.** If the callee cannot be
   bound (`encodeURL(x)`, `transform(x)`), the graph assumes the result derives
   from the input. Without it, taint dies at every wrapper the graph cannot see
   into — with it, an unresolved *sanitiser* on the path produces a false
   `exploitable`. The path shows the wrapper's name, so a human sees the
   assumption.
2. **No aliasing or points-to analysis.** Taint is a member-path prefix, not a
   heap model. `const a = req; exec(a.cmd)` works (assignment edge, then prefix);
   `const a = [req][0]` does not.
3. **`$ret` merges returns.** All `return` sites of a function share one
   pseudo-symbol, so a value returned by one branch taints a variable assigned
   from another.
4. **No second-order flow.** Values that leave through the datastore, a queue, a
   database, or an HTTP boundary are gone. A stored field read on a later
   request is not tainted. This is the largest source of false negatives in the
   measurements below.
5. **Control flow is recorded, not enforced.** `control` holds sequence, branch,
   loop and try edges and is available for reporting; reachability is a graph
   search over calls and values, so a path that exists only through a dead
   branch still counts.
6. **Sources exclude the environment.** `process.env` / `os.environ` are
   configuration, not input. Including them made two of three "exploitable"
   results on Directus hang off env reads; excluding them left exactly the real
   CVE. argv and stdin remain, because for a CLI they are the attacker's channel.
7. **Grammar age.** `tree-sitter-typescript@0.23.2` does not parse TS 5.0's
   `export type * from './x.js'`, so 4 barrel files in Directus parse with error
   nodes. They contain only re-exports, so no flow is lost, but a file that fails
   to parse contributes nothing and should be counted, not trusted. The index
   reports the count (`parse errors`).
8. **Sinks are syntactic.** `session.request` is an outbound HTTP sink only when
   the file imports an HTTP client; `open(path, 'w')` needs the mode literal. A
   sink reached through a variable (`const fn = exec; fn(x)`) is missed.
9. **Declared types are followed, not checked.** A PHP chain is typed from
   property and return declarations (`@var`, type hints, `@return`, constructor
   property assignment) and an interface field is bound to its implementers; a
   stale `@var` therefore produces the edge the source claims. Whether a value
   can hold a function is decided per function, class or file module, a local
   assigned from library code is a library value, and a call through a parameter
   is narrowed from its call sites (closure, array callable, named function;
   several targets give an edge to each). A C function-pointer field no
   assignment points at a repository function is library code. A PHP interface
   method declared on the interface itself still binds to the interface
   declaration, not to its implementers. Decision 0035.

## Measurements

All figures from this machine (Linux x86_64, Node 24), `dist/cli.js`, warm page
cache, one thread.

### Index cost, 96,550 lines of TypeScript

Target: `directus/directus` at tag `v11.17.3`, `api/` + `packages/`. 1,155 files
(1,136 TS, 19 JS).

| | time |
|---|---|
| full index | **3.97 s** (walk 42 ms, parse 3,067 ms, resolve 177 ms, store 829 ms) |
| rebuild, nothing changed | **0.30 s** (0 reparsed, 1,154 reused) |
| rebuild after a one-file edit | **0.34 s** (1 reparsed, 6 dependents re-derived) |

Peak RSS ~600 MB. Parsing is ~77% of a cold build and 0% of a warm one, so the
incremental win is ~13x. The remaining 0.30 s is the full re-resolve plus a
SQLite rewrite of the affected rows; a per-function dependency map would cut it
further and was not needed to prove the shape.

Graph size: 5,436 functions, 15,144 calls, 30,948 value edges, 312 sinks, 208
entry points.

### Resolution quality

Calls bound to a function the repository actually defines, which is the rate
that decides whether a path can be found at all:

| repository | lines | all calls resolved | repo-internal calls resolved |
|---|---|---|---|
| directus v11.17.3 (TS) | 96,550 | 3,066 / 15,144 (20.2%) | **3,056 / 7,495 (40.8%)** |
| changedetection.io (Python) | 43,107 | 969 / 12,240 (7.9%) | **950 / 3,218 (29.5%)** |

The "all calls" figure is mostly library calls (`logger.info`, `JSON.parse`);
the internal figure is the honest one. Python is lower because object dispatch
(`self.datastore.add_watch(...)`) and plugin hooks carry most of the flow.

### Reachability on the 32-repository study

The same 32 repositories and 136 non-informational alerts as
`benchmark/real-repos/` (decision 0035), scanned with the default install:

| | baseline (`main` 9bb19cb) | after the resolution changes | after the test-path filter and rule changes |
|---|---|---|---|
| alerts | 136 | 136 | 51 |
| `reachable` or `unreachable` | 7 (5.1%) | 19 (14.0%) | 18 (35.3%) |
| `unknown` | 107 (78.7%) | 28 (20.6%) | 24 (47.1%) |
| `present` | 22 | 21 | 9 (17.6%) |
| `not_applicable` (test path) | 0 | 68 | — |

The 9 test-path alerts on current `main` are all labelled false positive; on
the remaining 51 alerts precision is 40.0% (20 TP, 30 FP, 1 abstain) against
14.8% on all 136. The 12 alerts that moved from `unknown` to `unreachable` are
composer's 10 `arniko.weak-crypto.php` alerts and Sinatra's 2
`arniko.deserialization.ruby` alerts. The scan on current `main` (8f5a78b, with
`arniko-secrets` 2.3.0) reports 64 non-informational alerts: 60 of the 136
baseline alerts matched (9 test-path `not_applicable` and 51 judged), and 76
baseline alerts are no longer reported. Of those 76, 61 are credential alerts
suppressed by the `arniko-secrets` 2.3.0 allowlists (all labelled false
positive; 59 were test-path alerts and 2 were kept), one is the redis-rb
`Digest::MD5.digest` alert after the Ruby rule pruning and 14 are false
positives after the rule tightening. Four new libyaml `pkg/docker/Dockerfile`
IaC checks are `unknown`/`not_indexed`. The "after the resolution changes"
column counts the 136 baseline alerts as measured on the branch before the rule
changes and before `arniko-secrets` 2.3.0, with the 68 test-path alerts as
`not_applicable`; the last column counts the 51 judged alerts on current
`main`.

### Validation against known CVEs

Four known-vulnerable locations, each taken from a published GitHub Security
Advisory that names the file and the pre-fix line, indexed at a tag or commit
before the fix.

| # | repository | advisory | vulnerable location | graph says |
|---|---|---|---|---|
| 1 | Directus v11.17.3 | [GHSA-j5h6-vqc3-phqh](https://github.com/directus/directus/security/advisories/GHSA-j5h6-vqc3-phqh) CVE-2026-61835, SSRF in file import | `api/src/services/files.ts:285` | **exploitable**, full path |
| 2 | Directus v11.17.3 | [GHSA-chfm-g7r3-vv42](https://github.com/directus/directus/security/advisories/GHSA-chfm-g7r3-vv42) CVE-2026-10716, SQL injection via geometry subtype | `api/src/database/helpers/geometry/dialects/postgres.ts:14` | unreachable |
| 3 | changedetection.io `acc4533f^` | GHSA-mh42-m7cg-49fr, path traversal to arbitrary file write | `changedetectionio/processors/base.py:376` | reachable (call path, no value path) |
| 4 | changedetection.io `acc4533f^` | [GHSA-3c45-4pj5-ch7m](https://github.com/dgtlmoon/changedetection.io/security/advisories/GHSA-3c45-4pj5-ch7m) CVE-2026-27696, SSRF via watch URLs | `changedetectionio/content_fetchers/requests.py:98` | unreachable |

**True positives: 1 of 4 (25%). True false negatives: 2 of 4 (50%). One partial
(25%): the right function, no proven value path.**

Case 1 is exact and is worth reading as the shape of a good answer:

```
exploitable   api/src/services/files.ts:285  CWE-918 outbound_http
  path:
     1. POST /import            api/src/controllers/files.ts:186   entry  req
     2. FilesService.importOne  api/src/services/files.ts:262      param  importURL (call at controllers/files.ts:200)
     3. FilesService.importOne  api/src/services/files.ts:285      sink   outbound_http axios.get
```

The three misses, with their causes — these are the finding, not an excuse:

- **Case 2, `unreachable`.** The sink is real (`table.specificType(field.field,
  'geometry(${type}, 4326)')` builds raw DDL) and the graph finds it, but
  `GeometryHelperPostgres.createColumn` is instantiated by a dialect factory
  chosen from database configuration, so no static edge connects it to the
  `POST /collections` route. Constructor dispatch through a registry is invisible
  to a name-based resolver.
- **Case 3, `reachable` only.** The graph gets `edit_page →
  save_processor_config → update_extra_watch_config` exactly right, and stops:
  the malicious `processor` value is written to the datastore by a *different*
  request (`/imports/import`) and read back on the next edit. That is a
  second-order flow, and no amount of call-graph precision recovers it.
- **Case 4, `unreachable`.** The fetcher is chosen at runtime by pluggy and
  `importlib`, then `fetcher.run(...)` is called on whatever came back. Nothing
  in the source calls the requests fetcher's `run`; the edge exists only in the
  plugin registry.

### What the graph does with the rest of the repository

Feed every sink the graph found in Directus back in as if a scanner had reported
it (312 findings) and classify:

| state | count | share |
|---|---|---|
| exploitable | 1 | 0.3% |
| reachable | 37 | 11.9% |
| unreachable | 274 | 87.8% |
| not analysed | 0 | 0% |

The single `exploitable` is case 1 above — the real CVE. Classification of 312
findings takes 1.1 s including loading the graph from SQLite.

88% unreachable is not a claim that 88% of Directus is dead code. It is the
composition of two real effects: most `fs`/`exec` calls in a CMS are not
request-reachable, and 59% of the repo's internal calls are unresolved, so a
function behind an unresolved edge is counted unreachable whether it is or not.
Treat `unreachable` as "the graph found no route", not "no route exists" —
`reason` says exactly that.

## Binding capacity: the experiment

The false negatives above are binding failures, so binding capacity was made a
measurable input rather than a guess:

```bash
arniko graph candidates --out payload.json       # unresolved sites + candidate targets
arniko graph build --bind none                   # imports only: no name matching
arniko graph build --bindings payload-fixed.json # choices supplied as data (a model's or a human's)
```

Name-uniqueness inference is on by default (`--bind unique`, the default).
Every edge it creates is marked: the call edge carries `inferred`, so does every
path hop that crosses one, and a route that depends on a matched name resolves
to `reachable` with `judgement.rule: graph_reachable_inferred` and `low`
confidence instead of the plain `graph_reachable`. The measurement below is why
that marking matters — the inference buys coverage and can buy a wrong route
with it, and a reader can now see which routes those are.

`candidates` emits every repo-internal call the resolver could not bind, with up
to eight candidate function ids — exactly the judgement a model would be asked
to make. `--bindings` reads those decisions back as data, so a model's answer is
never trusted in itself: the graph still has to find a path through it.

Measured on the same indexes (312 sinks in Directus, 139 in changedetection.io):

| configuration | repo-internal calls bound | CVE-2026-61835 SSRF | CVE-2026-10716 SQLi | `exploitable` among 312 sinks |
|---|---|---|---|---|
| deterministic only | 3,066 / 5,601 (54.7%) | exploitable | **unreachable** | 1 — the true positive |
| + name-unique inference | 4,669 / 5,601 (83.4%) | exploitable | unreachable | **10** |
| + one judged binding | 3,067 / 5,946 (51.6%) | exploitable | **reachable, 6 hops** | 1 |

Three conclusions, each with a number behind it.

**1. Raw binding capacity is not the constraint, and it costs precision.** The
name-unique inference binds 1,603 more calls and recovers neither miss, while
taking `exploitable` from 1 to 10. Spot-checking three of the nine new claims
found paths that are plainly wrong: a user's email address flowing into
`SchemaHelperCockroachDb.changePrimaryKey`'s DDL through `toArray`, and a
`PATCH /` filename reaching `fs.rm` through a synchroniser that has nothing to
do with the request. A name match is not a call edge.

**2. One judgement recovers the case that is genuinely a ranking problem.** The
SQLi site is `column = this.helpers.st.createColumn(table, field)`: five
identical methods across five dialect helpers, chosen at runtime from the
database configuration. Nothing in the source picks one; the payload shows all
five; naming `GeometryHelperPostgres.createColumn` turns the finding from
`unreachable` into `reachable` with a real six-hop route — `POST /collections →
CollectionsService.createOne → FieldsService.addColumnToTable →
GeometryHelperPostgres.createColumn` — and leaves the true positive untouched.

**3. Judgement alone does not close everything.** Even at 83.4% resolution, the
changedetection.io SSRF stays `unreachable`: its fetcher is selected by pluggy
at runtime and its caller is a worker thread that no entry point reaches. That
case needs an entry-point model (what starts a worker) and a store model (what
the URL field means), not a better call binder.

The cost of the real thing is bounded and small: Directus has **2,880**
repo-internal call sites the resolver cannot bind, each with at most eight
candidates — a payload of roughly 1.2M tokens at 400 tokens per site, under a
dollar on a cheap model for a 96k-line repository. The open question is not
affordability but governance: a model's binding must be *verifiable*, which is
why `--bindings` is data and every resulting path is printed for review.

## Where a model has to go

The deterministic graph is worth keeping for what it does well: it proves value
paths (case 1) and gives a 3-hop route a reviewer can check in ten seconds.
Three things it cannot do are the argument for a model on top, not a
replacement:

1. **Bind what the resolver cannot.** The misses are not random. They are
   registries, plugin hooks, and factory dispatch — a candidate set the graph
   cannot rank but a model can, given the call site and the candidate classes.
   Feeding the unresolved call plus the three plausible targets and asking for a
   ranked guess, then *verifying* the guess by re-running the trace, is a
   constrained, checkable use of a model.
2. **Model storage.** Case 3 is unrecoverable by call-graph work: the taint
   leaves through `url-watches.json` and returns a request later. Either the
   graph grows a store model (field-level provenance on `datastore` writes and
   reads) — expensive and repository-specific — or a model reasons about the
   pair of functions that write and read the field.
3. **Judge the sink.** Two of the three sink families in these repos needed a
   judgement the table could not make: `specificType` embedding raw DDL is only
   a sink because of what knex does with it, and `session.request` is only
   outbound HTTP because of what `requests` is. The table is now written; it will
   always lag the ecosystem.

The path is the artefact to keep either way: it is what a model would be asked
to justify and what a reviewer reads.

## Validation and tests

`tests/graph/reachability.test.ts` — 21 cases covering the four states on both
languages, cross-file parameter flow, destructuring, callback handlers,
expression-bodied arrows, argv-based CLI entries, Next.js and NestJS entries,
the `not_analysed` path when a repository has no entry points, and incremental
indexing including a deleted file and a changed imported submodule. Fixtures are written
to temp directories at test time, not checked in.

The CVE runs above are reproducible: clone `directus/directus` at `v11.17.3`
(sparse checkout `api/src` is enough for tracing), or `changedetection.io` at
`acc4533f^`, then `graph build` and `graph trace`.

## In the scan (ARNI-24)

`arniko scan` analyses reachability by default. `src/graph/provider.ts`
implements the judgement contract's `ReachabilityProvider`, so the
deterministic judge (J0) asks the graph about every finding and the answer
becomes the finding's contract state — one document, projected to the CLI
table, the JSON, SARIF and the MCP tools alike:

| graph `TraceResult` | contract state |
|---|---|
| `exploitable` (a proven value path) | `reachable`, with the recorded path |
| `reachable` (call path only) | `present` — control reaches the function, the value path is not proven |
| `unreachable` | `unreachable` |
| `not_analysed` | `unknown`, with the graph's reason as the support reference |

The graph's own `exploitable` becomes the contract's **`reachable`**. A proven
taint path is a route a human can walk, and the contract reserves `exploitable`
for executable proof; that stricter meaning is deliberate. Nothing in the
adapter runs an exploit, so nothing claims one.

Flags: `--graph` forces the analysis on, `--no-graph` reports scanner output
alone, and `ARNIKO_GRAPH=0` does the same for every scan in the environment.
The default is on wherever the store can be opened. The provider loads lazily:
nothing is indexed until a finding carrying a file and line asks a question, so
a scan that finds nothing never builds an index, and every run after the first
is incremental.

### Where the index lives

The index is a property of the repository, never of the working directory:
`arniko graph build --target src` and `arniko graph trace --target src` read and
write the same `<target>/.arniko/graph.db`, whatever directory the shell is in.

A **scan** does not write that file. A scan target is someone else's repository,
often mounted read-only, and dropping `.arniko/` into it is both a surprise and —
on a read-only mount — the reason the analysis fails, which is SAL-91. A scan
therefore reads, in order: an explicit `--graph-index`/`ARNIKO_GRAPH_INDEX`, an
index a `graph build` already wrote in the tree, or a per-target directory under
the user cache (`$XDG_CACHE_HOME/arniko/graph/<hash>`, else `~/.cache/...`). The
first and the third never touch the scanned tree; the second is there because an
operator asked for it.

- `--graph-index <dir>` (every `graph` subcommand and `scan`) and `--db <file>`
  (the `graph` subcommands) override the root and the file.
- `ARNIKO_GRAPH_INDEX=<dir>` overrides the root for both.
- An explicit path resolves against the working directory, the way any other
  relative path on a command line does. Only the default resolves against the
  target, which is why the working directory cannot redirect it.

The MCP server shares a scan's default for the same reason: its tools are
advertised read-only, so they index into the user's own cache,
`$XDG_CACHE_HOME/arniko/graph/<target key>` (`~/.cache/...` when unset), rather
than into the tree they were asked to read. The cache and not `os.tmpdir()`: a
world-writable, predictable temp path can be created by another local user first,
with a symlinked `graph.db` for this process to write through. `ARNIKO_GRAPH_INDEX`
still wins, so a caller that wants one index for both surfaces can name it.
One edge case is reported rather than papered over: a target that contains the
cache — a scan of a home directory, or of `/` — has no location left that is
both incremental and outside the tree, so the analysis reports
`mcp_index_inside_target` and the findings stay `present`.

## Removing it

Everything is under `src/graph/`, plus:

- `src/cli.ts`: the `handleGraphCommand` import and the `case 'graph'`, the
  `--graph` / `--no-graph` / `--graph-index` flags and the `openScanGraph` call
  that makes the graph a scan's reachability provider, and the help lines.
- `src/exporters/findings.ts`: the optional `reachability` pass-through.
- `src/mcp/tools.ts`: the `graphFor` helper, the `graph` tool argument, and the
  per-target provider cache on `ToolContext`.
- `package.json`: `tree-sitter`, `tree-sitter-typescript`,
  `tree-sitter-javascript`, `tree-sitter-python`, `@tree-sitter-grammars/tree-sitter-kotlin`,
  `tree-sitter-scala`, `tree-sitter-bash`, `@tree-sitter-grammars/tree-sitter-lua`,
  `tree-sitter-json`, `tree-sitter-solidity`, `@tree-sitter-grammars/tree-sitter-xml`,
  `@tree-sitter-grammars/tree-sitter-yaml`, `tree-sitter-html`, `tree-sitter-julia`,
  `@davisvaughan/tree-sitter-r`, `tree-sitter-commonlisp`, `tree-sitter-ocaml`, `web-tree-sitter` and
  `tree-sitter-wasm`.
- `pnpm-workspace.yaml`: one `allowBuilds` entry per native dependency, including
  each grammar (the grammars ship prebuilt binaries, so the entry only silences
  `ERR_PNPM_IGNORED_BUILDS`).
- `vitest.config.ts`: one `server.deps.external` entry for `node:sqlite`.
- `tests/graph/`: the test file.
