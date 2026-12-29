/**
 * Resolution and graph construction.
 *
 * `resolveCall` binds a syntactic call to the one function it can plausibly
 * mean: a local function, a class method through `this`/`self`, a method on an
 * object built with `new X()`, or a function imported from another file of the
 * repo. Anything it cannot bind is left unresolved and counted — the tracer
 * then reports `unknown` rather than inventing an edge, because an invented
 * edge is a false path.
 */

import { readFileSync } from 'node:fs';
import path from 'node:path';
import { isCFamilyPath, isLispPath, langOf } from './languages.js';
import { isTestPath } from '../triage/testPaths.js';
import type {
  CallEdge,
  CallRec,
  ClassRec,
  EntryPoint,
  FuncRec,
  Graph,
  GraphStats,
  ParsedFile,
  RouteRec,
  Sink,
  ValueEdge,
} from './types.js';

const TS_EXTS = ['', '.ts', '.tsx', '.js', '.jsx', '.mts', '.mjs', '.cts', '/index.ts', '/index.tsx', '/index.js'];

/** The extensions a C or C++ include names, in the order a source is looked for. */
const CFAMILY_EXTS = ['.c', '.cc', '.cpp', '.cxx', '.h', '.hpp', '.hh', '.hxx', '.ipp', '.tpp', '.ixx'];

/**
 * The four extensions that name a type by its package.
 *
 * Java, Kotlin, a Kotlin script and Scala share one declaration model, so one
 * resolver reads their imports. Routing a `.kt` file to the TypeScript module
 * resolver would look for `demo/Helper.kt` and find nothing, and every
 * cross-file call in a Kotlin tree would be unresolved.
 */
const JV_EXTENSIONS = /\.(java|kt|kts|scala)$/;

/** The languages that name a type by its package, so one index serves all of them. */
const JVM_LANGS: ReadonlySet<string> = new Set(['java', 'kt', 'scala']);

/**
 * A callee written as a name, or as a chain of names.
 *
 * Anything else — `handlers[kind](x)`, `getattr(module, name)(x)`, a lambda
 * invoked on the spot — is a call through a value. The graph can see the value
 * is a call and cannot see what it calls, which is a different statement from
 * "nothing calls it".
 */
const STATIC_CALLEE = /^[A-Za-z_$][A-Za-z0-9_$]*(\.[A-Za-z_$][A-Za-z0-9_$]*)*$/;

/**
 * A method named on a value the callee text does not name, as the TypeScript
 * parser writes it: a call's result, `readFile(…).then`; an array literal,
 * `[…].sort`; an element, `table[...].indexOf` or `rows(…)[...].id.trim`; an
 * object built on the spot, `new Date(…).getTime`.
 * Group 1 is the method. A plain dotted name matches too, and is excluded by
 * the caller, because `STATIC_CALLEE` already decides it.
 */
const CHAINED_CALLEE = /^(?:\[…\]|new [A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*\(…\)|[A-Za-z_$][\w$]*)(?:\.[A-Za-z_$][\w$]*|\(…\)|\[\.\.\.\])*\.([A-Za-z_$][\w$]*)$/;

/**
 * Package roots a Common Lisp program does not define.
 *
 * `cl:format` and `uiop:run-program` name the implementation, not the
 * repository, however a same-named `defun` in the tree is spelled. Keeping
 * these out of the name index is what stops `cl:open` binding to the project's
 * own `open`.
 */
const LISP_EXTERNAL_PACKAGES = new Set([
  'cl', 'common-lisp', 'uiop', 'asdf', 'sb-ext', 'sb-posix', 'sb-thread', 'ccl', 'ext',
  'quicklisp', 'ql',
]);

/** A file the TypeScript parser reads: TypeScript or JavaScript. */
function isTsPath(file: string): boolean {
  const lang = langOf(file);
  return lang === 'ts' || lang === 'js';
}

/**
 * A PHP call written with its own separators: `$db->query`, `Runner::make`,
 * `$this->a->b()`.
 *
 * The dots-only pattern above reads every one of those as a call through a
 * value, which turned each `$router->get(...)` into a site that could reach
 * anything in the repository and made every absence claim in a PHP tree
 * undecidable.
 */
const STATIC_PHP_CALLEE = /^\$?[A-Za-z_][A-Za-z0-9_\\]*(?:(?:->|::)\??[A-Za-z_][A-Za-z0-9_]*)+$/;

/**
 * A C# call written as a chain of names and element reads:
 * `File.ReadAllText`, `this.Request.Query["x"].ToString`, `base.Handle`.
 *
 * The element step is what the dot-only pattern above rejects, and a request
 * read indexed by a key and then stringified is the most common line in a C#
 * handler.
 */
const STATIC_CS_CALLEE = /^[A-Za-z_][A-Za-z0-9_]*(?:\[\.\.\.\])?(?:\.(?:[A-Za-z_][A-Za-z0-9_]*(?:\[\.\.\.\])?))+$/;

/**
 * A Rust call written with module separators: `crate::util::run`,
 * `std::fs::read`, `Service::helper`, `self.helper`. The dots-only pattern above
 * reads every one of them as a call through a value, which would leave every
 * absence claim in a Rust tree undecidable.
 */
const STATIC_RS_CALLEE = /^[A-Za-z_][A-Za-z0-9_]*((?:::[A-Za-z_][A-Za-z0-9_]*)|(?:\.[A-Za-z_][A-Za-z0-9_]*))*$/;

/**
 * A Ruby call written as a name, a constant path or a method on a value:
 * `connections.add?`, `File.exist?`, `options.merge!`, `@request.script_name`.
 *
 * Ruby method names end in `?`, `!` or `=`, which the dotted pattern above
 * rejects. Reading every one of them as a call through a value turned
 * `method_defined?` and `params.include?` into sites that could reach anything
 * in the repository and made every absence claim in a Ruby tree undecidable.
 */
const STATIC_RB_CALLEE = /^(?:\$!|[@$]?[A-Za-z_][A-Za-z0-9_]*[?!]?)(?:\.[A-Za-z_][A-Za-z0-9_]*[?!]?)*$/;

/**
 * The method a non-static callee names, when it ends in one: `params[...].gsub`
 * → `gsub`, `"".join` → `join`, `this->io->writeError` → `writeError`.
 *
 * A member call on a value can only run a method of that name. When the
 * repository defines no function of that name, the call is library code and not
 * a call through a value that could reach anything here.
 */
function trailingMethod(calleeText: string): string | null {
  const match = /(?:\.|->|::)([A-Za-z_$][A-Za-z0-9_$]*[?!]?)$/.exec(calleeText);
  return match?.[1] ?? null;
}

/** A callee written as a value expression: a name, a member, a subscript. */
const VALUE_CALLEE = /^\$?[A-Za-z_][\w$]*(?:(?:->|\.)[A-Za-z_][\w$]*)?(?:\[(?:\.\.\.|'[^']*'|"[^"]*")\])*$/;

/** The last field a member path names: `global_hooks.allocate` → `allocate`. */
function lastFieldOf(path: string): string | null {
  const match = /(?:->|\.)([A-Za-z_][A-Za-z0-9_]*)$/.exec(path);
  return match?.[1] ?? null;
}

/**
 * True when a non-static callee is a function literal whose body the graph can
 * read, wrapped in any number of parentheses: `(() => x)()`, `(function(){})()`,
 * `(lambda x: x)()`.
 *
 * The test is on the callee's shape, not on its first character. Reading a
 * leading `(` as an immediately-invoked function missed `(handlers[kind] ??
 * fallback)(x)` and `(0, obj.method)(x)`, which are calls through a value: the
 * graph wrote no row for them, and a sink behind one answered `unreachable`.
 */
function isFunctionLiteral(calleeText: string): boolean {
  let text = calleeText.trim();
  while (text.startsWith('(') && text.endsWith(')')) {
    const inner = text.slice(1, -1).trim();
    if (!inner || !balanced(inner)) break;
    text = inner;
  }
  return /=>|\bfunction\b|^\s*lambda\b/.test(text);
}

/** True when every `(` in `text` closes inside it, so stripping one pair is safe. */
function balanced(text: string): boolean {
  let depth = 0;
  for (const char of text) {
    if (char === '(') depth += 1;
    else if (char === ')') depth -= 1;
    if (depth < 0) return false;
  }
  return depth === 0;
}

/** `App.Services.OrderService` → `OrderService`; `IFoo?` → `IFoo`. */
function simpleCsType(name: string): string {
  return name.replace(/<[^>]*>/g, '').replace(/\?$/, '').split('.').pop()?.trim() ?? name;
}

function norm(p: string): string {
  return p.split(path.sep).join('/').replace(/^\.\//, '');
}

export interface ResolverOptions {
  /**
   * Bind an unbound call when exactly one function in the repo has that name.
   * On by default: leaving a single-candidate internal call unbound turns a
   * resolved route into an apparent absence downstream. A name with two or more
   * candidates is left unresolved either way, and the tracer answers `unknown`
   * for anything whose reachability depends on it.
   */
  uniqueNames?: boolean;
  /** Forced bindings, keyed by call id, valued by function id. */
  bindings?: Map<string, string>;
}

export class Resolver {
  private readonly fnsByFile = new Map<string, FuncRec[]>();
  /** Clojure namespace declared by `(ns …)` to the file that declares it. */
  private readonly cljNamespaces = new Map<string, string>();
  private readonly classesByFile = new Map<string, Map<string, ClassRec>>();
  private readonly importsByFile = new Map<string, ParsedFile['imports']>();
  private readonly ctorByVar = new Map<string, string>();
  /** PHP property types: `<file>#<class>::<property>` → the class it holds. */
  private readonly phpFieldTypes = new Map<string, string>();
  private readonly noExt = new Map<string, string>();
  private readonly suffix = new Map<string, string>();
  /** `<package>.<Type>` → file, from each JVM file's own declaration. */
  private readonly javaTypes = new Map<string, string>();
  /**
   * `<package>.<function>` → files, for Kotlin's and Scala's package-level
   * functions.
   *
   * Java has no such function: every method lives in a type, so the package index
   * above is enough. Kotlin and Scala declare `fun run()` or `def run()` outside
   * any type, and the only name the import gives is the package plus the
   * function, so the file cannot be found from the import path alone. A list is
   * kept rather than one file because two files may declare the same
   * `package.run`, and a call that could be either is not resolved.
   */
  private readonly jvmFunctions = new Map<string, string[]>();
  /**
   * Go's unit of visibility is the directory. `helper()` in `a.go` and its
   * definition in `b.go` are one call and one function, and nothing in either
   * file says so except that they are compiled together.
   */
  private readonly goDirFiles = new Map<string, string[]>();
  /** The `module` line of the repository's own `go.mod`, when there is one. */
  private goModulePath: string | null = null;
  /**
   * Calls bound by matching the tail of an import path against directories.
   *
   * Without a `go.mod` the module root is unknown, so `github.com/acme/util` may
   * or may not be the local `util/`. The binding is a guess, and it is recorded
   * as inferred so a consumer cannot read it as a direct edge.
   */
  private readonly guessedCallIds = new Set<string>();

  /**
   * Ruby and PHP class names, indexed whole.
   *
   * Neither language binds a class through an import statement: a Ruby constant
   * is global and a PHP class is named by its namespace, so the resolver has to
   * know where every class in the repository was declared. A simple name with
   * two candidate files stays unresolved — the index records the files, and the
   * lookup refuses to pick one.
   */


  private readonly classesByName = new Map<string, string[]>();
  /**
   * `App\Foo\Bar` for PHP, `A::B` for Ruby: the name a `use` or nesting
   * spells. A qualified name two files declare is ambiguous for the same reason
   * a simple one is, so this holds every file and the lookup refuses to choose.
   */
  private readonly classesByQualified = new Map<string, string[]>();
  /**
   * C and C++ lookups.
   *
   * C has one global namespace, so a call binds to the single definition in the
   * repository with that name. C++ adds namespaces and classes, which the qname
   * carries, and a method is often defined in a file other than the one that
   * declares its class, so methods are indexed by `Class.name` across the tree.
   */
  private readonly cppQnames = new Map<string, FuncRec[]>();
  /** `<function id or file>::<target>` → the function name assigned to it. */
  private readonly aliases = new Map<string, string>();
  /**
   * C#: `<file>#<class>::<field>` → the type the field declares.
   *
   * A C# call goes through the field, so this is the only thing that types the
   * receiver of `_svc.Handle(x)`. It is keyed by the class because two classes
   * may declare a field of the same name.
   */
  private readonly fieldTypes = new Map<string, string>();
  /**
   * C#: the implementation a service type is registered against, from
   * `AddScoped<IOrderService, OrderService>()`.
   *
   * The repository's own statement of which class serves an interface, and the
   * only evidence a call through an injected interface has. Two registrations
   * for one service resolve to nothing. Each entry keeps the file that wrote it,
   * because that file's namespaces are what named the implementation.
   */
  private readonly diByService = new Map<string, Array<{ implementation: string; file: string }>>();
  /**
   * The same registrations keyed by the identity of the service type they serve:
   * `<file>#<type>`, resolved in the file that wrote the registration.
   *
   * A service is a name a repository spells two ways — `IPainter` where it was
   * imported, `App.Alpha.IPainter` where its namespace is needed — and matching
   * on the spelling bound the wrong one when both existed.
   */
  private readonly diByType = new Map<string, Array<{ implementation: string; file: string }>>();
  /** C#: a base type or interface → the classes whose `base_list` names it. */
  private readonly csImplementers = new Map<string, Array<{ file: string; name: string }>>();
  /** C#: the files that carry a DI registration, which can change any binding. */
  private readonly csDiFiles = new Set<string>();
  private readonly fileSet: Set<string>;
  private resolvedCalls = 0;
  private totalCalls = 0;
  private internalCalls = 0;
  private resolvedInternal = 0;
  private inferredCalls = 0;
  private forcedCalls = 0;
  private readonly inferredCallIds = new Set<string>();
  private readonly nameIndex = new Map<string, FuncRec[]>();
  private readonly callsPerLine = new Map<string, number>();
  /**
   * Bare names a call could read a value out of: `<function id>::<name>` for an
   * assignment inside that function, and `<file>::<name>` for one anywhere in
   * the file, which is how a module-level alias is called from a function.
   */
  private readonly localNames = new Set<string>();
  /**
   * Assignment targets the repository ever puts a function into: a named
   * function (`runner = install_from_ref`), a closure (`f = lambda x: x`), or a
   * container literal holding one (`HANDLERS = {'install': lambda cmd: ...}`).
   *
   * A call through a value can only reach repository code when the value is one
   * of these. A local that only ever holds a library method (`opt =
   * parser.add_argument`) or a value read from a parameter cannot name a
   * function here, so the call is library code and not an open site.
   */
  private readonly repoValueTargets = new Set<string>();
  /** Assignment target → the function literal it holds, when it holds one. */
  private readonly closureByTarget = new Map<string, string>();
  /**
   * C and C++ function-pointer fields: the field name → the names assigned to
   * it, and the field names read on the right-hand side.
   *
   * A member call in C is a call through a function pointer, so the graph
   * cannot bind it by name. What it can see is every assignment to that field
   * in the repository: when none of them — directly or through another field —
   * names a function the repository wrote, the call can only run library code
   * and is not an open site.
   */
  private readonly fieldAliases = new Map<string, Set<string>>();
  private readonly fieldFromFields = new Map<string, Set<string>>();
  private readonly fieldHasClosure = new Set<string>();
  /**
   * Whether a value target holds a repository function, per defining scope.
   *
   * `$reject` in one method is not `$reject` in another: a closure assigned to
   * the name in one function says nothing about a variable of the same name in
   * the next. The key is `<function or class>::<target>`, with a file-level key
   * for module-scope assignments only.
   */
  private readonly scopedValueTargets = new Map<string, boolean>();
  /** PHP: `<root>::<last literal key>` of an assignment target → whether it holds a function. */
  private readonly keyHoldsFunction = new Map<string, boolean>();
  /** Scoped roots of assignments to a computed subscript that hold a repository function. */
  private readonly dynamicKeyRoots = new Set<string>();
  /** Calls through a parameter that reach more than one repository function. */
  readonly extraBindings = new Map<string, FuncRec[]>();
  /**
   * `<function id>::<local>` → the local holds a value the repository received
   * from library code: `file = Rack::Files.new(…)`, `result = file.serving(…)`.
   * A method called on such a value is library code, whatever its name.
   */
  private readonly libraryLocals = new Set<string>();
  /** PHP: classes and interfaces by the simple name of a base they extend or implement. */
  private readonly classesByBase = new Map<string, Array<{ file: string; name: string }>>();
  /** Julia and OCaml: functions by their module-qualified name, across the repository. */
  private readonly moduleQnames = new Map<string, FuncRec[]>();
  readonly unresolved: Array<{ call: CallRec; candidates: string[] }> = [];

  constructor(
    private readonly root: string,
    private readonly files: Map<string, ParsedFile>,
    private readonly options: ResolverOptions = {},
  ) {
    this.fileSet = new Set(files.keys());
    this.goModulePath = readGoModulePath(root);
    for (const file of files.values()) {
      this.fnsByFile.set(file.path, file.functions);
      this.classesByFile.set(file.path, new Map(file.classes.map((c) => [c.name, c])));
      this.importsByFile.set(file.path, file.imports);
      if (file.lang === 'clj' && file.pkg) this.cljNamespaces.set(file.pkg, file.path);
      if (file.path.endsWith('.go')) {
        const dir = path.posix.dirname(file.path);
        const list = this.goDirFiles.get(dir) ?? [];
        list.push(file.path);
        this.goDirFiles.set(dir, list);
      }
      const withoutExt = file.path.replace(/\.(ts|tsx|js|jsx|mjs|cjs|mts|cts|py)$/, '');
      this.noExt.set(withoutExt, file.path);
      const segments = withoutExt.split('/');
      for (let k = 1; k <= 4 && k <= segments.length; k++) {
        const key = segments.slice(-k).join('/');
        if (!this.suffix.has(key)) this.suffix.set(key, file.path);
      }
      if (file.pkg && JVM_LANGS.has(file.lang)) {
        for (const cls of file.classes) {
          if (cls.outer) continue;
          if (!this.javaTypes.has(`${file.pkg}.${cls.name}`)) this.javaTypes.set(`${file.pkg}.${cls.name}`, file.path);
        }
        // Kotlin and Scala declare functions outside any type, and the only name
        // an import gives is the package plus the function.
        if (file.lang === 'kt' || file.lang === 'scala') {
          for (const fn of file.functions) {
            if (fn.kind === 'module' || fn.className) continue;
            const key = `${file.pkg}.${fn.name}`;
            const list = this.jvmFunctions.get(key) ?? [];
            if (!list.includes(file.path)) list.push(file.path);
            this.jvmFunctions.set(key, list);
          }
        }
      }
      if (file.lang === 'cs') {
        for (const field of file.fields ?? []) {
          this.fieldTypes.set(`${file.path}#${field.className}::${field.name}`, field.type);
        }
        for (const di of file.diRegistrations ?? []) {
          this.csDiFiles.add(file.path);
          if (!di.implementation) continue;
          const list = this.diByService.get(di.service) ?? [];
          if (!list.some((entry) => entry.implementation === di.implementation && entry.file === file.path)) {
            // The registration's own file is kept because that is the file whose
            // namespaces named the implementation. Resolving it against the
            // *caller's* imports binds a same-named class in whatever namespace
            // the caller happened to import first.
            list.push({ implementation: di.implementation, file: file.path });
          }
          this.diByService.set(di.service, list);
        }
      }
      if (file.lang === 'cs' || file.lang === 'rb' || file.lang === 'php' || file.lang === 'cpp' || file.lang === 'swift') {
        for (const cls of file.classes) {
          const simple = cls.name.split(/::|\\/).pop() ?? cls.name;
          const list = this.classesByName.get(simple) ?? [];
          if (!list.includes(file.path)) list.push(file.path);
          this.classesByName.set(simple, list);
          const qualified = file.lang === 'cs' && file.pkg
            ? `${file.pkg}.${cls.name}`
            : file.lang === 'php' && file.pkg
              ? `${file.pkg}\\${cls.name}`
              : cls.name;
          const declared = this.classesByQualified.get(qualified) ?? [];
          if (!declared.includes(file.path)) declared.push(file.path);
          this.classesByQualified.set(qualified, declared);
          if (file.lang === 'cs') {
            for (const base of cls.bases) {
              const list = this.csImplementers.get(base) ?? [];
              if (!list.some((entry) => entry.file === file.path && entry.name === cls.name)) {
                list.push({ file: file.path, name: cls.name });
              }
              this.csImplementers.set(base, list);
            }
          }
        }
      }
      if (file.lang === 'c' || file.lang === 'cpp') {
        // A C++ method's definition and its class declaration are often in
        // different files, so the qualified name is what ties them together.
        for (const fn of file.functions) {
          if (fn.kind === 'module') continue;
          const list = this.cppQnames.get(fn.qname) ?? [];
          list.push(fn);
          this.cppQnames.set(fn.qname, list);
        }
      }
      if (file.path.endsWith('.jl') || file.path.endsWith('.ml')) {
        // Julia and OCaml name a function through its module (`Web.run_job`,
        // `M.f`), and the module and the call often live in different files.
        for (const fn of file.functions) {
          if (fn.kind === 'module') continue;
          const list = this.moduleQnames.get(fn.qname) ?? [];
          list.push(fn);
          this.moduleQnames.set(fn.qname, list);
        }
      }
      for (const fn of file.functions) {
        if (fn.kind === 'module') continue;
        const list = this.nameIndex.get(fn.name) ?? [];
        list.push(fn);
        this.nameIndex.set(fn.name, list);
      }
      const moduleFn = file.functions.find((fn) => fn.kind === 'module');
      for (const assign of file.assigns) {
        // A bare name a function assigns is a local. Calling it (`runner(ref)`
        // after `runner = install_from_ref`) is a call through a value, not a
        // function whose name the graph knows, so it is recorded as dynamic
        // rather than dropped — see `isDynamic`. The file-wide key is only for
        // a module-level assignment: a local named `callable` in one function
        // must not make every `callable(...)` call in the file dynamic.
        if (!assign.target.includes('.')) {
          this.localNames.add(`${assign.func}::${assign.target}`);
          if (moduleFn && assign.func === moduleFn.id) this.localNames.add(`${file.path}::${assign.target}`);
        }
        if (assign.alias) {
          const key = `${assign.func}::${assign.target}`;
          if (!this.aliases.has(key)) this.aliases.set(key, assign.alias);
          const fileKey = `${file.path}::${assign.target}`;
          if (!this.aliases.has(fileKey)) this.aliases.set(fileKey, assign.alias);
        }
        if (assign.closureId) {
          const key = `${assign.func}::${assign.target}`;
          if (!this.closureByTarget.has(key)) this.closureByTarget.set(key, assign.closureId);
          const fileKey = `${file.path}::${assign.target}`;
          if (!this.closureByTarget.has(fileKey)) this.closureByTarget.set(fileKey, assign.closureId);
        }
        if (!assign.ctor) continue;
        this.ctorByVar.set(`${assign.func}::${assign.target}`, assign.ctor);
        // A module-level instance is usually constructed outside the function
        // that calls its methods, so the file is the fallback scope.
        if (!this.ctorByVar.has(`${file.path}::${assign.target}`)) {
          this.ctorByVar.set(`${file.path}::${assign.target}`, assign.ctor);
        }
      }
    }
    for (const file of this.files.values()) {
      if (file.lang !== 'php') continue;
      for (const field of file.fields ?? []) {
        this.phpFieldTypes.set(`${file.path}#${field.className}::${field.name}`, field.type);
      }
    }
    for (const file of this.files.values()) {
      for (const cls of file.classes) {
        for (const base of cls.bases) {
          const simple = base.split(/::|\\/).pop() ?? base;
          const list = this.classesByBase.get(simple) ?? [];
          if (!list.some((entry) => entry.file === file.path && entry.name === cls.name)) {
            list.push({ file: file.path, name: cls.name });
          }
          this.classesByBase.set(simple, list);
        }
      }
    }
    this.indexRepoValues();
    this.indexLibraryLocals();
    this.indexRegistrationsByType();
  }

  /**
   * Records which assignment targets the repository ever puts a function into.
   *
   * Runs after the name index is complete, because a target holding a named
   * function is only recognisable once every function name is known.
   */
  private indexRepoValues(): void {
    const direct = new Map<string, boolean>();
    for (const file of this.files.values()) {
      for (const assign of file.assigns) {
        const refNames = assign.value.refs
          .map((ref) => ref.slice(ref.lastIndexOf('::') + 2))
          // A variable reference (`$reject`) is not a function reference even
          // when the repository has a method of that name: `$reject` is the
          // parameter, not `Promise::reject`.
          .filter((path) => !path.startsWith('$') && !path.startsWith('this->'))
          .map((path) => path.split(/[.[\]]/).filter(Boolean).pop() ?? '');
        const holdsFunction =
          assign.holdsClosure === true ||
          assign.closureId !== undefined ||
          (assign.alias !== undefined && this.nameIndex.has(assign.alias)) ||
          refNames.some((name) => this.nameIndex.has(name));
        direct.set(`${file.path}::${assign.func}::${assign.target}`, holdsFunction);
        if (holdsFunction) this.repoValueTargets.add(assign.target);
        if (!isCFamilyPath(file.path)) continue;
        const field = lastFieldOf(assign.target);
        if (!field) continue;
        if (assign.closureId) this.fieldHasClosure.add(field);
        if (assign.alias) {
          const set = this.fieldAliases.get(field) ?? new Set<string>();
          set.add(assign.alias);
          this.fieldAliases.set(field, set);
        }
        for (const ref of assign.value.refs) {
          const path = ref.slice(ref.lastIndexOf('::') + 2);
          const source = lastFieldOf(path);
          if (!source || source === field) continue;
          const set = this.fieldFromFields.get(field) ?? new Set<string>();
          set.add(source);
          this.fieldFromFields.set(field, set);
        }
      }
    }
    // Second pass: a value that reads a target the repository puts a function
    // into — `$handler = $handlers[kind]` — holds one too.
    for (const file of this.files.values()) {
      const moduleFn = file.functions.find((fn) => fn.kind === 'module');
      for (const assign of file.assigns) {
        const refsHold = assign.value.refs.some((ref) => {
          const path = ref.slice(ref.lastIndexOf('::') + 2);
          const root = path.split(/[.[\]]/)[0] ?? path;
          // A self-reference (`$options = merge($options, …)`) says nothing
          // about what the value holds.
          if (path === assign.target || root === assign.target) return false;
          // A plain variable holds a function only when the same function
          // assigned one to it: `$url` in one method is not `$url` in another.
          if (!path.includes('[') && !path.includes('->') && !path.includes('.')) {
            return direct.get(`${file.path}::${assign.func}::${path}`) === true;
          }
          return this.repoValueTargets.has(path) || this.repoValueTargets.has(root);
        });
        const holds = (direct.get(`${file.path}::${assign.func}::${assign.target}`) ?? false) || refsHold;
        const scopeKey = `${assign.func}::${assign.target}`;
        this.scopedValueTargets.set(scopeKey, (this.scopedValueTargets.get(scopeKey) ?? false) || holds);
        if (moduleFn && assign.func === moduleFn.id) {
          const fileKey = `${file.path}::${assign.target}`;
          this.scopedValueTargets.set(fileKey, (this.scopedValueTargets.get(fileKey) ?? false) || holds);
        }
        if (!file.path.endsWith('.php')) continue;
        const root = assign.target.split(/[.[\]]/)[0] ?? assign.target;
        const keyMatch = /\['([^']+)'\]$/.exec(assign.target);
        const fieldMatch = /(?:->|\.)([A-Za-z_]\w*)$/.exec(assign.target);
        const key = keyMatch?.[1] ?? fieldMatch?.[1];
        if (key) {
          const keyKey = `${root}::${key}`;
          this.keyHoldsFunction.set(keyKey, (this.keyHoldsFunction.get(keyKey) ?? false) || holds);
        } else if (assign.target.endsWith('[...]') && holds) {
          this.dynamicKeyRoots.add(`${assign.func}::${root}`);
          if (moduleFn && assign.func === moduleFn.id) this.dynamicKeyRoots.add(`${file.path}::${root}`);
        }
      }
    }
  }

  /**
   * Records the locals whose value comes from library code.
   *
   * `file = Rack::Files.new(…)` is a library object, and `result =
   * file.serving(…)` is a value it returned. A method called on one of those —
   * `result[1].each` — is library code even when the repository happens to
   * define a method of the same name somewhere else. A local built from a
   * repository call, a literal or a container is not marked: `inst =
   * makeRunner()` may be a repository object.
   */
  private indexLibraryLocals(): void {
    for (const file of this.files.values()) {
      const moduleFn = file.functions.find((fn) => fn.kind === 'module');
      const callsById = new Map(file.calls.map((call) => [call.id, call]));
      const fnsById = new Map(file.functions.map((fn) => [fn.id, fn]));
      for (let pass = 0; pass < 3; pass++) {
        let changed = false;
        for (const assign of file.assigns) {
          if (assign.target.includes('.') || assign.target.includes('->') || assign.target.includes('[')) continue;
          const key = `${assign.func}::${assign.target}`;
          if (this.libraryLocals.has(key)) continue;
          const caller = fnsById.get(assign.func);
          if (!caller) continue;
          let library = assign.ctor !== undefined && !this.ctorIsRepoClass(file.path, assign.ctor);
          if (!library && assign.value.calls.length > 0) {
            const call = callsById.get(assign.value.calls[0] as string);
            if (call) library = this.callIsLibraryValue(file.path, call, caller);
          }
          if (!library && assign.value.refs.length > 0) {
            const ref = assign.value.refs[0] as string;
            const path = ref.slice(ref.lastIndexOf('::') + 2);
            if (!path.includes('[') && !path.includes('.') && !path.includes('->')) {
              library =
                this.libraryLocals.has(`${caller.id}::${path}`) ||
                this.libraryLocals.has(`${file.path}::${path}`);
            }
          }
          if (!library) continue;
          this.libraryLocals.add(key);
          if (moduleFn && assign.func === moduleFn.id) this.libraryLocals.add(`${file.path}::${assign.target}`);
          changed = true;
        }
        if (!changed) break;
      }
    }
  }

  /** True when a call's receiver is library code, so its result is too. */
  private callIsLibraryValue(file: string, call: CallRec, caller: FuncRec): boolean {
    if (this.resolveCall(call, caller)) return false;
    return this.receiverRootIsLibrary(call, caller);
  }

  /**
   * True when the receiver of a call is a value the repository only receives
   * from library code: a library class instance, a library constant such as
   * Ruby's `ENV`, or a local assigned from one of those.
   */
  private receiverRootIsLibrary(call: CallRec, caller: FuncRec): boolean {
    const root = call.root;
    if (!root) return false;
    if (root === 'this' || root.startsWith('this->') || root === 'self' || root.startsWith('self.')) return false;
    const head = root.split(/[.[\]]/)[0] ?? root;
    if (!head) return false;
    // A call's result or a constructed object is judged by `chainHeadIsLibrary`
    // and the constructor rules, not by the name of the call.
    if (head.includes('(…)') || head.startsWith('new ')) return false;
    if (this.libraryLocals.has(`${caller.id}::${head}`) || this.libraryLocals.has(`${call.file}::${head}`)) return true;
    if (caller.params.some((param) => param.name === head)) return false;
    if (this.localNames.has(`${caller.id}::${head}`) || this.localNames.has(`${call.file}::${head}`)) return false;
    if (this.nameIndex.has(head)) return false;
    if (this.receiverIsRepoClass(call.file, head)) return false;
    if (this.receiverImportIsRepo(call.file, head)) return false;
    if (this.classesByFile.get(call.file)?.has(head)) return false;
    if (this.ctorByVar.has(`${caller.id}::${head}`) || this.ctorByVar.has(`${call.file}::${head}`)) return false;
    return true;
  }

  /**
   * True when a C/C++ member call can only run library code: the field it
   * calls is never assigned a function the repository wrote, directly or
   * through another field.
   */
  private cFieldIsExternal(call: CallRec): boolean {
    if (!isCFamilyPath(call.file) || !call.prop) return false;
    // `zz::P::run(x)` names a qualified function, not a field: a missing
    // definition there is a missing edge, not a library function pointer.
    if (call.calleeText.includes('::')) return false;
    const seen = new Set<string>();
    const queue = [call.prop];
    while (queue.length > 0) {
      const field = queue.shift() as string;
      if (seen.has(field)) continue;
      seen.add(field);
      if (this.fieldHasClosure.has(field)) return false;
      for (const alias of this.fieldAliases.get(field) ?? []) {
        if (this.nameIndex.has(alias)) return false;
      }
      for (const next of this.fieldFromFields.get(field) ?? []) queue.push(next);
    }
    return true;
  }

  /** Whether a value expression can hold a function the repository wrote. */
  /** Whether a value target holds a repository function in the call's scope. */
  private valueTargetHoldsFunction(target: string, call?: CallRec, caller?: FuncRec): boolean {
    if (call && caller) {
      const scoped =
        this.scopedValueTargets.get(`${caller.id}::${target}`) ??
        (caller.className
          ? this.scopedValueTargets.get(`${call.file}#${caller.className}::${target}`)
          : undefined) ??
        this.scopedValueTargets.get(`${call.file}::${target}`);
      if (scoped !== undefined) return scoped;
      // A parameter's value comes from its callers, not from a same-named
      // local in another function.
      if (caller.params.some((param) => param.name === target)) return false;
    }
    return this.repoValueTargets.has(target);
  }

  private valueHoldsFunction(calleeText: string, call?: CallRec, caller?: FuncRec): boolean {
    // A literal key: `$options['cb']`, `$this->jobs[...]['options']['cb']`.
    // When no assignment in the repository ever writes a function into that
    // key — and none writes one into a computed subscript — the value can only
    // be library code.
    const keyMatch = /\['([^']*)'\]$/.exec(calleeText);
    if (keyMatch?.[1] !== undefined) {
      const root = calleeText.split(/[.[\]]/)[0] ?? calleeText;
      // The container itself may hold a function — an array literal with
      // closures — in which case its elements may be functions too.
      if (this.valueTargetHoldsFunction(root, call, caller)) return true;
      if (call && caller) {
        const owner = caller.className ? `${call.file}#${caller.className}` : null;
        const dynamic =
          this.dynamicKeyRoots.has(`${caller.id}::${root}`) ||
          (owner ? this.dynamicKeyRoots.has(`${owner}::${root}`) : false) ||
          this.dynamicKeyRoots.has(`${call.file}::${root}`);
        if (dynamic) return true;
      }
      return this.keyHoldsFunction.get(`${root}::${keyMatch[1]}`) === true;
    }
    if (this.valueTargetHoldsFunction(calleeText, call, caller)) return true;
    const root = calleeText.split(/\[/)[0] ?? calleeText;
    if (root !== calleeText && this.valueTargetHoldsFunction(root, call, caller)) return true;
    let prefix = '';
    for (const part of calleeText.split(/(?=\[)/)) {
      prefix += part;
      if (this.valueTargetHoldsFunction(prefix, call, caller)) return true;
    }
    return false;
  }

  /**
   * Keys every registration by the identity of the service it serves.
   *
   * Runs after the per-file pass, because resolving a registration's own service
   * name needs the class and import indexes of every file.
   */
  private indexRegistrationsByType(): void {
    for (const [service, entries] of this.diByService) {
      for (const entry of entries) {
        for (const file of this.csTypeFiles(entry.file, service)) {
          const key = `${file}#${simpleCsType(service)}`;
          const list = this.diByType.get(key) ?? [];
          if (!list.some((item) => item.implementation === entry.implementation && item.file === entry.file)) {
            list.push(entry);
          }
          this.diByType.set(key, list);
        }
      }
    }
  }

  stats(): { resolved: number; total: number; internal: number; resolvedInternal: number; inferred: number; forced: number } {
    return {
      resolved: this.resolvedCalls,
      total: this.totalCalls,
      internal: this.internalCalls,
      resolvedInternal: this.resolvedInternal,
      inferred: this.inferredCalls,
      forced: this.forcedCalls,
    };
  }

  /** True when this call was bound by name uniqueness rather than by an import. */
  wasInferred(callId: string): boolean {
    return this.inferredCallIds.has(callId);
  }

  fnById(id: string): FuncRec | undefined {
    return this.fnsById.get(id);
  }

  private readonly fnsById = new Map<string, FuncRec>();

  resolveAll(): Map<string, FuncRec> {
    const bound = new Map<string, FuncRec>();
    // Every function name the repository itself defines. A call whose target
    // name is in here is a call the graph was *supposed* to bind, so the share
    // of those that did bind is the resolution rate that matters.
    const known = new Set<string>();
    for (const file of this.files.values()) {
      if (file.pkg) {
        for (const cls of file.classes) {
          if (cls.outer) continue;
          if (!this.javaTypes.has(`${file.pkg}.${cls.name}`)) this.javaTypes.set(`${file.pkg}.${cls.name}`, file.path);
        }
        if (file.lang === 'kt' || file.lang === 'scala') {
          for (const fn of file.functions) {
            if (fn.kind === 'module' || fn.className) continue;
            const key = `${file.pkg}.${fn.name}`;
            const list = this.jvmFunctions.get(key) ?? [];
            if (!list.includes(file.path)) list.push(file.path);
            this.jvmFunctions.set(key, list);
          }
        }
      }
      for (const fn of file.functions) {
        if (fn.kind === 'module') continue;
        known.add(fn.name);
      }
    }
    // Forced bindings may name a function in a file iterated later, so the id
    // index is built over the whole repo before any call is resolved. The
    // per-line call counts let a `file:line` binding be accepted only where the
    // line is unambiguous.
    for (const file of this.files.values()) {
      for (const fn of file.functions) this.fnsById.set(fn.id, fn);
      for (const call of file.calls) {
        const lineKey = `${call.file}:${call.line}`;
        this.callsPerLine.set(lineKey, (this.callsPerLine.get(lineKey) ?? 0) + 1);
      }
    }
    for (const file of this.files.values()) {
      const fnIndex = new Map(file.functions.map((f) => [f.id, f]));
      for (const call of file.calls) {
        this.totalCalls += 1;
        const caller = fnIndex.get(call.caller);
        if (!caller) continue;
        const target = call.prop ?? call.calleeText;
        // A repo-defined name only makes a call repo-internal when the receiver
        // could plausibly be repo code: `res.write` is not, even though some
        // function in the repository is called `write`.
        const internal = known.has(target) && this.receiverIsInternal(file.path, call, caller);
        if (internal) this.internalCalls += 1;
        const direct = this.resolveCall(call, caller);
        let callee: FuncRec | null = direct;
        if (!callee && file.lang === 'jsonnet') {
          // Every unresolved Jsonnet syntactic call remains open. Neither a
          // missing operand nor a same-named method may turn it into a library.
          if (call.calleeText !== '%') {
            this.unresolved.push({ call, candidates: (this.nameIndex.get(target) ?? []).map((f) => f.id).slice(0, 8) });
          }
          continue;
        }
        let how: 'direct' | 'forced' | 'inferred' = this.guessedCallIds.has(call.id) ? 'inferred' : 'direct';
        if (!callee) {
          const forced = this.lookupBinding(call);
          const forcedFn = forced ? this.fnsById.get(forced) : undefined;
          if (forcedFn) {
            callee = forcedFn;
            how = 'forced';
          } else if ((this.options.uniqueNames ?? true) && internal && !this.receiverIsKnownClass(file.path, call, caller)) {
            const candidates = (this.nameIndex.get(target) ?? []).filter(
              (f) => f.id !== caller.id && this.inferable(file.path, f),
            );
            if (candidates.length === 1) {
              callee = candidates[0] ?? null;
              how = 'inferred';
            }
          }
        }
        if (!callee || callee.id === caller.id) {
          if (internal) {
            const candidates = (this.nameIndex.get(target) ?? []).map((f) => f.id).slice(0, 8);
            this.unresolved.push({ call, candidates });
          } else if (!callee && this.isDynamic(call, caller)) {
            // A C function-pointer field that no assignment in the repository
            // ever points at a function here can only run library code.
            if (this.cFieldIsExternal(call)) continue;
            // No name in the repository matches, and the callee is a value
            // rather than a name: the site can reach any function here. It is
            // recorded with no candidate so the tracer answers "could not
            // decide" instead of reading the missing edge as an absence.
            this.unresolved.push({ call, candidates: [] });
          }
          continue;
        }
        bound.set(call.id, callee);
        this.resolvedCalls += 1;
        if (internal) this.resolvedInternal += 1;
        if (how === 'inferred') {
          this.inferredCalls += 1;
          this.inferredCallIds.add(call.id);
        }
        if (how === 'forced') this.forcedCalls += 1;
      }
    }
    this.narrowParameterCalls(bound);
    return bound;
  }

  /**
   * A call through a parameter is open only when some call site in the
   * repository can hand it a function. `Silencer::call('chmod', …)` passes a
   * builtin's name at every site, so `$callable(…)` runs library code; a site
   * that passes a closure or names a repository function keeps the site open.
   * A parameter no repository call site reaches stays open: the caller is
   * outside the tree and the graph cannot see what it passes.
   */
  private narrowParameterCalls(bound: Map<string, FuncRec>): void {
    if (this.unresolved.length === 0) return;
    const callsByCallee = new Map<string, CallRec[]>();
    for (const file of this.files.values()) {
      for (const call of file.calls) {
        const callee = bound.get(call.id);
        if (!callee) continue;
        const list = callsByCallee.get(callee.id) ?? [];
        list.push(call);
        callsByCallee.set(callee.id, list);
      }
    }
    const kept: typeof this.unresolved = [];
    for (const item of this.unresolved) {
      const call = item.call;
      if (call.prop || !call.calleeText.startsWith('$')) {
        kept.push(item);
        continue;
      }
      const caller = this.fnsById.get(call.caller);
      const param = caller?.params.find((candidate) => candidate.name === call.calleeText);
      if (!caller || !param) {
        kept.push(item);
        continue;
      }
      // A test is not part of the shipped program: a closure a test passes to
      // a helper does not make the production call site reach it.
      const sites = (callsByCallee.get(caller.id) ?? []).filter((site) => !isTestPath(site.file));
      if (sites.length === 0) {
        kept.push(item);
        continue;
      }
      const targets: FuncRec[] = [];
      let unknown = false;
      for (const site of sites) {
        const siteCaller = this.fnsById.get(site.caller);
        const closure = (site.closureArgs ?? []).find((entry) => entry.index === param.index);
        if (closure) {
          const fn = this.fnsById.get(closure.id);
          if (fn && !targets.some((t) => t.id === fn.id)) targets.push(fn);
          continue;
        }
        const callable = (site.callableArgs ?? []).find((entry) => entry.index === param.index);
        if (callable) {
          const target = this.resolveCallableArgument(site.file, siteCaller, callable.object, callable.method);
          if (!target) {
            unknown = true;
            break;
          }
          if (!targets.some((t) => t.id === target.id)) targets.push(target);
          continue;
        }
        const stringArg = (site.stringArgs ?? []).find((entry) => entry.index === param.index);
        if (stringArg) {
          const resolved = this.resolveStringCallable(site.file, siteCaller, stringArg.value);
          if (resolved === 'unknown') {
            unknown = true;
            break;
          }
          if (resolved && !targets.some((t) => t.id === resolved.id)) targets.push(resolved);
          continue;
        }
        const arg = site.args[param.index];
        if (!arg) continue;
        if (arg.calls.length > 0) {
          unknown = true;
          break;
        }
        if (arg.refs.length > 0) {
          const ref = arg.refs[0] as string;
          const tail = ref.slice(ref.lastIndexOf('::') + 2).split(/[.[\]]/).filter(Boolean).pop() ?? '';
          const candidates = (this.nameIndex.get(tail) ?? []).filter((fn) => fn.kind !== 'module');
          if (candidates.length !== 1) {
            unknown = true;
            break;
          }
          const fn = candidates[0] as FuncRec;
          if (!targets.some((t) => t.id === fn.id)) targets.push(fn);
        }
      }
      if (unknown) {
        kept.push(item);
        continue;
      }
      if (targets.length === 0) continue;
      if (targets.length === 1) {
        bound.set(call.id, targets[0] as FuncRec);
        continue;
      }
      this.extraBindings.set(call.id, targets);
    }
    this.unresolved.length = 0;
    this.unresolved.push(...kept);
  }

  /**
   * The function or method a PHP string callable names: `'perform'` is a
   * function, `'Worker::perform'` a static method. A string that names nothing
   * in the repository is a library function (`'trim'`, `'chmod'`), and a name
   * the repository declares more than once is left open.
   */
  private resolveStringCallable(
    file: string,
    caller: FuncRec | undefined,
    value: string,
  ): FuncRec | 'unknown' | null {
    const trimmed = value.trim();
    if (trimmed === '') return null;
    const separator = trimmed.indexOf('::');
    if (separator >= 0) {
      const className = trimmed.slice(0, separator).replace(/^\\/, '');
      const method = trimmed.slice(separator + 2);
      if (!/^[A-Za-z_]\w*$/.test(method)) return null;
      if (className === 'self' || className === 'static') {
        return caller?.className ? (this.methodAcross(file, caller.className, method) ?? 'unknown') : 'unknown';
      }
      if (className === 'parent') return 'unknown';
      const classFile = this.classFile(file, className);
      if (!classFile) return null;
      return this.methodAcross(classFile, className.split('\\').pop() ?? className, method) ?? 'unknown';
    }
    if (!/^[A-Za-z_]\w*$/.test(trimmed)) return null;
    const candidates = (this.nameIndex.get(trimmed) ?? []).filter((fn) => fn.kind !== 'module');
    if (candidates.length === 0) return null;
    if (candidates.length === 1) return candidates[0] as FuncRec;
    return 'unknown';
  }

  /** The method an array callable `[$object, 'method']` names, when the type is declared. */
  private resolveCallableArgument(
    file: string,
    caller: FuncRec | undefined,
    object: string,
    method: string,
  ): FuncRec | null {
    if (!caller) return null;
    if (object === 'this') {
      return caller.className ? this.methodAcross(file, caller.className, method) : null;
    }
    if (object.startsWith('this->')) {
      const typed = this.phpChainType(file, caller, object);
      if (!typed) return null;
      const direct = this.methodAcross(typed.file, typed.type, method);
      if (direct) return direct;
      const implementers = this.phpInterfaceMethods(typed.file, typed.type, method);
      return implementers.length === 1 ? (implementers[0] ?? null) : null;
    }
    if (object.startsWith('$')) {
      const ctor = this.ctorByVar.get(`${caller.id}::${object}`) ?? this.ctorByVar.get(`${file}::${object}`);
      return ctor ? this.methodAcross(file, ctor, method) : null;
    }
    const classFile = this.classFile(file, object);
    if (!classFile) return null;
    return this.methodAcross(classFile, object.split('\\').pop() ?? object, method);
  }

  /**
   * Whether a single repo-wide definition of a name may be bound to this call.
   *
   * For most languages the answer is yes: a name the whole repository defines
   * once is that name. C and C++ narrow it, because their linkage rules do: a
   * `static` function belongs to its own file, and so does one inside an
   * anonymous namespace. Binding `helper()` in `main.c` to the `static` helper
   * in `helper.c` is not an inference, it is a wrong edge — and a wrong edge is
   * a path that does not exist, which then reads downstream as proof.
   */
  private inferable(file: string, candidate: FuncRec): boolean {
    if (!isCFamilyPath(file)) return true;
    return candidate.file === file || candidate.exported;
  }

  /**
   * A call site that names no function the graph can follow.
   *
   * Three shapes, and all are calls the graph should not read as "nothing
   * here": a callee that is not a static name at all (`handlers[kind](x)`,
   * `getattr(module, name)(x)`), a bare name something in this file assigned —
   * an alias, `runner = install_from_ref; runner(ref)` — and a bare name that is
   * a parameter of the function calling it, which is a callback. A callee whose
   * name is not in the repository and is none of those is treated as external:
   * `print`, `res.send` and `len` are calls too, and recording them would make
   * every absence claim in every program unsupportable.
   *
   * An immediately-invoked function is not dynamic: its body is in this file
   * and parsed like any other, so it reaches what it says it reaches.
   */
  private isDynamic(call: CallRec, caller: FuncRec): boolean {
    // `$this->output->getStream()` where the class declares `$output` as a
    // Symfony interface: the chain ends on a type the repository does not
    // declare, so the method is library code. A chain the declared types do
    // not place — an untyped property, or a method the declared repo type does
    // not declare — stays open: the missing edge is the graph's, not an
    // absence in the program.
    if (call.file.endsWith('.php') && call.prop && call.root.startsWith('this->')) {
      const typed = this.phpChainType(call.file, caller, call.root);
      return typed?.external === true ? false : true;
    }
    // A dispatch the language performs itself — Ruby's `send(name)` — names no
    // function at the site however static the callee text looks. PHP marks
    // every `$this->…` call this way because the property's class is not
    // written at the call site; the resolver types the chain from declared
    // property and return types, and when it cannot, the rules below decide
    // whether the value can hold repository code.
    if (call.dynamic && !(call.file.endsWith('.php') && call.root.startsWith('this->'))) return true;
    // Lisp has no per-file namespace: a call in one file reaches a `defun` in
    // any other, and a package-qualified head is still the same function. When
    // the repository defines the name, the unbound call is the graph's missing
    // edge and the site stays open; when it does not, or the package is an
    // implementation one, the call is library code.
    if (isLispPath(call.file)) {
      if (call.dynamic) return true;
      if (call.prop && LISP_EXTERNAL_PACKAGES.has(call.root)) return false;
      const name = call.prop ?? call.calleeText;
      if (!call.prop && caller.params.some((param) => param.name === name)) return true;
      return this.nameIndex.has(name);
    }
    // A Swift member call on a type the repository declares, which the resolver
    // could not place. The method is in a protocol extension, a superclass or a
    // file this index does not have, so the site can reach code here and the
    // graph may not read the missing edge as an absence.
    if (call.file.endsWith('.swift') && call.prop && this.swiftReceiverIsRepoType(call, caller)) return true;
    // A C++ member call on a receiver whose type nothing declares. `obj.method()`
    // is a method when `obj` is a `Parser` and a field holding a pointer
    // otherwise, and the graph has neither an edge nor the right to say the
    // name means nothing. Reading it as external is how a callback behind
    // `handler->run()` became a finding nothing reaches.
    if (isCFamilyPath(call.file) && call.prop && !call.dynamic) {
      // `std::strlen(x)` and `app::helper(x)` name a function by its qualified
      // name, so there is no value to read a pointer from. An unbound one is
      // external code — unless the repository defines a function of that name,
      // which makes the missing edge the graph's own and not the library's.
      if (call.calleeText.includes('::')) {
        const target = call.prop ?? '';
        // `app::Box(argv[1])` names a class the repository declares: a
        // constructor, which is a call the graph places or does not, and never a
        // site that could reach anything. Reading it as a missing name made
        // every absence claim in the file unknown because of one constructor.
        if ((this.classesByName.get(target) ?? []).length > 0) return false;
        return (this.nameIndex.get(target) ?? []).length > 0;
      }
      const ctor = this.ctorByVar.get(`${call.caller}::${call.root}`) ?? this.ctorByVar.get(`${call.file}::${call.root}`);
      const known = (this.classesByName.get(call.root) ?? []).length > 0 || this.classesByFile.get(call.file)?.has(call.root);
      if (!ctor && !known) return true;
    }
    // `new SqlCommand(...)` names a type. Reading it as a call through a value
    // would leave every absence claim in a C# repository undecidable, because a
    // reachable constructor sits in nearly every file of one.
    if (call.file.endsWith('.cs') && /^new\s+[A-Za-z_][A-Za-z0-9_.]*$/.test(call.calleeText)) return false;
    // `new Config(...)` names a class, not a value: a constructor the graph
    // cannot place is external code, never a site that could reach any function.
    if (call.file.endsWith('.php') && /^new\s+[A-Za-z_\\][\w\\]*$/.test(call.calleeText)) return false;
    // `Request.Query["x"].ToString()` is a member chain ending in a name the
    // repository does not define, so it is a library call and not a call through
    // a value. Reading it as one made every absence claim in a C# tree
    // undecidable, because a request read followed by `ToString()` is in the
    // first line of nearly every handler. A chain ending in a name the
    // repository *does* define is left alone: `_workers[kind].Perform(x)` could
    // be any class here that has a `Perform`, and that is `unknown`.
    if (call.file.endsWith('.cs') && STATIC_CS_CALLEE.test(call.calleeText)) {
      const target = call.prop ?? call.calleeText;
      if (!this.nameIndex.has(target)) return false;
    }
    // `readFile(p).then(cb)` calls a method of whatever `readFile` returned,
    // `table[k].indexOf(x)` one of an element, `"".join(xs)` a method of a
    // string literal, `params[...].gsub` one of a subscript. `.call` and
    // `.apply` invoke that value itself, which is a call through a value by
    // definition. C# subscripts are decided above; C and C++ member calls are
    // fields, not methods, and keep their own rule.
    const staticCallee =
      STATIC_CALLEE.test(call.calleeText) ||
      STATIC_PHP_CALLEE.test(call.calleeText) ||
      STATIC_RS_CALLEE.test(call.calleeText) ||
      STATIC_RB_CALLEE.test(call.calleeText);
    if (!isCFamilyPath(call.file) && !staticCallee) {
      if (isFunctionLiteral(call.calleeText)) return false;
      const method = trailingMethod(call.calleeText);
      if (method !== null) {
        if (method === 'call' || method === 'apply') return true;
        // `rows(…).then(svc.onRow)` hands over a function the graph cannot bind,
        // because `svc` has no type here. When the property names a function the
        // repository defines, the call may run it, and the site stays open.
        const handsOver = (call.fnArgs ?? []).some((arg) => {
          if (!arg.name.includes('.') || this.resolveArgument(call.file, caller.id, arg.name)) return false;
          return this.nameIndex.has(arg.name.slice(arg.name.lastIndexOf('.') + 1));
        });
        if (handsOver) return true;
        // `[…].sort` is a method of the array the literal builds: Array code,
        // whatever the repository calls its own functions.
        if (/^\[…\]\.[A-Za-z_$][\w$]*$/.test(call.calleeText)) return false;
        // The chain's first call decides what the value is. When that call is
        // library code by the rule a plain call is judged by — `res.status(…)`
        // on an untyped `res`, `readFile(…)` named nowhere here, `open(path)`
        // in Python — its result is a library value, and a method on it is as
        // external as `res.send`. When it could be repo code, `getRunner()`,
        // the value may be a repo object: a method name the repository defines
        // stays a site the graph cannot place, and one it does not define is
        // still library code.
        if (call.calleeText.includes('(…)') && this.chainHeadIsLibrary(call, caller)) return false;
        // A method on a value the repository only receives from library code —
        // `result[1].each` where `result = file.serving(…)` — is library code,
        // whatever the method is called.
        if (this.receiverRootIsLibrary(call, caller)) return false;
        // An element of a table, `WORKERS[kind].perform(x)`, may be any object
        // the table holds: a method name the repository defines keeps it open,
        // as `_workers[kind].Perform(x)` does in C#, and any other is library
        // code.
        return this.nameIndex.has(method);
      }
      // A call through a value with no method name: `(handlers[kind] ??
      // fallback)(x)`, `HANDLERS[kind](x)`, `$options['cb'](x)`, `cls(x)`.
      // It stays open only when the repository puts a function into that
      // value; a value that only ever holds library code cannot reach a
      // function here.
      if (VALUE_CALLEE.test(call.calleeText)) return this.valueHoldsFunction(call.calleeText, call, caller);
      return true;
    }
    // Lua's tables are its namespaces and `require` is a runtime call: a dotted
    // call the resolver could not bind (`M.run(x)` through a `require`d module
    // the file does not name, or `A.H.run(x)` through an alias) may still name a
    // function in this repository. The site stays open when the repository
    // defines the method's name; reading it as external code is how a
    // `require`d handler became an unreachable sink.
    if (call.file.endsWith('.lua') && call.prop) return this.nameIndex.has(call.prop);
    // Solidity's contract calls are the same shape: a call the resolver could
    // not bind (`token.transfer(x)` on an imported interface) may still name a
    // function the repository declares, so a site whose member exists here stays
    // open instead of becoming an external call with no edge.
    if (call.file.endsWith('.sol') && call.prop) return this.nameIndex.has(call.prop);
    // Julia and OCaml name a function through its module (`Web.run_job`,
    // `Unix.system`): a dotted call the resolver could not bind may still name
    // a function the repository declares, so a site whose member exists here
    // stays open instead of becoming library code with no edge.
    if ((call.file.endsWith('.jl') || call.file.endsWith('.ml')) && call.prop) return this.nameIndex.has(call.prop);
    // A Clojure call through a namespace this tree does not declare is library
    // code unless the repository defines the var's name; a qualified call that
    // names a repo namespace was already bound by `cljCall` above.
    if (
      (call.file.endsWith('.clj') || call.file.endsWith('.cljs') || call.file.endsWith('.cljc')) &&
      call.prop
    ) {
      return this.nameIndex.has(call.prop);
    }
    if (call.prop) return false;
    const name = call.calleeText;
    // `cls(...)` in a classmethod builds an instance of the class itself, the
    // way `Cache(...)` does: a constructor, not a call through a value.
    if (
      name === 'cls' &&
      caller.decorators.some((decorator) => decorator.replace(/^@/, '') === 'classmethod')
    ) {
      return false;
    }
    if (caller.params.some((param) => param.name === name)) return true;
    if (this.localNames.has(`${caller.id}::${name}`) || this.localNames.has(`${call.file}::${name}`)) {
      return this.valueHoldsFunction(name, call, caller);
    }
    return false;
  }

  /**
   * A bindings file may address a call by its exact id or by `file:line`, which
   * is what `graph candidates` prints and what a human or a model can see.
   */
  private lookupBinding(call: CallRec): string | undefined {
    const map = this.options.bindings;
    if (!map || map.size === 0) return undefined;
    const exact = map.get(call.id);
    if (exact) return exact;
    // `file:line` is accepted only when that line holds exactly one unresolved
    // call, so a binding written for `db.query(sql)` cannot land on `render(x)`
    // because they share a line.
    const lineKey = `${call.file}:${call.line}`;
    const perLine = map.get(lineKey);
    if (perLine && (this.callsPerLine.get(lineKey) ?? 0) === 1) return perLine;
    return undefined;
  }

  /**
   * True when the receiver is an object whose class the resolver knows — a
   * `new X()` in this function or file, a class in this file, or an import.
   *
   * A method missing from a class the resolver can see is not somewhere else in
   * the repository; it is in a base class or a dependency the graph does not
   * read. Binding it by name uniqueness would attach the call to an unrelated
   * function that happens to share the name, which is how a fixture's `c.get()`
   * became a proven shell injection.
   */
  private receiverIsKnownClass(file: string, call: CallRec, caller: FuncRec): boolean {
    if (file.endsWith('.cs')) return this.csReceiverIsRepo(file, call, caller);
    void caller;
    const root = call.root;
    if (!call.prop) return false;
    if (root === 'this' || root.startsWith('this.') || root === 'self' || root.startsWith('self.')) return true;
    if (this.classesByFile.get(file)?.has(root)) return true;
    const ctor = this.ctorByVar.get(`${call.caller}::${root}`) ?? this.ctorByVar.get(`${file}::${root}`);
    if (ctor && this.ctorIsRepoClass(file, ctor)) return true;
    // A constant or a namespaced name is a class this language would dispatch
    // on. If the resolver could not place it, matching a function of the same
    // name somewhere else in the repository is not the answer.
    if ((file.endsWith('.rb') || file.endsWith('.php') || file.endsWith('.swift')) && /^[A-Z\\]/.test(root)) return true;
    return this.receiverImportIsRepo(file, root);
  }

  /**
   * Whether an import makes a receiver repository code.
   *
   * Python and JavaScript/TypeScript import modules, and a module the
   * repository does not define is a library: `import pickle` is the standard
   * library's loader, not a class here that happens to define `load`. Java and
   * the JVM languages import types, and an external type the repository does
   * not define still names a method that could be one of ours, so the site
   * stays unresolved rather than becoming an absence.
   */
  private receiverImportIsRepo(file: string, root: string): boolean {
    if (file.endsWith('.py') || isTsPath(file)) return this.importedFrom(file, root) !== null;
    return this.importEntry(file, root) !== null;
  }

  /**
   * Whether a constructed type is one this repository declares.
   *
   * `new Router()` where no file declares `Router` is a library object, and
   * treating its unknown methods as possibly ours would leave every unreachable
   * sink in the tree undecidable. TypeScript and Java keep their own rule; for
   * Ruby and PHP the class index is the evidence, because neither language
   * imports a class by name.
   */
  private ctorIsRepoClass(file: string, ctor: string): boolean {
    if (file.endsWith('.cs')) return this.csClassFile(file, ctor) !== null;
    if (!file.endsWith('.rb') && !file.endsWith('.php')) return true;
    return this.classFile(file, ctor) !== null;
  }

  /**
   * Whether the first call of a chain like `res.status(…).send` is library
   * code: a member call whose method the repository does not define or whose
   * receiver is not repo code, or a bare name the repository does not define
   * and the caller does not hold as a value.
   */
  private chainHeadIsLibrary(call: CallRec, caller: FuncRec): boolean {
    const head = call.calleeText.slice(0, call.calleeText.indexOf('(…)'));
    // `new Date(…)` builds an object of the class it names: a library object
    // unless the repository declares the class or the caller holds it as a
    // value. A repository class is bound by the resolver, not here.
    if (head.startsWith('new ')) {
      const cls = head.slice(4);
      if (!STATIC_CALLEE.test(cls)) return false;
      const root = cls.split('.')[0] ?? cls;
      if (caller.params.some((param) => param.name === root)) return false;
      if (this.localNames.has(`${caller.id}::${root}`) || this.localNames.has(`${call.file}::${root}`)) return false;
      return (this.classesByName.get(cls.slice(cls.lastIndexOf('.') + 1)) ?? []).length === 0;
    }
    if (!STATIC_CALLEE.test(head)) return false;
    const dot = head.lastIndexOf('.');
    if (dot === -1) {
      if (this.nameIndex.has(head)) return false;
      if (caller.params.some((param) => param.name === head)) return false;
      return !this.localNames.has(`${caller.id}::${head}`) && !this.localNames.has(`${call.file}::${head}`);
    }
    const prop = head.slice(dot + 1);
    if (!this.nameIndex.has(prop)) return true;
    const headCall: CallRec = { ...call, calleeText: head, root: head.slice(0, dot), prop };
    return !this.receiverIsInternal(call.file, headCall, caller);
  }

  private receiverIsInternal(file: string, call: CallRec, caller: FuncRec): boolean {
    if (!call.prop) return true;
    if (file.endsWith('.cs')) return this.csReceiverIsRepo(file, call, caller);
    const root = call.root;
    // A Ruby constant or a PHP class name is repo code when the repository
    // declares it: `Store.fetch` is one of ours, `Route::get` is not.
    if ((file.endsWith('.rb') || file.endsWith('.php') || file.endsWith('.swift')) && this.receiverIsRepoClass(file, root)) return true;
    // Any receiver chain rooted at `this`/`self` is repo code by construction,
    // including nested fields like `this.helpers.st`.
    if (root === 'this' || root.startsWith('this.') || root === 'self' || root.startsWith('self.')) return true;
    // An import only makes a receiver repository code when it resolves to a
    // file here. `import pickle` is an import, and `pickle.load` is the
    // standard library's loader, not a method of a class this repository
    // defines that happens to be called `load`.
    if (this.receiverImportIsRepo(file, root)) return true;
    if (this.classesByFile.get(file)?.has(root)) return true;
    const ctor = this.ctorByVar.get(`${call.caller}::${root}`) ?? this.ctorByVar.get(`${file}::${root}`);
    if (ctor && this.ctorIsRepoClass(file, ctor)) return true;
    if (caller.className && root === caller.className) return true;
    return false;
  }

  /**
   * True when a receiver names a class this repository declares.
   *
   * Ruby and PHP have no import statement that decides it, so the class index
   * is the evidence: a name that resolves to exactly one declared class is
   * repo code, and one that resolves to nothing is a library.
   */
  private receiverIsRepoClass(file: string, root: string): boolean {
    if (root === 'this' || root === 'self' || root === 'static') return true;
    if (root.includes('->') || root.startsWith('$') || root.startsWith('@')) return false;
    // A name the repository declares in more than one file is still repo code:
    // the resolver refuses to pick a file, and the call is recorded as
    // unresolved rather than read as an external call it plainly is not.
    return this.declaresAnywhere(file, root);
  }

  /**
   * A function named as an argument rather than called: `qsort(v, n, size, cmp)`.
   *
   * The name is resolved by the same rules a call to it would be, because in C
   * it is the same lookup: this file first, then the one definition with
   * external linkage.
   */
  resolveFunctionValue(file: string, name: string): FuncRec | null {
    const local = this.findTopLevel(file, name);
    if (local) return local;
    if (!isCFamilyPath(file)) {
      const imported = this.importedName(file, name);
      if (imported) return this.findTopLevel(imported.file, imported.name);
    }
    return this.uniqueExternal(file, name);
  }

  /**
   * The method of that name declared in one file, whatever its class.
   *
   * Swift's route registrations name a member of the registering class, and a
   * controller declares exactly the handlers it routes to, so the file is the
   * scope and the name is the key.
   */
  resolveMethodInFile(file: string, className: string, name: string): FuncRec | null {
    const found = this.findMethod(file, className, name);
    if (found) return found;
    return this.findTopLevel(file, name);
  }

  /**
   * A function named as an argument: `processRow` or `this.check`. A bare name
   * binds as a function value does; `this.x` and `self.x` bind to the caller's
   * own method. Anything else is a property of a value the graph does not
   * type, and is null.
   */
  resolveArgument(file: string, callerId: string, name: string): FuncRec | null {
    if (!name.includes('.')) return this.resolveFunctionValue(file, name);
    const member = /^(?:this|self)\.([A-Za-z_$][\w$]*)$/.exec(name);
    if (!member) return null;
    const caller = this.fnsById.get(callerId);
    return caller ? this.methodOf(caller, member[1] ?? '') : null;
  }

  /**
   * A handler named through a module, `security.isAuthorized` or `users.list`:
   * a function of the module `security` names, or a static method of a class.
   * A bare name binds as `resolveName` does. Anything else is null.
   */
  resolveMemberName(file: string, name: string): FuncRec | null {
    const dot = name.lastIndexOf('.');
    if (dot === -1) return this.resolveName(file, name);
    const root = name.slice(0, dot);
    const prop = name.slice(dot + 1);
    const target = this.namespaceFile(file, root) ?? this.importedFrom(file, root);
    if (target) {
      const found = this.findTopLevel(target, prop) ?? this.findMethod(target, root, prop);
      if (found) return found;
    }
    if (this.classesByFile.get(file)?.has(root)) return this.findMethod(file, root, prop);
    return null;
  }

  /** Binds a bare identifier used as a value: a route handler passed by name. */
  resolveName(file: string, name: string): FuncRec | null {
    const local = this.findTopLevel(file, name);
    if (local) return local;
    const imported = this.importedName(file, name);
    if (imported) return this.findTopLevel(imported.file, imported.name);
    return null;
  }

  /**
   * A route handler written as `controller#action` (Rails) or
   * `Controller::action` / `Controller@action` (Laravel, Slim).
   *
   * The name is two symbols, not one, and resolving it needs the class the
   * repository declares rather than a function whose name happens to match.
   */
  resolveRouteHandler(file: string, name: string): FuncRec | null {
    const rails = /^([\w/]+)#(\w+)$/.exec(name);
    if (rails) {
      const controller = (rails[1] ?? '')
        .split('/')
        .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
        .join('') + 'Controller';
      const classFile = this.classFile(file, controller);
      return classFile ? this.methodAcross(classFile, controller, rails[2] ?? '') : null;
    }
    if (file.endsWith('.cs')) {
      // A minimal-API handler passed as a method group: `MapGet("/x", Handlers.Save)`.
      const group = /^([A-Za-z_][\w.]*)\.([A-Za-z_]\w*)$/.exec(name);
      if (!group) return null;
      const className = simpleCsType(group[1] ?? '');
      const classFile = this.csClassFile(file, className);
      return classFile ? this.methodAcross(classFile, className, group[2] ?? '') : null;
    }
    const pair = /^([\\\w]+)(?:::|-?@)(\w+)$/.exec(name);
    if (!pair) return null;
    const className = (pair[1] ?? '').replace(/^\\/, '');
    const classFile = this.classFile(file, className);
    if (!classFile) return null;
    return this.methodAcross(classFile, className.split('\\').pop() ?? className, pair[2] ?? '');
  }

  /**
   * A Rust call written as a module path: `crate::util::run(x)`,
   * `Service::helper(x)`, `mod::free(x)`.
   *
   * The last segment is a function, and everything before it is the module or
   * type that owns it. A bare same-named function elsewhere is not the target:
   * the path has to match the qualified name of an `impl`, or the directory an
   * import names. When two files could own the call it stays unresolved, which
   * is what lets the tracer answer `unknown` instead of inventing an edge.
   */
  private rustCall(call: CallRec, caller: FuncRec): FuncRec | null {
    void caller;
    const text = call.calleeText;
    if (!text.includes('::')) return null;
    const segments = text
      .split('::')
      .filter((part) => part !== '' && part !== 'crate' && part !== 'self' && part !== 'super');
    const name = segments[segments.length - 1];
    if (!name) return null;
    const moduleTail = segments.slice(0, -1).join('/');
    const imports = this.importsByFile.get(call.file) ?? [];
    const importedFromModule =
      moduleTail.length > 0 &&
      imports.some((imp) => imp.source.replace(/^crate::/, '').replace(/^self::/, '').split('::').join('/').endsWith(moduleTail));
    const candidates: FuncRec[] = [];
    for (const file of this.files.values()) {
      if (file.lang !== 'rs') continue;
      const fileTail = moduleTail.length > 0 && file.path.replace(/\.rs$/, '').endsWith(moduleTail);
      for (const fn of file.functions) {
        if (fn.kind === 'module') continue;
        const qparts = fn.qname.split('::');
        const exact = segments.length <= qparts.length && segments.every((part, index) => qparts[qparts.length - segments.length + index] === part);
        const byModule = qparts.length === 1 && fn.name === name && (fileTail || importedFromModule);
        if (exact || byModule) candidates.push(fn);
      }
    }
    return candidates.length === 1 ? (candidates[0] ?? null) : null;
  }

  /**
   * Lua's tables are its only namespace: `function M.run` is `M.run(...)`, and
   * `local M = require("a")` reaches `a.lua`'s `function M.run` through the
   * module the local names.
   */
  private luaCall(call: CallRec): FuncRec | null {
    if (!call.prop) return null;
    const file = this.files.get(call.file);
    if (!file) return null;
    const local = file.functions.find((fn) => fn.kind !== 'module' && fn.qname === call.calleeText);
    if (local) return local;
    const entry = this.importEntry(call.file, call.root);
    if (!entry) return null;
    const target = this.luaModule(call.file, entry.source);
    if (!target) return null;
    const sep = call.calleeText.includes(':') ? ':' : '.';
    const candidates = (this.fnsByFile.get(target) ?? []).filter(
      (fn) => fn.kind !== 'module' && fn.name === call.prop && fn.qname.endsWith(`${sep}${call.prop}`),
    );
    return candidates.length === 1 ? (candidates[0] ?? null) : null;
  }

  /**
   * A Common Lisp call names a function, not a file member: `run` and
   * `demo:run` both mean the `defun run` the repository declares, because a
   * package is not a file. The name is bound only when the tree has exactly one
   * such function; two candidates stay unresolved, and the call site stays open
   * in `isDynamic` so the missing edge is never read as an absence.
   */
  private lispCall(call: CallRec): FuncRec | null {
    if (call.prop && LISP_EXTERNAL_PACKAGES.has(call.root)) return null;
    const name = call.prop ?? call.calleeText;
    const candidates = (this.nameIndex.get(name) ?? []).filter(
      (fn) => fn.kind !== 'module' && isLispPath(fn.file),
    );
    if (candidates.length !== 1) return null;
    return candidates[0] ?? null;
  }

  /**
   * Clojure resolves by var, not by file member: a bare call names the `defn`
   * of that name in its own namespace (the same file), a qualified call
   * `demo.core/run` names the file whose `(ns demo.core)` declares that
   * namespace — directly or through the `:as` alias the file's `:require` gave
   * it — and a `:refer`red name resolves through its import. A namespace this
   * tree does not declare is library code and is never guessed from a
   * same-named function somewhere else.
   */
  private cljCall(call: CallRec): FuncRec | null {
    const file = this.files.get(call.file);
    if (!file) return null;
    if (call.prop) {
      const alias = file.imports.find((imp) => imp.namespace === call.root);
      const target = this.cljNamespaces.get(alias ? alias.source : call.root);
      if (!target) return null;
      const candidates = (this.fnsByFile.get(target) ?? []).filter(
        (fn) => fn.kind !== 'module' && fn.name === call.prop,
      );
      return candidates.length === 1 ? (candidates[0] ?? null) : null;
    }
    const referred = file.imports.find((imp) => imp.names.some((name) => name.local === call.calleeText));
    if (referred) {
      const target = this.cljNamespaces.get(referred.source);
      const candidates = (target ? (this.fnsByFile.get(target) ?? []) : []).filter(
        (fn) => fn.kind !== 'module' && fn.name === call.calleeText,
      );
      if (candidates.length === 1) return candidates[0] ?? null;
    }
    const local = file.functions.filter((fn) => fn.kind !== 'module' && fn.name === call.calleeText);
    return local.length === 1 ? (local[0] ?? null) : null;
  }

  /**
   * A Jsonnet local can hold an imported object. Its explicit file and the
   * literal field name bind a call; lexical object evaluation is not claimed.
   */
  private jsonnetCall(call: CallRec): FuncRec | null {
    const file = this.files.get(call.file);
    if (!file) return null;
    if (!call.prop) {
      if (call.localTarget == null) return null;
      const local = this.fnsById.get(call.localTarget);
      return local?.file === call.file ? local : null;
    }
    if (call.importSource === undefined || call.importReceiver === undefined || call.root.includes('.')) return null;
    const imports = file.imports.filter((imp) => imp.kind === 'code' && imp.namespace === call.root
      && imp.namespaceRef === call.importReceiver && imp.source === call.importSource);
    if (imports.length !== 1) return null;
    const target = this.jsonnetModule(call.file, call.importSource);
    if (!target) return null;
    const candidates = (this.fnsByFile.get(target) ?? []).filter(
      (fn) => fn.kind === 'method' && fn.jsonnetField === true && fn.name === call.prop,
    );
    return candidates.length === 1 ? (candidates[0] ?? null) : null;
  }

  resolveCall(call: CallRec, caller: FuncRec): FuncRec | null {
    if (this.files.get(call.file)?.lang === 'jsonnet') return this.jsonnetCall(call);
    const file = call.file;
    const { root, prop, calleeText } = call;

    if (isLispPath(file)) {
      const bound = this.lispCall(call);
      if (bound) return bound;
    }

    if (file.endsWith('.rs')) {
      const bound = this.rustCall(call, caller);
      if (bound) return bound;
    }

    if (file.endsWith('.go')) {
      const bound = this.goCall(call, caller);
      if (bound) return bound;
    }
    if (file.endsWith('.rb')) {
      const bound = this.rubyCall(call, caller);
      if (bound) return bound;
    }
    if (file.endsWith('.php')) {
      const bound = this.phpCall(call, caller);
      if (bound) return bound;
    }
    if (isCFamilyPath(file)) {
      const bound = this.cFamilyCall(call, caller);
      if (bound) return bound;
    }
    if (file.endsWith('.cs')) {
      const bound = this.csCall(call, caller);
      if (bound) return bound;
    }
    if (file.endsWith('.swift')) {
      const bound = this.swiftCall(call, caller);
      if (bound) return bound;
    }
    if (file.endsWith('.lua')) {
      const bound = this.luaCall(call);
      if (bound) return bound;
    }
    if (file.endsWith('.clj') || file.endsWith('.cljs') || file.endsWith('.cljc')) {
      const bound = this.cljCall(call);
      if (bound) return bound;
    }

    if (file.endsWith('.jl') || file.endsWith('.ml')) {
      // A module-qualified call (`Web.run_job(x)`, `M.f x`) names a function the
      // repository declares under that qualified name; bind it when exactly one
      // function carries the name, before the generic member lookup reads the
      // module as an unknown object.
      const candidates = this.moduleQnames.get(call.calleeText) ?? [];
      if (candidates.length === 1) return candidates[0] ?? null;
    }

    if (prop) {
      if (root === 'this' || root === 'self') return this.methodOf(caller, prop);

      // `new Runner().perform(x)`: the receiver is an object of the class the
      // expression names, as `const r = new Runner(); r.perform(x)` would be.
      const built = /^new ([A-Za-z_$][\w$]*)\(…\)$/.exec(root);
      if (built) return this.methodOnClass(file, built[1] ?? '', prop);

      if (root.startsWith('this.') || root.startsWith('self.')) return null;

      // `Svc.Companion.hello()` is `Svc.hello()`: Kotlin resolves a companion
      // member through the class that holds it, and that class is the only name
      // the package index knows. The call is left as written in the record and
      // resolved here, so nothing has to know which classes have a companion.
      const companion = this.companionOwner(file, root);
      if (companion) {
        const viaCompanion = this.moduleForSpec(file, companion);
        if (viaCompanion) {
          const found = this.findMethod(viaCompanion, companion, prop);
          if (found) return found;
        }
      }

      const asModule = this.moduleForSpec(file, root);
      if (asModule) {
        const found = this.findTopLevel(asModule, prop) ?? this.findMethod(asModule, root, prop);
        if (found) return found;
      }

      const nsFile = this.namespaceFile(file, root);
      if (nsFile) {
        const found = this.findTopLevel(nsFile, prop) ?? this.findMethod(nsFile, root, prop);
        if (found) return found;
      }

      if (this.classesByFile.get(file)?.has(root)) {
        const found = this.findMethod(file, root, prop);
        if (found) return found;
      }

      // A `new X()` in this very function is the most specific hint, so it is
      // consulted before any import of the same name.
      const localCtor = this.ctorByVar.get(`${call.caller}::${root}`);
      if (localCtor) {
        const found = this.methodOnClass(file, localCtor, prop);
        if (found) return found;
      }

      const importedFile = this.importedFrom(file, root);
      if (importedFile) {
        const found = this.findTopLevel(importedFile, prop) ?? this.findMethod(importedFile, root, prop);
        if (found) return found;
      }

      // The file-wide fallback exists for an instance built outside the
      // function that uses it, and is only safe when `root` could not be a
      // parameter or an import in the caller — otherwise a same-named variable
      // in another scope would bind the wrong class.
      if (!localCtor && !caller.params.some((p) => p.name === root) && !this.importEntry(file, root)) {
        const fileCtor = this.ctorByVar.get(`${file}::${root}`);
        if (fileCtor) {
          const found = this.methodOnClass(file, fileCtor, prop);
          if (found) return found;
        }
      }
      return null;
    }

    if (calleeText === 'super' || calleeText === 'require' || /^new /.test(calleeText)) return null;

    // A local holding a function the repository wrote: `_debug = debug` and
    // `json_loads = lambda s: ...`. The call runs that function, so it is an
    // edge rather than a call through a value that could name anything.
    const alias = this.aliasFor(call);
    if (alias) return alias;
    const closure = this.closureFor(call);
    if (closure) return closure;

    const local = this.findTopLevel(file, calleeText);
    if (local) return local;

    if (caller.className) {
      const method = this.methodOf(caller, calleeText);
      if (method) return method;
    }

    const imported = this.importedName(file, calleeText);
    if (imported) {
      const found = this.findTopLevel(imported.file, imported.name);
      if (found) return found;
      const asMethod = this.findMethod(imported.file, '', imported.name);
      if (asMethod) return asMethod;
      return null;
    }

    // A parameter or a local holding a callable is a call through a value, not the
    // package-level function of the same name: `fun go(cmd: String, run: (String) -> String)`
    // calling `run(cmd)` calls the argument.
    if (caller.params.some((param) => param.name === calleeText)) return null;
    if (this.localNames.has(`${caller.id}::${calleeText}`) || this.localNames.has(`${file}::${calleeText}`)) return null;
    return this.packageFunction(file, calleeText);
  }

  /**
   * A Kotlin or Scala function declared outside any type.
   *
   * `fun run()` in any file of package `demo` is `demo.run`, and an import names
   * it as `demo.run` too, so the package plus the name is the whole identity.
   * Java has no equivalent and returns nothing here.
   *
   * Two shapes only: an import that names it explicitly, and a sibling in the
   * importer's own package when no import names it. A simple name that one file in
   * some other package happens to declare is not resolved — that would be the
   * guess this resolver is not allowed to make.
   *
   * An import that names the local name settles it. `import org.vendor.shellout`
   * means the call goes to the vendor's function, so the importer's own
   * `demo.shellout` is not a candidate however similar the name looks.
   */
  private packageFunction(file: string, name: string): FuncRec | null {
    const own = this.files.get(file);
    if (!own || (own.lang !== 'kt' && own.lang !== 'scala')) return null;
    const entry = (this.importsByFile.get(file) ?? []).find((imp) => imp.names.some((item) => item.local === name));
    if (entry) {
      const imported = entry.names.find((item) => item.local === name);
      if (!imported) return null;
      const files = this.jvmFunctions.get(`${entry.source}.${imported.imported}`) ?? [];
      return files.length === 1 ? this.findTopLevel(files[0] ?? '', name) : null;
    }
    if (!own.pkg) return null;
    const siblings = this.jvmFunctions.get(`${own.pkg}.${name}`) ?? [];
    return siblings.length === 1 ? this.findTopLevel(siblings[0] ?? '', name) : null;
  }

  /**
   * The class a `<Class>.Companion` receiver names, when the receiver is written
   * that way.
   *
   * A class that declares its own nested type named `Companion` is not rewritten:
   * `Outer.Companion.hello()` then names that type, and reading it as `Outer.hello`
   * would bind a method the call never reaches. The extractor records a companion
   * object's members under the class and records no type called `Companion`, so the
   * presence of that type is what tells the two apart.
   */
  private companionOwner(file: string, root: string): string | null {
    const own = this.files.get(file);
    if (!own || own.lang !== 'kt') return null;
    const match = /^([A-Za-z_][A-Za-z0-9_]*)\.Companion$/.exec(root);
    const className = match?.[1];
    if (!className) return null;
    const declaring = this.moduleForSpec(file, className);
    if (!declaring) return null;
    const nested = this.classesByFile.get(declaring)?.get('Companion');
    return nested?.outer === className ? null : className;
  }

  private findTopLevel(file: string, name: string): FuncRec | null {
    const fns = this.fnsByFile.get(file);
    if (!fns) return null;
    for (const fn of fns) {
      if (fn.qname === name || (fn.kind !== 'method' && fn.name === name)) return fn;
    }
    return null;
  }

  private findMethod(file: string, className: string, name: string): FuncRec | null {
    const fns = this.fnsByFile.get(file);
    if (!fns) return null;
    for (const fn of fns) {
      if (fn.kind !== 'method' || fn.name !== name) continue;
      if (
        !className ||
        fn.qname === `${className}.${name}` ||
        fn.qname === `${className}::${name}` ||
        fn.qname.endsWith(`.${className}.${name}`) ||
        fn.qname.endsWith(`::${className}::${name}`)
      ) return fn;
    }
    return null;
  }

  private methodOf(caller: FuncRec, name: string): FuncRec | null {
    if (!caller.className) return null;
    for (const base of this.classChain(caller.file, caller.className)) {
      const found = this.findMethod(caller.file, base, name);
      if (found) return found;
    }
    return null;
  }

  /**
   * A method on the class a variable was constructed from. An aliased import
   * (`import { Cache as ImportedCache }`) names the class by its local alias,
   * and that alias wins over any same-named class in this file.
   */
  private methodOnClass(file: string, ctor: string, method: string): FuncRec | null {
    const imported = this.importedName(file, ctor);
    const className = imported?.name ?? ctor;
    const order = imported ? [imported.file, file] : this.classFiles(file, className);
    for (const candidate of new Set(order)) {
      for (const base of this.classChain(candidate, className)) {
        const found = this.findMethod(candidate, base, method);
        if (found) return found;
      }
    }
    return null;
  }

  /** Where a class lives: this file, or the module it was imported from. */
  private classFiles(file: string, className: string): string[] {
    const files: string[] = [];
    if (this.classesByFile.get(file)?.has(className)) files.push(file);
    const imported = this.importedFrom(file, className);
    if (imported && this.classesByFile.get(imported)?.has(className)) files.push(imported);
    return files;
  }

  private classChain(file: string, className: string): string[] {
    const out: string[] = [];
    let current: string | undefined = className;
    const seen = new Set<string>();
    while (current && !seen.has(current)) {
      seen.add(current);
      out.push(current);
      const cls: ClassRec | undefined = this.classesByFile.get(file)?.get(current);
      const baseRaw: string | undefined = cls?.bases[0];
      current = baseRaw ? (baseRaw.split('.').pop() ?? undefined) : undefined;
    }
    return out;
  }

  private importEntry(file: string, local: string): { source: string; imported: string } | null {
    for (const imp of this.importsByFile.get(file) ?? []) {
      for (const name of imp.names) {
        if (name.local === local) return { source: imp.source, imported: name.imported };
      }
    }
    return null;
  }

  private importedFrom(file: string, local: string): string | null {
    const entry = this.importEntry(file, local);
    if (!entry) return null;
    // `from changedetectionio import processors` imports a *module*: the
    // attribute lives in `changedetectionio.processors`, not in the package
    // root, so try the joined path before the bare source.
    if (entry.imported !== 'default' && entry.imported !== '*') {
      const joined = entry.source ? `${entry.source}.${entry.imported}` : entry.imported;
      const sub = this.moduleForSpec(file, joined);
      if (sub) return sub;
    }
    return this.moduleForSpec(file, entry.source);
  }

  private importedName(file: string, local: string): { file: string; name: string } | null {
    const entry = this.importEntry(file, local);
    if (!entry) return null;
    const target = this.moduleForSpec(file, entry.source);
    if (!target) return null;
    return { file: target, name: entry.imported };
  }

  private namespaceFile(file: string, root: string): string | null {
    for (const imp of this.importsByFile.get(file) ?? []) {
      if (imp.namespace && imp.namespace === root) {
        const resolved = this.moduleForSpec(file, imp.source);
        if (resolved) return resolved;
      }
      if (imp.source === root || imp.source.endsWith(`/${root}`)) {
        const resolved = this.moduleForSpec(file, imp.source);
        if (resolved) return resolved;
      }
    }
    return null;
  }

  /**
   * Every file this file actually depends on: the import source plus any
   * submodule reached through `from pkg import mod`. The indexer uses this to
   * decide which files to re-derive, so it must match what resolution binds.
   */
  resolvedImportTargets(file: string): string[] {
    if (file.endsWith('.cs')) return this.csImportTargets(file);
    const out = new Set<string>();
    for (const imp of this.importsByFile.get(file) ?? []) {
      // A Jsonnet text read is not a code dependency even when its filename has
      // a source extension. Only evaluated code participates in re-resolution.
      if ((file.endsWith('.jsonnet') || file.endsWith('.libsonnet')) && imp.kind !== 'code') continue;
      const base = this.moduleForSpec(file, imp.source);
      if (base) out.add(base);
      for (const name of imp.names) {
        if (name.imported === 'default' || name.imported === '*') continue;
        const joined = imp.source ? `${imp.source}.${name.imported}` : name.imported;
        const sub = this.moduleForSpec(file, joined);
        if (sub) out.add(sub);
      }
    }
    return [...out];
  }

  moduleForSpec(importer: string, spec: string): string | null {
    if (!spec) return null;
    if (importer.endsWith('.py')) return this.pyModule(importer, spec);
    // One package model, four extensions: Java, Kotlin, a Kotlin script and
    // Scala all name a type as `<package>.<Type>`.
    if (JV_EXTENSIONS.test(importer)) return this.javaModule(importer, spec);
    if (importer.endsWith('.rb')) return this.rubyModule(importer, spec);
    if (importer.endsWith('.php')) return this.phpModule(importer, spec);
    if (importer.endsWith('.lua')) return this.luaModule(importer, spec);
    if (importer.endsWith('.jsonnet') || importer.endsWith('.libsonnet')) return this.jsonnetModule(importer, spec);
    if (isCFamilyPath(importer)) return this.cModule(importer, spec);
    // C# has no file-level import: a `using` names a namespace, and a type is
    // found through the class index rather than through a path.
    if (importer.endsWith('.cs')) return null;
    return this.tsModule(importer, spec);
  }

  /**
   * Lua's `require("a.b")` names a module by dotted path, not a file: the file
   * is `a/b.lua` or `a/b/init.lua`, relative to the importer or the repository
   * root. A spec the repository does not define stays unresolved.
   */
  private luaModule(importer: string, spec: string): string | null {
    const base = spec.replace(/^\.\//, '').replace(/\.lua$/, '').replace(/\./g, '/');
    const dir = path.posix.dirname(importer);
    for (const root of [dir === '.' ? '' : dir, '']) {
      for (const candidate of [`${base}.lua`, `${base}/init.lua`]) {
        const rel = root ? `${root}/${candidate}` : candidate;
        if (this.files.has(rel)) return rel;
      }
    }
    return null;
  }

  /**
   * `import demo.Helper;` names the package path, not a file.
   *
   * The JVM import is a dotted package plus a member, and the file is whatever
   * declares it. A nested type (`demo.Helper.Inner`) lives in its outer class's
   * file, so the trailing segment is dropped until a file matches. Kotlin and
   * Scala resolve through here too, because their declaration model is the same
   * one. Without this every cross-file Java call is unresolved, the callee
   * loses its incoming edge, and the tracer denies reachability for a sink the
   * caller plainly calls.
   */
  private javaModule(importer: string, spec: string): string | null {
    const segments = spec.split('.').filter((part) => part !== '' && part !== '*');
    if (segments.length === 0) return null;
    const simple = segments[segments.length - 1] ?? '';
    // An explicit import outranks a same-package guess: `import demo.helpers.Helper`
    // and a `demo.Helper` beside the importer are different classes, and the
    // import is the one the code says it means.
    const imported = (this.importsByFile.get(importer) ?? []).find(
      (imp) => imp.names.some((name) => name.local === simple || name.imported === simple),
    );
    if (imported) {
      const qualified = `${imported.source}.${simple}`.replace(/^\.+/, '');
      for (let end = qualified.split('.').length; end >= 2; end--) {
        const hit = this.javaTypes.get(qualified.split('.').slice(0, end).join('.'));
        if (hit) return hit;
      }
      // An import this repository does not define stays unresolved: inventing
      // an edge into a file with a similar name would make an external call
      // look like a path we walked.
      return null;
    }
    // A type's identity in Java is its package plus its name, so the file is
    // found by what the code declares, never by where a file happens to sit or
    // by a bare simple name. Trailing segments are dropped so a nested type
    // resolves to the file of the class that holds it.
    for (let end = segments.length; end >= 2; end--) {
      const hit = this.javaTypes.get(segments.slice(0, end).join('.'));
      if (hit) return hit;
    }
    // `Helper.run(cmd)` with no import: a same-package type needs none, so the
    // importer's own package supplies the rest of the name.
    if (segments.length === 1) {
      const own = this.files.get(importer)?.pkg;
      if (own) return this.javaTypes.get(`${own}.${segments[0]}`) ?? null;
    }
    // An import this repository does not define stays unresolved: inventing an
    // edge into a repo file with a similar name would make an external call
    // look like a path we walked.
    return null;
  }

  /**
   * Go binds by package, not by import statement.
   *
   * Three shapes, in the order Go's own compiler resolves them: a name defined
   * in this file, a name defined anywhere in this file's package (the same
   * directory, same `package` clause), and a name reached through an imported
   * package's path. A receiver's method is the fourth: Go has no `this`, so
   * `s.handle()` is recognised by the receiver variable the extractor recorded.
   */
  private goCall(call: CallRec, caller: FuncRec): FuncRec | null {
    const file = call.file;
    const { root, prop, calleeText } = call;
    // A parameter or a local holding a function is not a package function.
    if (!prop && caller.params.some((param) => param.name === calleeText)) return null;

    if (!prop) {
      const local = this.findTopLevel(file, calleeText);
      if (local) return local;
      for (const sibling of this.goSiblingFiles(file)) {
        const found = this.findTopLevel(sibling, calleeText);
        if (found) return found;
      }
      return null;
    }

    if (caller.receiver && root === caller.receiver && caller.className) {
      for (const base of this.classChain(file, caller.className)) {
        const found = this.findMethod(file, base, prop);
        if (found) return found;
      }
    }

    // A method on a value whose struct type the file declared: `s := &Server{}`
    // then `s.handle()`. The generic path already tries this, but Go's types are
    // declared in the package rather than imported by name, so the lookup spans
    // the package's files too.
    const ctor = this.ctorByVar.get(`${call.caller}::${root}`) ?? this.ctorByVar.get(`${file}::${root}`);
    if (ctor) {
      for (const candidate of this.goTypeFiles(file, ctor)) {
        for (const base of this.classChain(candidate, ctor)) {
          const found = this.findMethod(candidate, base, prop);
          if (found) return found;
        }
      }
    }

    // `pkg.Func`: the import path names a directory in this repository, and any
    // file in that directory may hold the function.
    for (const imp of this.importsByFile.get(file) ?? []) {
      const alias = imp.namespace ?? imp.source.split('/').pop() ?? '';
      if (alias !== root && imp.source !== root) continue;
      const { files, guessed } = this.goImportFiles(imp.source);
      for (const candidate of files) {
        const found = this.findTopLevel(candidate, prop);
        if (found) {
          if (guessed) this.guessedCallIds.add(call.id);
          return found;
        }
      }
    }
    return null;
  }

  /** The files compiled with this one: same directory, same package clause. */
  private goSiblingFiles(file: string): string[] {
    const dir = path.posix.dirname(file);
    return (this.goDirFiles.get(dir) ?? []).filter((candidate) => candidate !== file);
  }

  /**
   * The files an import path names.
   *
   * A module path maps directly onto a directory (`example.com/app/pkg/util` is
   * `pkg/util` under the module root). With a `go.mod` present, an import outside
   * the module is external and yields nothing — the tail of its path is not
   * evidence that it is a directory here, and matching it invented a local edge
   * from `github.com/acme/util` to `util/` in a repository that has both. Without
   * a `go.mod` the module root is unknown, so the tail segments are matched
   * longest first and the result is reported as a guess.
   */
  private goImportFiles(spec: string): { files: string[]; guessed: boolean } {
    if (this.goModulePath) {
      const relative = spec === this.goModulePath
        ? '.'
        : spec.startsWith(`${this.goModulePath}/`)
          ? spec.slice(this.goModulePath.length + 1)
          : null;
      if (relative === null) return { files: [], guessed: false };
      return { files: this.goDirFiles.get(relative === '.' ? '.' : relative.replace(/\/$/, '')) ?? [], guessed: false };
    }
    const segments = spec.split('/').filter((part) => part !== '');
    for (let k = segments.length; k >= 1; k--) {
      const hit = this.goDirFiles.get(segments.slice(-k).join('/'));
      if (hit) return { files: hit, guessed: true };
    }
    return { files: [], guessed: false };
  }

  /** Files in this package that declare the type a variable was built from. */
  private goTypeFiles(file: string, type: string): string[] {
    const candidates = [file, ...this.goSiblingFiles(file)];
    return candidates.filter((candidate) => this.classesByFile.get(candidate)?.has(type));
  }

  /**
   * Ruby and PHP class lookup across the repository.
   *
   * `Foo.bar()` in Ruby names the constant `Foo`, which `require_relative` may
   * or may not mention; `Runner::make()` in PHP names a class the file either
   * imported with `use` or shares a namespace with. Both are looked up against
   * the classes the repository declares, and a name two files declare is left
   * unresolved rather than guessed: an invented edge for a class that is not
   * the one the code means would make a finding look reachable on a path nobody
   * wrote.
   */
  private classFile(file: string, name: string): string | null {
    if (file.endsWith('.cs')) return this.csClassFile(file, name);
    const simple = name.replace(/^\\/, '').replace(/^::/, '').split(/::|\\/).pop() ?? name;
    return (
      this.exactlyDeclared(name) ??
      this.declaredInOwnNamespace(file, name) ??
      this.declaredByUseAlias(file, name) ??
      // Ruby's constants are global and PHP's are not, so the bare-name
      // fallback is Ruby's alone: in PHP, `Runner::run()` in namespace
      // `App\Http` does not call `App\Service\Runner::run()`, and binding it
      // would claim a path the language would refuse to run.
      (file.endsWith('.rb') ? this.onlyDeclaredName(simple) : null)
    );
  }

  /** The single file that declares exactly this name, or null when none or several do. */
  private exactlyDeclared(name: string): string | null {
    const clean = name.replace(/^\\/, '').replace(/^::/, '');
    const declared = this.classesByQualified.get(clean);
    return declared?.length === 1 ? (declared[0] ?? null) : null;
  }

  /** A bare `Runner` means `App\Services\Runner` when this file is in `App\Services`. */
  private declaredInOwnNamespace(file: string, name: string): string | null {
    const clean = name.replace(/^\\/, '').replace(/^::/, '');
    if (clean.includes('\\') || clean.includes('::')) return null;
    const own = this.files.get(file)?.pkg;
    return own ? this.exactlyDeclared(`${own}\\${clean}`) : null;
  }

  /** A `use` alias names the class by its local spelling. */
  private declaredByUseAlias(file: string, name: string): string | null {
    const clean = name.replace(/^\\/, '').replace(/^::/, '');
    if (clean.includes('\\') || clean.includes('::')) return null;
    for (const imp of this.importsByFile.get(file) ?? []) {
      for (const entry of imp.names) {
        if (entry.local !== clean) continue;
        const hit = this.exactlyDeclared(imp.source ? `${imp.source}\\${entry.imported}` : entry.imported);
        if (hit) return hit;
      }
    }
    return null;
  }

  /** True when any file declares this name, however many there are. */
  private declaresAnywhere(file: string, name: string): boolean {
    if (this.classFile(file, name) !== null) return true;
    const clean = name.replace(/^\\/, '').replace(/^::/, '');
    const matches = this.classesByQualified.get(clean) ?? [];
    if (matches.length > 0) return true;
    const own = this.files.get(file)?.pkg;
    if (own && (this.classesByQualified.get(`${own}\\${clean}`) ?? []).length > 0) return true;
    const simple = clean.split(/::|\\/).pop() ?? clean;
    return (this.classesByName.get(simple) ?? []).length > 0;
  }

  /** The one file declaring this simple name, across every namespace. */
  private onlyDeclaredName(simple: string): string | null {
    const candidates = this.classesByName.get(simple) ?? [];
    return candidates.length === 1 ? (candidates[0] ?? null) : null;
  }

  /** A class's base chain, followed through the repository's own declarations. */
  private classChainAcross(file: string, className: string): Array<{ file: string; name: string }> {
    const out: Array<{ file: string; name: string }> = [];
    const seen = new Set<string>();
    let current: { file: string; name: string } | null = { file, name: className };
    while (current && !seen.has(`${current.file}#${current.name}`)) {
      seen.add(`${current.file}#${current.name}`);
      out.push(current);
      const cls: ClassRec | undefined = this.classesByFile.get(current.file)?.get(current.name);
      const baseRaw: string | undefined = cls?.bases[0];
      if (!baseRaw) break;
      const baseName: string = baseRaw.split(/::|\\/).pop() ?? baseRaw;
      const baseFile = this.classFile(current.file, baseRaw);
      const next: { file: string; name: string } | null = baseFile ? { file: baseFile, name: baseName } : null;
      current = next;
    }
    return out;
  }

  private methodAcross(file: string, className: string, method: string): FuncRec | null {
    // The call may sit in a file that declares nothing: `Service.new` is written
    // in a controller and `Service` lives in `lib/`. Start the chain where the
    // class is declared, or the walk stops before it begins.
    const home = this.classesByFile.get(file)?.has(className) ? file : (this.classFile(file, className) ?? file);
    for (const entry of this.classChainAcross(home, className)) {
      const found = this.findMethod(entry.file, entry.name, method);
      if (found) return found;
    }
    return null;
  }

  /**
   * Ruby's three call shapes: a bare name (this file, a required file, or a
   * method of the class the call sits in), `self.name`, and `Constant.name`.
   */
  private rubyCall(call: CallRec, caller: FuncRec): FuncRec | null {
    const { root, prop, calleeText, file } = call;
    if (!prop) {
      const local = this.findTopLevel(file, calleeText);
      if (local) return local;
      if (caller.className) {
        const method = this.methodAcross(file, caller.className, calleeText);
        if (method) return method;
      }
      for (const imp of this.importsByFile.get(file) ?? []) {
        const target = this.rubyModule(file, imp.source);
        if (!target) continue;
        const found = this.findTopLevel(target, calleeText);
        if (found) return found;
      }
      return null;
    }
    if (root === 'self') {
      return caller.className ? this.methodAcross(file, caller.className, prop) : null;
    }
    // `Foo.new` builds an instance; the constructor is Ruby's own.
    if (prop === 'new') return null;
    // `@client.run` and `client.run` are calls through a value the graph would
    // have to type; only a value built from `X.new` is typed here.
    if (root.startsWith('@') || root.startsWith('$')) return null;
    const ctor = this.ctorByVar.get(`${call.caller}::${root}`) ?? this.ctorByVar.get(`${file}::${root}`);
    if (ctor) {
      const found = this.methodAcross(file, ctor, prop);
      if (found) return found;
    }
    if (/^[A-Z]/.test(root)) {
      const classFile = this.classFile(file, root);
      if (classFile) {
        const found = this.methodAcross(classFile, root.split('::').pop() ?? root, prop);
        if (found) return found;
      }
    }
    return null;
  }

  /** The declared class of a PHP property, walking the class's base chain. */
  private phpFieldType(file: string, className: string, name: string): string | null {
    for (const entry of this.classChainAcross(file, className)) {
      const type = this.phpFieldTypes.get(`${entry.file}#${entry.name}::${name}`);
      if (type) return type;
    }
    return null;
  }

  /**
   * The class a `$this->a->b` chain ends on, read from declared types only:
   * a property's `@var` or type hint, or a method's return type.
   */
  private phpChainType(
    file: string,
    caller: FuncRec,
    root: string,
  ): { type: string; file: string; external: boolean } | null {
    const segments = root.split('->');
    if (segments[0] !== 'this' || !caller.className) return null;
    let currentFile = file;
    let currentClass = caller.className;
    let external = false;
    for (const segment of segments.slice(1)) {
      // Once a link is a type the repository does not declare, every later
      // link is library code: the graph cannot read the external class's
      // methods, and a repo class that happens to share its short name is not
      // the type the chain is on.
      if (external) return { type: currentClass, file: currentFile, external: true };
      if (!/^[A-Za-z_]\w*$/.test(segment)) return null;
      const fieldType = this.phpFieldType(currentFile, currentClass, segment);
      if (fieldType) {
        currentClass = fieldType;
        const declared = this.classFile(currentFile, fieldType);
        external = declared === null;
        currentFile = declared ?? currentFile;
        continue;
      }
      const method = this.methodAcross(currentFile, currentClass, segment);
      if (method?.returnType) {
        currentClass = method.returnType;
        const declared = this.classFile(currentFile, method.returnType);
        external = declared === null;
        currentFile = declared ?? currentFile;
        continue;
      }
      return null;
    }
    return { type: currentClass, file: currentFile, external };
  }

  /**
   * A method the declared type does not declare itself, but classes
   * implementing or extending it do: `$this->io->writeProgramStatus()` on an
   * `IOInterface` field is `ConsoleIO::writeProgramStatus`. One implementation
   * is one target; two implementations are two targets, and the call gets an
   * edge to each because control can reach each of them.
   */
  private phpInterfaceMethods(file: string, type: string, method: string): FuncRec[] {
    const home = this.classesByFile.get(file)?.has(type) ? file : this.classFile(file, type);
    if (!home) return [];
    const found: FuncRec[] = [];
    const seen = new Set<string>();
    const queue = [type];
    while (queue.length > 0) {
      const base = queue.shift() as string;
      for (const impl of this.classesByBase.get(base) ?? []) {
        const key = `${impl.file}#${impl.name}`;
        if (seen.has(key)) continue;
        seen.add(key);
        queue.push(impl.name);
        const hit = this.methodAcross(impl.file, impl.name, method);
        if (hit && !found.some((fn) => fn.id === hit.id)) found.push(hit);
      }
    }
    return found;
  }

  /** PHP's call shapes: a function, a method on `$this`, and a static call. */
  private phpCall(call: CallRec, caller: FuncRec): FuncRec | null {
    const { root, prop, calleeText, file } = call;
    if (calleeText.startsWith('new ')) {
      const name = calleeText.slice(4).trim();
      const classFile = this.classFile(file, name);
      if (!classFile) return null;
      return this.methodAcross(classFile, name.split('\\').pop() ?? name, '__construct');
    }
    if (!prop) {
      const local = this.findTopLevel(file, calleeText);
      if (local) return local;
      for (const imp of this.importsByFile.get(file) ?? []) {
        const target = this.phpModule(file, imp.source);
        if (!target) continue;
        const found = this.findTopLevel(target, calleeText);
        if (found) return found;
      }
      return null;
    }
    if (root === 'this') {
      return caller.className ? this.methodAcross(file, caller.className, prop) : null;
    }
    if (root === 'self' || root === 'static' || root === 'parent') {
      return caller.className ? this.methodAcross(file, caller.className, prop) : null;
    }
    // A chain through a property is a value the graph can type only when this
    // file assigned a `new X()` into it. Guessing the class from the field's
    // name would be an invented edge, and the extractor marks the call as a
    // call through a value when no such assignment exists.
    if (root.includes('->')) {
      const owner = caller.className ? `${file}#${caller.className}` : file;
      const ctor = this.ctorByVar.get(`${owner}::${root}`) ?? this.ctorByVar.get(`${file}::${root}`);
      if (ctor) {
        const classFile = this.classFile(file, ctor);
        const found = classFile ? this.methodAcross(classFile, ctor.split('\\').pop() ?? ctor, prop) : null;
        if (found) return found;
      }
      // A property or method the class declares a type for: `$this->io->write()`
      // with `@var IOInterface $io`, `$this->config->getSource()->getName()`
      // with `getSource(): ConfigSourceInterface`. The chain is followed one
      // declared type at a time; a link with no declared type stops it.
      const typed = this.phpChainType(file, caller, root);
      if (!typed) return null;
      const direct = this.methodAcross(typed.file, typed.type, prop);
      if (direct) return direct;
      const implementers = this.phpInterfaceMethods(typed.file, typed.type, prop);
      if (implementers.length === 0) return null;
      if (implementers.length > 1) this.extraBindings.set(call.id, implementers);
      return implementers[0] ?? null;
    }
    if (root.startsWith('$')) {
      const ctor = this.ctorByVar.get(`${call.caller}::${root}`) ?? this.ctorByVar.get(`${file}::${root}`);
      return ctor ? this.methodAcross(file, ctor, prop) : null;
    }
    const classFile = this.classFile(file, root);
    if (!classFile) return null;
    const simple = root.split('\\').pop() ?? root;
    return this.methodAcross(classFile, simple, prop);
  }

  /**
   * C and C++ bind by the language's own scoping rules, not by a name guess.
   *
   * Four shapes, in the order the compiler resolves them:
   *
   * 1. A name this file defines, whether or not it is `static`.
   * 2. A function pointer the file assigned: `runner = install; runner(ref)`
   *    and `ops->read = my_read; ops->read(fd)`. The assignment names the
   *    function, so the call site does reach it. Where no assignment is visible
   *    the extractor recorded the call as a call through a value.
   * 3. One global namespace. A free function is visible to every translation
   *    unit the linker joins, so a call binds to the single definition in the
   *    repository with that name — provided that definition has external
   *    linkage, because a `static` one belongs to its own file alone.
   * 4. A method through its receiver's declared type, or through the class it
   *    is written on: `parser->run()` with `parser` declared `Parser*`, and
   *    `Parser::build()`.
   */
  /** True when the receiver of a Swift call names a type this repository declares. */
  private swiftReceiverIsRepoType(call: CallRec, caller: FuncRec): boolean {
    const root = call.root;
    if (!root) return false;
    const head = root.split('.')[0] ?? root;
    if (head === 'self' || head === 'this') return caller.className !== undefined;
    const ctor = this.ctorByVar.get(`${caller.id}::${root}`) ?? this.ctorByVar.get(`${call.file}::${root}`);
    if (ctor && (this.classesByName.get(ctor) ?? []).length > 0) return true;
    return (this.classesByName.get(head) ?? []).length > 0;
  }

  /**
   * The method of a type the repository declares, wherever the type lives.
   *
   * A Swift type is visible to every file of its module, so the class index,
   * not the importing file, is where a method is found. The type has to be
   * declared in exactly one file: a second declaration means a second target,
   * and this graph cannot tell which one a receiver belongs to.
   */
  private methodOfType(className: string, method: string): FuncRec | null {
    const files = this.classesByName.get(className) ?? [];
    // No module can declare a type name twice, so two files declaring the same
    // name are two targets: `Store` in one app target is not `Store` in the
    // next one. Which target a receiver belongs to is not in the source this
    // graph reads, and binding to whichever file declares the method invents
    // the edge. Two declarations is therefore no answer, whatever the layout.
    if (files.length !== 1) return null;
    const found: FuncRec[] = [];
    for (const candidate of files) {
      for (const base of this.classChain(candidate, className)) {
        const hit = this.findMethod(candidate, base, method);
        if (hit) found.push(hit);
      }
    }
    const unique = [...new Map(found.map((fn) => [fn.id, fn])).values()];
    return unique.length === 1 ? (unique[0] ?? null) : null;
  }

  /**
   * A Swift call.
   *
   * Swift's module is the unit of visibility, not the file: `configure(app)` in
   * one file is the `func configure` in another, and neither names the other.
   * The binding therefore reads, in order, this file's top-level functions, the
   * methods of the type the caller belongs to, and the type a receiver was
   * declared with. A name the repository declares exactly once binds through
   * the resolver's own name-uniqueness path, which marks the edge `inferred` —
   * a caller can then tell a walked edge from a matched name.
   */
  private swiftCall(call: CallRec, caller: FuncRec): FuncRec | null {
    const file = call.file;
    const { root, prop } = call;
    if (prop) {
      if (root === 'self' || root === 'this') return this.methodOf(caller, prop);
      if (root.startsWith('self.') || root.startsWith('this.')) return null;
      const ctor = this.ctorByVar.get(`${caller.id}::${root}`) ?? this.ctorByVar.get(`${file}::${root}`);
      if (ctor) {
        const found = this.methodOnClass(file, ctor, prop) ?? this.methodOfType(ctor, prop);
        if (found) return found;
      }
      // `Type.method(...)` names a type, and so does the head of a chain:
      // `Settings.shared.load()` is a call on the type the chain starts from.
      // Swift's types are declared in the files of the same module with no
      // import between them, so the class index is the lookup.
      const typeRoot = root.split('.')[0] ?? root;
      if (/^[A-Z]/.test(typeRoot)) return this.methodOfType(typeRoot, prop);
      return null;
    }
    // A bare name is left to the generic path: this file's top-level function
    // first, then the one definition the module holds. The second is an
    // inference rather than a walked edge, because nothing in either file names
    // the other, and the path says so.
    return null;
  }

  private cFamilyCall(call: CallRec, caller: FuncRec): FuncRec | null {
    const { root, prop, calleeText, file } = call;

    const alias = this.aliasFor(call);
    if (alias) return alias;

    if (!prop) {
      const local = this.findTopLevel(file, calleeText);
      if (local) return local;
      // A template call is written `f<int>(x)`; the definition is `f`.
      const bare = calleeText.replace(/<.*$/, '');
      if (bare !== calleeText) {
        const templated = this.findTopLevel(file, bare);
        if (templated) return templated;
      }
      return this.uniqueExternal(file, bare);
    }

    if (root === 'this') {
      const owner = this.ownerClassOf(caller);
      const method = owner ? this.cppMethodOn(file, owner, prop) : null;
      if (method) return method;
    }
    const ctor = this.ctorByVar.get(`${call.caller}::${root}`) ?? this.ctorByVar.get(`${file}::${root}`);
    if (ctor) {
      const method = this.cppMethodOn(file, ctor, prop);
      if (method) return method;
      // A type written without its namespace is resolved in the enclosing one
      // first, which is C++'s own order. It only runs when the simple name was
      // ambiguous, so it never overrides an answer that was already exact.
      const scope = this.enclosingNamespace(caller);
      if (!ctor.includes('::') && scope) {
        const scoped = this.cppMethodOn(file, `${scope}::${ctor}`, prop);
        if (scoped) return scoped;
      }
    }
    // A member object: `parser.parse(input)` inside a method of the class that
    // declares `parser`, whose declaration no function body contains. The
    // declaration is keyed by the file that holds the class, which is often not
    // the file the method body is written in.
    const owner = this.ownerClassOf(caller);
    if (owner) {
      const simpleOwner = owner.split('::').pop() ?? owner;
      for (const home of new Set([file, ...(this.classesByName.get(simpleOwner) ?? [])])) {
        const member = this.ctorByVar.get(`${home}#${simpleOwner}::${root}`);
        if (!member) continue;
        const method = this.cppMethodOn(file, member, prop);
        if (method) return method;
      }
    }
    // `Parser::build()` and `app::helper()`: the qualifier names a class or a
    // namespace, and the repository declares which.
    const namespaceCall = this.cppQualifiedCall(file, root, prop);
    if (namespaceCall) return namespaceCall;
    return null;
  }

  /** The namespace a function is written in, which is the scope its type names resolve in. */
  private enclosingNamespace(fn: FuncRec): string | null {
    const segments = fn.qname.split('::');
    if (segments.length < 2) return null;
    const tail = segments[segments.length - 1] ?? '';
    if (tail.includes('.')) return segments.length > 1 ? (segments.slice(0, -1).join('::') || null) : null;
    return segments.slice(0, -1).join('::') || null;
  }

  /**
   * The class a method belongs to, from its own qualified name.
   *
   * `Class.method` is a body written inside its class; `ns::Class::method` is
   * one written outside it, in a file that may not declare the class at all.
   * Both name the class in the last segment before the method.
   */
  private ownerClassOf(fn: FuncRec): string | null {
    if (fn.className) return fn.className;
    const segments = fn.qname.split('::');
    const tail = segments.pop() ?? fn.qname;
    const dotted = tail.split('.');
    // `Class.method` is a body written inside its class; `ns::Class::method` is
    // one written outside it. Both name the class, and the namespace with it,
    // because the qualified name is what decides between two classes.
    if (dotted.length > 1) return [...segments, dotted[0] ?? ''].filter(Boolean).join('::');
    return segments.length > 0 ? segments.join('::') : null;
  }

  /**
   * The function a variable or a field was assigned, when the assignment is in
   * the file. Two candidates for one name is not a binding: a function pointer
   * assigned in two places holds one of them at run time, and the graph cannot
   * say which.
   */
  private aliasFor(call: CallRec): FuncRec | null {
    const target = call.prop ? `${call.root}.${call.prop}` : call.calleeText;
    const name =
      this.aliases.get(`${call.caller}::${target}`) ?? this.aliases.get(`${call.file}::${target}`);
    if (!name) return null;
    const candidates = (this.nameIndex.get(name) ?? []).filter((fn) => fn.kind !== 'module');
    if (candidates.length !== 1) return null;
    return candidates[0] ?? null;
  }

  /** The function literal a local was assigned, when it was assigned one. */
  private closureFor(call: CallRec): FuncRec | null {
    const target = call.prop ? `${call.root}.${call.prop}` : call.calleeText;
    const id =
      this.closureByTarget.get(`${call.caller}::${target}`) ?? this.closureByTarget.get(`${call.file}::${target}`);
    return id ? (this.fnsById.get(id) ?? null) : null;
  }

  /**
   * C's global namespace, for one definition.
   *
   * The binding is positive evidence: the name exists once in this repository
   * with external linkage, so every translation unit sees the same function. A
   * name defined twice stays unresolved — the linker would refuse it — and a
   * `static` definition is another file's private function, not this call's.
   *
   * The exception is the one C is built on: a `static inline` helper in a header
   * the file includes is in the same translation unit after preprocessing, so it
   * is in scope. Without this, every sink behind the standard C idiom for a
   * shared helper was unanswerable.
   */
  private uniqueExternal(file: string, name: string): FuncRec | null {
    const included = this.includeClosure(file);
    const candidates = (this.nameIndex.get(name) ?? []).filter(
      (fn) =>
        fn.kind !== 'module' &&
        isCFamilyPath(fn.file) &&
        (fn.file === file || fn.exported || included.has(fn.file)),
    );
    return candidates.length === 1 ? (candidates[0] ?? null) : null;
  }

  private readonly includeCache = new Map<string, Set<string>>();

  /**
   * The files this one includes, transitively.
   *
   * An include is a textual insertion, so a name it defines is a name this file
   * has. The walk is bounded: an include cycle is legal in C and a loop here
   * would not terminate.
   */
  private includeClosure(file: string): Set<string> {
    const cached = this.includeCache.get(file);
    if (cached) return cached;
    const seen = new Set<string>([file]);
    let frontier = [file];
    for (let level = 0; level < 4 && frontier.length > 0; level++) {
      const next: string[] = [];
      for (const current of frontier) {
        for (const imp of this.importsByFile.get(current) ?? []) {
          const target = this.cModule(current, imp.source);
          if (!target || seen.has(target)) continue;
          seen.add(target);
          next.push(target);
        }
      }
      frontier = next;
    }
    this.includeCache.set(file, seen);
    return seen;
  }

  /**
   * A method whose class this repository declares, wherever the body sits.
   *
   * A C++ method is written `Class::method` out of class and `Class.method`
   * inside it, and the two are the same function. Two classes may carry the same
   * simple name — `Http::Client` and `Grpc::Client` both have `send` — so the
   * choice is made by the qualified name and never by which file came first. A
   * name two classes claim stays unresolved: the resolver may fail to resolve,
   * it may not guess, and a guessed edge here reported a sink in a function
   * nothing calls as proven while dismissing the one that is called.
   */
  private cppMethodOn(file: string, className: string, method: string): FuncRec | null {
    const qualified = className.replace(/::/g, '.');
    const simple = qualified.split('.').pop() ?? qualified;
    const full = (fn: FuncRec): string => fn.qname.replace(/::/g, '.');
    const all = (this.nameIndex.get(method) ?? []).filter(
      (fn) => fn.kind !== 'module' && isCFamilyPath(fn.file) && fn.name === method,
    );
    if (qualified.includes('.')) {
      const exact = all.filter((fn) => full(fn) === `${qualified}.${method}`);
      return exact.length === 1 ? (exact[0] ?? null) : null;
    }
    const byName = all.filter((fn) => full(fn) === `${simple}.${method}` || full(fn).endsWith(`.${simple}.${method}`));
    if (byName.length === 1) return byName[0] ?? null;
    // `Derived` declares no `run` and its base does, so the chain is searched
    // across every method of that name rather than only the ones that already
    // matched the receiver's class.
    for (const base of this.classChain(file, simple)) {
      const inherited = all.filter(
        (fn) => full(fn) === `${base}.${method}` || full(fn).endsWith(`.${base}.${method}`),
      );
      if (inherited.length === 1) return inherited[0] ?? null;
    }
    return null;
  }

  /** `Parser::build()` and `app::helper()`, by the qualified name they spell. */
  private cppQualifiedCall(file: string, qualifier: string, name: string): FuncRec | null {
    // `a::P::run` names one function, and the qualified name is that name.
    const exact = (this.cppQnames.get(`${qualifier}::${name}`) ?? []).filter((fn) => fn.kind !== 'module');
    if (exact.length === 1) return exact[0] ?? null;
    const viaClass = this.cppMethodOn(file, qualifier, name);
    if (viaClass) return viaClass;
    return null;
  }

  /**
   * `#include "x.h"` is a path beside the including file; `#include <x.h>` is a
   * system header and is not in this repository unless a file of that name is.
   *
   * A header is often the interface and the source beside it is the definition,
   * so a name the header does not hold is looked for in the file sharing its
   * stem.
   */
  private cModule(importer: string, spec: string): string | null {
    const clean = spec.replace(/^["'<]|["'>]$/g, '');
    if (!clean) return null;
    if (clean.startsWith('./') || clean.startsWith('../')) {
      const base = norm(path.posix.join(path.posix.dirname(importer), clean));
      if (this.fileSet.has(base)) return base;
    }
    const beside = norm(path.posix.join(path.posix.dirname(importer), clean));
    if (this.fileSet.has(beside)) return beside;
    if (this.fileSet.has(clean)) return clean;
    const stem = clean.replace(/\.(h|hh|hpp|hxx|c|cc|cpp|cxx)$/, '');
    const source = [...CFAMILY_EXTS].map((ext) => `${stem}${ext}`).find((candidate) => this.fileSet.has(candidate));
    if (source) return source;
    return this.suffix.get(clean) ?? this.suffix.get(stem) ?? null;
  }

  /**
   * `require_relative 'orders'` looks beside the file; `require 'app/orders'`
   * looks along the load path, which in a repository is the tree itself.
   */
  private rubyModule(importer: string, spec: string): string | null {
    const clean = spec.replace(/\.rb$/, '');
    if (clean.startsWith('./') || clean.startsWith('../')) {
      const base = norm(path.posix.join(path.posix.dirname(importer), clean));
      return this.fileSet.has(`${base}.rb`) ? `${base}.rb` : null;
    }
    if (this.fileSet.has(`${clean}.rb`)) return `${clean}.rb`;
    return this.suffix.get(`${clean}.rb`) ?? this.suffix.get(clean.replace(/\//g, '/')) ?? null;
  }

  /**
   * C#'s call shapes: a method on `this`/`base`, a method on a field whose
   * declared type the file writes down, a method on a local built from
   * `new X()`, a static call on a type name, and a constructor.
   *
   * The field case is the one C# needs and no other language here does. A
   * service is written `private readonly IOrderService _svc;` and never
   * constructed in the file, so the call `_svc.Handle(x)` has no local evidence
   * at all beyond the field's type. When that type is an interface, the class
   * that serves it is the dependency-injection registration or the one class in
   * the repository that implements it; two implementations and no registration
   * leaves the call unbound, and the tracer answers `unknown`.
   */
  private csCall(call: CallRec, caller: FuncRec): FuncRec | null {
    const { prop, calleeText, file } = call;
    // `this.` is optional in C#, mandatory where a parameter shadows a field, and
    // required by StyleCop. Comparing the root to `this` exactly missed every
    // call written that way, and the sink behind it was denied.
    const root = call.root.startsWith('this.') ? call.root.slice('this.'.length) : call.root;
    if (!prop) {
      if (calleeText.startsWith('new ')) {
        const type = simpleCsType(calleeText.slice(4));
        const classFile = this.csClassFile(file, type);
        // A constructor is a function with a body: `new SqlCommand(…)` runs code
        // this repository may have written, and `new Regex(…)` runs code it did
        // not.
        return classFile ? this.methodAcross(classFile, type, type) : null;
      }
      const local = this.findTopLevel(file, calleeText);
      if (local) return local;
      if (caller.className) {
        const method = this.methodAcross(file, caller.className, calleeText);
        if (method) return method;
      }
      // `using static System.IO.File;` imports a type's members by name.
      const imported = this.importedName(file, calleeText);
      if (imported) {
        const found = this.findTopLevel(imported.file, imported.name);
        if (found) return found;
      }
      return null;
    }
    if (root === 'this' || root === 'base') {
      return caller.className ? this.methodAcross(file, caller.className, prop) : null;
    }
    const field = caller.className ? this.csFieldType(file, caller.className, root) : undefined;
    if (field) {
      // A field's type is resolved in the file that declares the field: the
      // declaring file's `using` directives are what named it.
      const found = this.csMethodOnType(field.file, field.type, prop);
      if (found) return found;
    }
    // `new Repo().Get(k)` names its type at the call site and nothing else.
    if (root.startsWith('new ')) {
      const found = this.csMethodOnType(file, root.slice(4), prop, { constructed: true });
      if (found) return found;
    }
    const ctor = this.ctorByVar.get(`${call.caller}::${root}`) ?? this.ctorByVar.get(`${file}::${root}`);
    if (ctor) {
      // `var r = new Repo()` is a `Repo`, whatever the container would inject
      // for a field of that type.
      const found = this.csMethodOnType(file, ctor, prop, { constructed: true });
      if (found) return found;
    }
    // A type named at the call site: `File.ReadAllText(x)`, `OrderService.Fetch(id)`.
    if (/^[A-Z]/.test(root)) {
      const found = this.csMethodOnType(file, root, prop);
      if (found) return found;
    }
    return null;
  }

  /**
   * A method on a type, following the type to the class that implements it.
   *
   * An interface's own method has no body, so binding to it would end the path
   * at a declaration. The implementation is chosen from the repository's own
   * evidence and only when that evidence names exactly one class.
   */
  private csMethodOnType(
    file: string,
    type: string,
    method: string,
    options: { constructed?: boolean } = {},
  ): FuncRec | null {
    const simple = simpleCsType(type);
    const parts = this.csTypeFiles(file, simple);
    const isInterface = parts.some((part) => this.classesByFile.get(part)?.get(simple)?.isInterface === true);
    // The registration is consulted first even for a class: an abstract base
    // registered to a concrete handler declares the method and runs nothing, so
    // the body is in the class the container builds. A value the file built
    // itself with `new` is that class, not the registered one.
    // The registration is looked up by the type as it was written. A field typed
    // `App.Alpha.IPainter` names a namespace its own file does not import, and
    // reducing it here left the lookup with a bare `IPainter` and no way to
    // resolve it.
    const served = options.constructed ? null : this.csServiceClass(type, file);
    if (served) {
      const found = this.methodAcross(served.file, served.name, method);
      if (found) return found;
    }
    if (isInterface) return null;
    // A `partial` class is one type across several files, and its methods are
    // spread across them. Looking only in the first file that declares it lost
    // every method written in the other part.
    for (const part of parts) {
      const found = this.methodAcross(part, simple, method);
      if (found) return found;
    }
    return null;
  }

  /**
   * The class that serves an interface, when exactly one does.
   *
   * The registration wins over the implementer list: a repository with two
   * `IOrderService` classes that registers one of them has said which one runs.
   * Two registrations name two classes and resolve to nothing.
   */
  private csServiceEntries(service: string, declaringFile: string): Array<{ implementation: string; file: string }> {
    const declared = this.csTypeFiles(declaringFile, service);
    for (const file of declared) {
      const hit = this.diByType.get(`${file}#${simpleCsType(service)}`);
      if (hit && hit.length > 0) return hit;
    }
    // The spelling fallback is for a type the repository does not declare: a
    // framework interface such as `IRepository` is only ever named by the
    // registration, so that is all there is to match on. A type the repository
    // *does* declare and nothing registers is served by nothing, and matching it
    // against a registration for a same-named type in another namespace places
    // the call on the wrong class — a wrong edge carries a path claim.
    if (declared.length > 0) return [];
    return this.diByService.get(service) ?? this.diByService.get(simpleCsType(service)) ?? [];
  }

  private csServiceClass(service: string, declaringFile: string): { file: string; name: string } | null {
    const registered = this.csServiceEntries(service, declaringFile);
    if (registered.length > 0) {
      const targets = new Map<string, { file: string; name: string }>();
      for (const entry of registered) {
        const name = simpleCsType(entry.implementation);
        // The implementation is resolved where it was written: the file that
        // registered it is the one whose `using` directives named it.
        const found = this.csClassFile(entry.file, entry.implementation);
        if (!found) continue;
        // A registration of one interface to another names no body, so it is not
        // a class that serves anything.
        if (this.classesByFile.get(found)?.get(name)?.isInterface === true) continue;
        targets.set(`${found}#${name}`, { file: found, name });
      }
      if (targets.size !== 1) return null;
      return [...targets.values()][0] ?? null;
    }
    const implementers = this.csImplementers.get(simpleCsType(service)) ?? [];
    if (implementers.length === 1) return implementers[0] ?? null;
    return null;
  }

  /** A field's declared type, looked for up the class's own chain. */
  private csFieldType(
    file: string,
    className: string,
    field: string,
  ): { type: string; file: string } | undefined {
    for (const entry of this.classChainAcross(file, className)) {
      // A `partial` class declares its fields in whichever file they were
      // written in, and the designer-generated part usually holds them. Looking
      // in one file per class left `_repo` untyped and the call behind it denied.
      for (const part of this.csTypeFiles(entry.file, entry.name)) {
        const type = this.fieldTypes.get(`${part}#${entry.name}::${field}`);
        if (type) return { type, file: part };
      }
    }
    return undefined;
  }

  /**
   * The file that declares a C# type, through the language's own lookup order.
   *
   * Inside `namespace A.B.C`, a bare `X` means `A.B.C.X`, then `A.B.X`, then
   * `A.X`, then `X`. A `using` directive adds its namespace to the candidates,
   * and an alias names one type outright. Two files declaring the same candidate
   * name resolve to nothing, because neither file is the answer.
   */
  private csClassFile(file: string, name: string): string | null {
    return this.csTypeFiles(file, name)[0] ?? null;
  }

  /**
   * Every file that declares a C# type, in the language's own lookup order.
   *
   * Inside `namespace A.B.C`, a bare `X` means `A.B.C.X`, then `A.B.X`, then
   * `A.X`, then `X`. A `using` directive adds its namespace to the candidates,
   * and an alias names one type outright. More than one file for one qualified
   * name is a `partial` class, which is one type whose methods are spread across
   * those files, so all of them are returned rather than the first one found.
   */
  private csTypeFiles(file: string, name: string): string[] {
    const declared = (qualified: string): string[] =>
      this.classesByQualified.get(qualified.replace(/^global::/, '')) ?? [];
    // A name written with its namespace means that namespace. Reducing it to its
    // last segment first threw the qualifier away one call before it was needed,
    // and a registration that says `App.Service.OrderService` then resolved
    // through whatever `using` came first in the file that read it.
    const written = name.replace(/<[^>]*>/g, '').replace(/\?$/, '').trim();
    if (written.includes('.')) return declared(written);
    const clean = simpleCsType(name);
    if (!clean) return [];
    const own = this.classesByFile.get(file)?.has(clean) ? file : null;
    if (own) {
      const pkg = this.files.get(file)?.pkg;
      const qualified = pkg ? declared(`${pkg}.${clean}`) : [];
      return qualified.length > 0 ? qualified : [own];
    }
    const pkg = this.files.get(file)?.pkg;
    if (pkg) {
      const segments = pkg.split('.');
      for (let k = segments.length; k >= 1; k--) {
        const found = declared(`${segments.slice(0, k).join('.')}.${clean}`);
        if (found.length > 0) return found;
      }
    }
    for (const imp of this.importsByFile.get(file) ?? []) {
      for (const entry of imp.names) {
        if (entry.local !== clean) continue;
        const found = declared(imp.source);
        if (found.length > 0) return found;
      }
      if (!imp.namespace) continue;
      const found = declared(`${imp.namespace}.${clean}`);
      if (found.length > 0) return found;
    }
    return declared(clean);
  }

  /**
   * Whether a C# receiver is repo code.
   *
   * This is what stops name-uniqueness inference from binding `_svc.Handle` to
   * an unrelated `Handle`: a receiver typed by a field, a constructor or a type
   * name is a value whose class the graph knows or cannot place, and neither is
   * a licence to match a function by name.
   */
  private csReceiverIsRepo(file: string, call: CallRec, caller: FuncRec): boolean {
    const root = call.root.startsWith('this.') ? call.root.slice('this.'.length) : call.root;
    if (root === 'this' || root === 'base') return true;
    if (root.startsWith('new ')) return this.csTypeFiles(file, root.slice(4)).length > 0;
    const field = caller.className ? this.csFieldType(file, caller.className, root) : undefined;
    const type = field?.type
      ?? this.ctorByVar.get(`${call.caller}::${root}`)
      ?? this.ctorByVar.get(`${file}::${root}`)
      ?? (/^[A-Z]/.test(root) ? root : undefined);
    if (type) {
      const simple = simpleCsType(type);
      const where = field ? field.file : file;
      return (
        this.csTypeFiles(where, type).length > 0 ||
        this.csServiceEntries(simple, where).length > 0 ||
        this.csImplementers.has(simple)
      );
    }
    // A value the graph cannot type: a local, a parameter, or an element of a
    // collection. `_workers[kind].Perform(x)` could be any class here that has a
    // `Perform`, so a call with a name the repository defines is a site the
    // graph could not resolve, not an external call. Reading it as external is
    // what let the sink behind it be denied.
    return this.csReceiverIsUntyped(call, caller);
  }

  /** True when the receiver is a value whose class nothing in the file writes down. */
  private csReceiverIsUntyped(call: CallRec, caller: FuncRec): boolean {
    const root = call.root;
    if (root.includes('[')) return true;
    if (caller.params.some((param) => param.name === root)) return true;
    return (
      this.localNames.has(`${caller.id}::${root}`) ||
      this.localNames.has(`${call.file}::${root}`)
    );
  }

  /**
   * Every file whose change can change a C# file's binding.
   *
   * Two links, because C# has no file import. A namespace names a set of files,
   * so any of them can declare the type a call resolves to. And a DI
   * registration decides which class serves an interface for the whole
   * repository, so a file carrying one can change any call's binding.
   */
  private csImportTargets(file: string): string[] {
    const out = new Set<string>(this.csDiFiles);
    out.delete(file);
    const namespaces: string[] = [];
    const named: string[] = [];
    for (const imp of this.importsByFile.get(file) ?? []) {
      if (imp.namespace) namespaces.push(imp.namespace);
      else if (imp.names.length > 0) namespaces.push(imp.source);
      for (const entry of imp.names) if (entry.local === entry.imported) named.push(imp.source);
    }
    for (const candidate of this.files.values()) {
      if (candidate.path === file || candidate.lang !== 'cs') continue;
      const pkg = candidate.pkg ?? '';
      if (namespaces.some((ns) => ns !== '' && (pkg === ns || pkg.startsWith(`${ns}.`)))) {
        out.add(candidate.path);
        continue;
      }
      if (named.some((full) => candidate.pkg && `${candidate.pkg}.${candidate.classes[0]?.name ?? ''}` === full)) {
        out.add(candidate.path);
      }
    }
    return [...out];
  }

  /**
   * `include __DIR__ . '/bootstrap.php'` is a path beside this file;
   * `require 'lib/b.php'` is one under the repository root.
   */
  private phpModule(importer: string, spec: string): string | null {
    const clean = spec.replace(/^["']|["']$/g, '');
    if (clean.startsWith('__DIR__/')) {
      const base = norm(path.posix.join(path.posix.dirname(importer), clean.slice('__DIR__/'.length)));
      return this.fileSet.has(base) ? base : null;
    }
    if (clean.startsWith('./') || clean.startsWith('../')) {
      const base = norm(path.posix.join(path.posix.dirname(importer), clean));
      return this.fileSet.has(base) ? base : null;
    }
    if (this.fileSet.has(clean)) return clean;
    const beside = norm(path.posix.join(path.posix.dirname(importer), clean));
    if (this.fileSet.has(beside)) return beside;
    return this.suffix.get(clean) ?? null;
  }

  private tsModule(importer: string, spec: string): string | null {
    if (!spec.startsWith('.')) {
      const hit = this.suffix.get(spec.replace(/^@[^/]+\//, ''));
      if (hit) return hit;
      const aliasStripped = spec.replace(/^[@~]\//, '');
      return this.suffix.get(aliasStripped) ?? null;
    }
    // TypeScript ESM writes the *output* extension: `./services/x.js` for a
    // `services/x.ts` source file.
    const cleaned = spec.replace(/\.(js|jsx|mjs|cjs)$/, '');
    const base = norm(path.posix.join(path.posix.dirname(importer), cleaned));
    const candidates = [base, ...TS_EXTS.filter((e) => e !== '').map((ext) => `${base}${ext}`)];
    for (const candidate of candidates) {
      if (this.fileSet.has(candidate)) return candidate;
      const noExt = this.noExt.get(candidate);
      if (noExt) return noExt;
    }
    return null;
  }

  /**
   * Jsonnet's literal, repository-local imports retain their extension. The
   * reader rejects dynamic paths, so an absent source stays unresolved here.
   * There is no extension-stripping or TypeScript-style module-name fallback.
   */
  private jsonnetModule(importer: string, spec: string): string | null {
    if (!spec.endsWith('.jsonnet') && !spec.endsWith('.libsonnet')) return null;
    const target = norm(path.posix.join(path.posix.dirname(importer), spec));
    return this.fileSet.has(target) ? target : null;
  }

  private pyModule(importer: string, spec: string): string | null {
    if (spec.startsWith('.')) {
      const level = spec.match(/^\.+/)?.[0].length ?? 1;
      const rest = spec.slice(level).replace(/\./g, '/');
      let base = path.posix.dirname(importer);
      for (let i = 1; i < level; i++) base = path.posix.dirname(base);
      const candidate = rest ? `${base}/${rest}` : base;
      return this.pyCandidate(candidate);
    }
    const direct = this.pyCandidate(spec.replace(/\./g, '/'));
    if (direct) return direct;
    return this.suffix.get(spec.replace(/\./g, '/')) ?? null;
  }

  private pyCandidate(relBase: string): string | null {
    for (const candidate of [`${relBase}.py`, `${relBase}/__init__.py`]) {
      const clean = norm(candidate);
      if (this.fileSet.has(clean)) return clean;
    }
    return null;
  }

  rootDir(): string {
    return this.root;
  }
}

export interface BuildOptions {
  root: string;
}

/** Binds every call in the repo to a function, in one pass over all files. */
export function resolveBindings(
  root: string,
  files: Map<string, ParsedFile>,
  options: ResolverOptions = {},
): { resolver: Resolver; callBinding: Map<string, FuncRec> } {
  const resolver = new Resolver(root, files, options);
  const callBinding = resolver.resolveAll();
  return { resolver, callBinding };
}

/** The `module` line of a `go.mod` at the repository root, if one is readable. */
function readGoModulePath(root: string): string | null {
  try {
    const text = readFileSync(path.join(root, 'go.mod'), 'utf8');
    const match = /^module\s+(\S+)/m.exec(text);
    return match?.[1] ?? null;
  } catch {
    return null;
  }
}

/** Turns parsed files into the resolved graph, including value-flow edges. */
export function assembleGraph(
  root: string,
  files: Map<string, ParsedFile>,
  parseErrors: number,
  resolver: Resolver,
  callBinding: Map<string, FuncRec>,
): Graph {

  const fns = new Map<string, FuncRec>();
  const fnByFile = new Map<string, Map<string, FuncRec[]>>();
  const callEdges: CallEdge[] = [];
  const callEdgeByCaller = new Map<string, CallEdge[]>();
  const valueEdges: ValueEdge[] = [];
  const edgesBySrc = new Map<string, ValueEdge[]>();
  const sinks: Sink[] = [];
  const entries: EntryPoint[] = [];
  const seenEntry = new Set<string>();
  const library = !hasCMain(files);
  const swiftLibrary = isSwiftLibrary(files);

  for (const file of files.values()) {
    const byName = new Map<string, FuncRec[]>();
    for (const fn of file.functions) {
      fns.set(fn.id, fn);
      const list = byName.get(fn.qname) ?? [];
      list.push(fn);
      byName.set(fn.qname, list);
    }
    fnByFile.set(file.path, byName);

    for (const sink of file.sinks) {
      sinks.push({
        id: sink.id,
        file: file.path,
        line: sink.line,
        fnId: sink.func,
        kind: sink.kind,
        cwe: sink.cwe,
        text: sink.text,
        dynamic: sink.dynamic,
      });
    }
  }

  const pushEdge = (edge: ValueEdge): void => {
    valueEdges.push(edge);
    const list = edgesBySrc.get(edge.src) ?? [];
    list.push(edge);
    edgesBySrc.set(edge.src, list);
  };

  /**
   * A call we cannot bind still produces a value. Its synthetic `$ret` state
   * carries the result to the consumer, which is what lets an unresolvable
   * source call such as `request.args.get('cmd')` taint its target. Nothing is
   * tainted unless the tracer seeds it.
   */
  const returnStateOf = (callId: string): string => {
    const callee = callBinding.get(callId);
    return callee ? `${callee.id}::$ret` : `${callId}::$ret`;
  };

  const callsById = new Map<string, CallRec>();
  for (const file of files.values()) for (const call of file.calls) callsById.set(call.id, call);

  // Function literals by the function that returns them, for handler factories.
  const returnedBy = new Map<string, string[]>();
  for (const file of files.values()) {
    for (const fn of file.functions) {
      if (!fn.returnedBy) continue;
      const list = returnedBy.get(fn.returnedBy);
      if (list) list.push(fn.id);
      else returnedBy.set(fn.returnedBy, [fn.id]);
    }
  }

  for (const file of files.values()) {
    const fnIndex = new Map(file.functions.map((f) => [f.id, f]));

    for (const callback of file.callbacks) {
      const edge: CallEdge = { caller: callback.caller, callee: callback.callee, file: file.path, line: callback.line };
      callEdges.push(edge);
      const list = callEdgeByCaller.get(edge.caller) ?? [];
      list.push(edge);
      callEdgeByCaller.set(edge.caller, list);
    }

    for (const call of file.calls) {
      if (call.source) {
        const root = call.calleeText;
        pushEdge({
          src: `${call.caller}::${root}`,
          dst: returnStateOf(call.id),
          kind: 'global',
          file: file.path,
          line: call.line,
          func: call.caller,
        });
      }
      const callee = callBinding.get(call.id);
      if (!callee) {
        // A call through a parameter that reaches more than one repository
        // function has no single binding: it gets an edge to each target.
        const extras = resolver.extraBindings.get(call.id) ?? [];
        if (extras.length > 0) {
          for (const extra of extras) {
            const extraEdge: CallEdge = { caller: call.caller, callee: extra.id, file: file.path, line: call.line };
            callEdges.push(extraEdge);
            const list = callEdgeByCaller.get(extraEdge.caller) ?? [];
            list.push(extraEdge);
            callEdgeByCaller.set(extraEdge.caller, list);
          }
          continue;
        }
        // A call the graph does not place still runs what it is handed:
        // `rows.then(processRow)` and `items.forEach(this.check)` call the named
        // function from inside library code. A function literal in that place
        // already has its edge from the enclosing function; a name gets the same
        // one, or a sink in it reads as unreachable for want of a library body.
        for (const fnArg of call.fnArgs ?? []) {
          const target = resolver.resolveArgument(file.path, call.caller, fnArg.name);
          if (!target || target.id === call.caller) continue;
          const argEdge: CallEdge = { caller: call.caller, callee: target.id, file: file.path, line: call.line };
          callEdges.push(argEdge);
          const handed = callEdgeByCaller.get(argEdge.caller) ?? [];
          handed.push(argEdge);
          callEdgeByCaller.set(argEdge.caller, handed);
        }
        continue;
      }
      const edge: CallEdge = {
        caller: call.caller,
        callee: callee.id,
        file: file.path,
        line: call.line,
        inferred: resolver.wasInferred(call.id) || undefined,
      };
      callEdges.push(edge);
      const list = callEdgeByCaller.get(edge.caller) ?? [];
      list.push(edge);
      callEdgeByCaller.set(edge.caller, list);
      // A call through a parameter that reaches more than one repository
      // function — `Silencer::call` receives a closure and a method callable —
      // has an edge to each, because control reaches each of them.
      for (const extra of resolver.extraBindings.get(call.id) ?? []) {
        if (extra.id === callee.id) continue;
        const extraEdge: CallEdge = { caller: call.caller, callee: extra.id, file: file.path, line: call.line };
        callEdges.push(extraEdge);
        const extras = callEdgeByCaller.get(extraEdge.caller) ?? [];
        extras.push(extraEdge);
        callEdgeByCaller.set(extraEdge.caller, extras);
      }
      // A function passed as an argument is called by the callee through the
      // parameter it was passed to. The edge runs from the callee, because that
      // is where control reaches it, and it is not inferred: the name is the one
      // the program wrote.
      for (const fnArg of call.fnArgs ?? []) {
        if (!callee.params[fnArg.index]) continue;
        const target = resolver.resolveArgument(file.path, call.caller, fnArg.name);
        if (!target || target.id === callee.id) continue;
        const callbackEdge: CallEdge = { caller: callee.id, callee: target.id, file: file.path, line: call.line };
        callEdges.push(callbackEdge);
        const callbacks = callEdgeByCaller.get(callbackEdge.caller) ?? [];
        callbacks.push(callbackEdge);
        callEdgeByCaller.set(callbackEdge.caller, callbacks);
      }
    }

    for (const assign of file.assigns) {
      const dst = `${assign.func}::${assign.target}`;
      for (const ref of assign.value.refs) {
        pushEdge({ src: ref, dst, kind: 'assign', file: file.path, line: assign.line, func: assign.func });
      }
      for (const callId of assign.value.calls) {
        pushEdge({ src: returnStateOf(callId), dst, kind: 'return', file: file.path, line: assign.line, func: assign.func });
      }
    }

    for (const ret of file.returns) {
      const dst = `${ret.func}::$ret`;
      for (const ref of ret.value.refs) {
        pushEdge({ src: ref, dst, kind: 'return', file: file.path, line: ret.line, func: ret.func });
      }
      for (const callId of ret.value.calls) {
        pushEdge({ src: returnStateOf(callId), dst, kind: 'return', file: file.path, line: ret.line, func: ret.func });
      }
    }

    for (const call of file.calls) {
      const callee = callBinding.get(call.id);
      if (!callee) {
        // An unresolved callee (`encodeURL(x)`, `transform(x)`) still returns a
        // value derived from its arguments. Without this edge, taint dies at
        // every wrapper function the graph cannot see into.
        for (const arg of call.args) {
          for (const ref of arg.refs) {
            pushEdge({ src: ref, dst: `${call.id}::$ret`, kind: 'assign', file: file.path, line: call.line, func: call.caller });
          }
          for (const innerId of arg.calls) {
            pushEdge({ src: returnStateOf(innerId), dst: `${call.id}::$ret`, kind: 'assign', file: file.path, line: call.line, func: call.caller });
          }
        }
        continue;
      }
      // Python lists `self` as the first parameter, but the call does not pass it.
      const paramOffset = callee.kind === 'method' && callee.params[0]?.name === 'self' ? 1 : 0;
      // Bash's `$@` and `$*` expand to every positional parameter, so each
      // argument flows into them as well as into its own `$1`..`$9` slot.
      const bashSpread = callee.file.endsWith('.sh') || callee.file.endsWith('.bash');
      call.args.forEach((arg, index) => {
        const paramName = callee.params[index + paramOffset]?.name ?? `$arg${index}`;
        const dst = `${callee.id}::${paramName}`;
        for (const ref of arg.refs) {
          pushEdge({ src: ref, dst, kind: 'param', file: file.path, line: call.line, func: call.caller });
        }
        for (const callId of arg.calls) {
          pushEdge({ src: returnStateOf(callId), dst, kind: 'param', file: file.path, line: call.line, func: call.caller });
        }
        if (bashSpread) {
          for (const spread of ['$@', '$*']) {
            const spreadDst = `${callee.id}::${spread}`;
            for (const ref of arg.refs) {
              pushEdge({ src: ref, dst: spreadDst, kind: 'param', file: file.path, line: call.line, func: call.caller });
            }
            for (const callId of arg.calls) {
              pushEdge({ src: returnStateOf(callId), dst: spreadDst, kind: 'param', file: file.path, line: call.line, func: call.caller });
            }
          }
        }
      });
    }

    for (const sink of file.sinks) {
      for (const ref of sink.args.refs) {
        pushEdge({ src: ref, dst: sink.id, kind: 'sink', file: file.path, line: sink.line, func: sink.func });
      }
      for (const callId of sink.args.calls) {
        pushEdge({ src: returnStateOf(callId), dst: sink.id, kind: 'sink', file: file.path, line: sink.line, func: sink.func });
      }
    }

    for (const entry of entryPointsFor(file, resolver, library, swiftLibrary, returnedBy)) {
      const key = `${entry.fnId}::${entry.kind}`;
      if (seenEntry.has(key)) continue;
      seenEntry.add(key);
      entries.push(entry);
    }

    void fnIndex;
  }

  const expressEntries = new Set(entries.filter((entry) => entry.detail.startsWith('express ')).map((entry) => entry.fnId));

  const stats: GraphStats = {
    files: files.size,
    lines: [...files.values()].reduce((sum, f) => sum + f.lines, 0),
    functions: fns.size,
    classes: [...files.values()].reduce((sum, f) => sum + f.classes.length, 0),
    calls: [...files.values()].reduce((sum, f) => sum + f.calls.length, 0),
    resolvedCalls: resolver.stats().resolved,
    internalCalls: resolver.stats().internal,
    resolvedInternal: resolver.stats().resolvedInternal,
    inferredCalls: resolver.stats().inferred,
    forcedCalls: resolver.stats().forced,
    entries: entries.length,
    sinks: sinks.length,
    valueEdges: valueEdges.length,
    parseErrors,
    byLang: [...files.values()].reduce<Record<string, number>>((acc, f) => {
      acc[f.lang] = (acc[f.lang] ?? 0) + 1;
      return acc;
    }, {}),
  };

  return {
    root,
    files,
    parseFailures: new Set([...files.values()].filter((file) => file.parseError).map((file) => file.path)),
    fns,
    fnByFile,
    calls: [...files.values()].flatMap((f) => f.calls),
    callEdges,
    callEdgeByCaller,
    valueEdges,
    edgesBySrc,
    entries,
    sinks,
    stats,
    unresolved: resolver.unresolved.filter(
      (site) => site.candidates.length > 0 || !isRouterContinuation(site.call, expressEntries, fns),
    ),
  };
}

const NEXT_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']);

/**
 * Next.js registers routes by file convention rather than by a call: a
 * `route.ts` file anywhere under an `app` directory exporting `GET`/`POST`/…,
 * and a file under `pages/api` exporting a default handler. Both are entry
 * points the parser cannot see as route registrations.
 */
function nextEntries(file: ParsedFile): EntryPoint[] {
  const base = file.path.split('/').pop() ?? '';
  const segments = file.path.split('/');
  const appIndex = segments.findIndex((s) => s === 'app');
  const pagesApi = /(^|\/)(pages)\/api\//.test(file.path) || file.path.startsWith('pages/api/');
  const isAppRoute = appIndex !== -1 && /^route\.(ts|tsx|js|jsx)$/.test(base);
  if (!isAppRoute && !pagesApi) return [];
  const routePath = isAppRoute
    ? `/${segments.slice(appIndex + 1, -1).filter((s) => !/^\(.*\)$/.test(s)).join('/')}`
    : `/${segments.slice(segments.indexOf('api')).join('/').replace(/\.(ts|tsx|js|jsx)$/, '')}`;
  const out: EntryPoint[] = [];
  for (const fn of file.functions) {
    if (fn.kind === 'module' || !fn.exported) continue;
    // App Router exports named methods; the pages router exports a default
    // handler, whose function is named after its declaration (`handler`).
    if (!NEXT_METHODS.has(fn.name) && !fn.defaultExport && fn.name !== 'default') continue;
    out.push({
      fnId: fn.id,
      file: file.path,
      line: fn.startLine,
      kind: 'http',
      detail: `nextjs ${fn.defaultExport || fn.name === 'default' ? 'handler' : fn.name} ${routePath || '/'}`,
      paramsTainted: true,
    });
  }
  return out;
}

/**
 * Whether this tree is a program or a library.
 *
 * A C tree with a `main` is a program: `main` is where control enters, and its
 * exported symbols are ordinary functions that something in the tree calls. A
 * tree with no `main` is a library: control enters at every symbol with
 * external linkage, because the program that calls them is not in the tree.
 * The decision is the repository's, taken once, so two files cannot disagree
 * about which kind of tree they are in.
 */
/**
 * Whether this tree is a Swift library rather than a Swift program.
 *
 * `@main` and an app delegate are the two starts a Swift program has, and a
 * Vapor router is a third. A tree with none of them is a package something else
 * links, so its public functions are where control enters. The question is the
 * repository's, taken once, so two files cannot disagree about which kind of
 * tree they are in.
 */
function isSwiftLibrary(files: Map<string, ParsedFile>): boolean {
  let sawSwift = false;
  for (const file of files.values()) {
    if (file.lang !== 'swift') continue;
    sawSwift = true;
    if ((file.console ?? []).length > 0) return false;
    if (file.routes.length > 0) return false;
  }
  return sawSwift;
}

function hasCMain(files: Map<string, ParsedFile>): boolean {
  for (const file of files.values()) {
    if (file.lang !== 'c' && file.lang !== 'cpp') continue;
    if ((file.console ?? []).some((entry) => entry.kind === 'argv')) return true;
  }
  return false;
}

function entryPointsFor(
  file: ParsedFile,
  resolver: Resolver,
  library: boolean,
  swiftLibrary = false,
  returnedBy: ReadonlyMap<string, readonly string[]> = new Map(),
): EntryPoint[] {
  const out: EntryPoint[] = [...nextEntries(file)];
  for (const route of file.routes) {
    // A factory route's handlers are the functions the factory returns. A
    // factory that does not resolve, or returns no function literal, gives no
    // entry: the factory itself only runs at registration.
    const fnIds = route.handlerFactory
      ? [...(returnedBy.get(resolver.resolveMemberName(file.path, route.handlerFactory)?.id ?? '') ?? [])]
      : [route.handlerId ?? resolveHandlerName(file, route, resolver)];
    for (const fnId of fnIds) {
      if (!fnId) continue;
      out.push({
        fnId,
        file: file.path,
        line: route.line,
        kind: 'http',
        detail: `${route.framework} ${route.verb} ${route.path || '/'}`.replace(/\s+/g, ' ').trim(),
        paramsTainted: true,
      });
    }
  }
  for (const start of file.console ?? []) {
    // A script, a server or a worker only has these starts when something runs
    // it; the handler is the function it runs, or the module function when the
    // start is the module body itself.
    const fnId =
      start.handlerId ??
      (start.handlerName ? resolver.resolveName(file.path, start.handlerName)?.id : undefined);
    if (!fnId) continue;
    // A worker's arguments arrive from the broker and an argparse handler's from
    // the command line, so both carry outside input. A script start — `main()`
    // under `asyncio.run` or a `__main__` block — is called by our own code with
    // arguments written here, and claiming those as attacker input is how a
    // service's own constants become a proven injection.
    out.push({
      fnId,
      file: file.path,
      line: start.line,
      kind: 'cli',
      detail: start.detail,
      paramsTainted: start.kind === 'worker' || start.kind === 'argv',
    });
  }
  if (file.lang === 'jsonnet') {
    const module = file.functions.find((fn) => fn.kind === 'module');
    if (module) out.push({
      fnId: module.id,
      file: file.path,
      line: module.startLine,
      kind: 'cli',
      detail: 'jsonnet config evaluation',
      paramsTainted: false,
    });
  }
  if (swiftLibrary && file.lang === 'swift') {
    // A Swift library has no `@main` and no routes, so nothing in the tree is
    // where control enters. Its public functions are the API the calling
    // program reaches, and their arguments are not proven attacker data: the
    // caller decides what to pass.
    for (const fn of file.functions) {
      if (fn.kind === 'module' || fn.kind === 'method' || !fn.exported) continue;
      out.push({
        fnId: fn.id,
        file: file.path,
        line: fn.startLine,
        kind: 'cli',
        detail: `library export ${fn.qname}`,
        paramsTainted: false,
      });
    }
  }
  if (library && (file.lang === 'c' || file.lang === 'cpp')) {
    // A library's API is the set of symbols with external linkage. Their
    // arguments are not proven attacker data — the caller decides what to pass —
    // so they are entries for reachability and never a taint seed. A sink inside
    // one answers `reachable`, and `exploitable` still needs a value path from a
    // source the program itself read.
    for (const fn of file.functions) {
      if (fn.kind === 'module' || !fn.exported) continue;
      out.push({
        fnId: fn.id,
        file: file.path,
        line: fn.startLine,
        kind: 'cli',
        detail: `library export ${fn.qname}`,
        paramsTainted: false,
      });
    }
  }
  if (file.lang === 'sol') {
    // A contract has no process start and no HTTP router. Its attack surface is
    // every function another account can call: public and external, including
    // `receive` and `fallback`. Their arguments are chosen by the caller, so the
    // parameters are tainted and a sink behind one can be proven reachable
    // through them.
    for (const fn of file.functions) {
      if (fn.kind === 'module' || fn.kind === 'constructor' || !fn.exported) continue;
      out.push({
        fnId: fn.id,
        file: file.path,
        line: fn.startLine,
        kind: 'http',
        detail: `solidity external ${fn.qname}`,
        paramsTainted: true,
      });
    }
  }
  if (file.lang === 'cairo') {
    // A Starknet contract is entered through the functions it exposes:
    // `#[external(v0)]` handlers, the constructor and `#[l1_handler]`. Their
    // arguments are chosen by whoever sends the transaction, so the parameters
    // are tainted and a sink behind one can be proven reachable through them.
    for (const fn of file.functions) {
      if (fn.kind === 'module') continue;
      const entry = fn.decorators.find((decorator) => /^(external|constructor|l1_handler)\b/.test(decorator));
      if (!entry) continue;
      out.push({
        fnId: fn.id,
        file: file.path,
        line: fn.startLine,
        kind: 'http',
        detail: `cairo ${entry} ${fn.qname}`,
        paramsTainted: true,
      });
    }
  }
  for (const source of file.sources) {
    // Environment reads are recorded but do not create entry points: they are
    // configuration, and treating every env read as an attack surface makes
    // most of a codebase an entry point.
    if (source.kind === 'http' || source.kind === 'env') continue;
    // A source read in a helper is not the point where input enters: the
    // helper's arguments are its caller's, and marking them tainted makes a
    // constant passed to it `exploitable`. A program's own start is the
    // opposite case — its parameters are the command line — so the mark stays
    // where the function is the process entry.
    const fn = file.functions.find((candidate) => candidate.id === source.func);
    const processStart =
      fn !== undefined &&
      (fn.kind === 'module' ||
        fn.name === 'main' ||
        fn.name === 'Main' ||
        fn.decorators.some((decorator) => /^@main\b/.test(decorator)));
    out.push({
      fnId: source.func,
      file: file.path,
      line: source.line,
      kind: source.kind === 'stdin' ? 'stdin' : 'cli',
      detail: `${source.root} read`,
      paramsTainted: processStart,
    });
  }
  return out;
}

/**
 * The function a route's handler name refers to.
 *
 * A JavaScript or Python route names a function; a Rails route names
 * `users#show` and a Laravel route names `UsersController::show`, which are a
 * class and a method rather than a symbol in the file.
 */
function resolveHandlerName(file: ParsedFile, route: RouteRec, resolver: Resolver): string | undefined {
  if (!route.handlerName) return undefined;
  if (route.framework === 'vapor') {
    // `routes.get("items", use: show)` names a member of the class that
    // registers the route, which is not a top-level name. Two controllers in
    // one file may each declare a `show`, so the declaring class is part of the
    // key; without it the first one wins and the real handler reads unreachable.
    if (!route.handlerClass) return resolver.resolveName(file.path, route.handlerName)?.id;
    return resolver.resolveMethodInFile(file.path, route.handlerClass, route.handlerName)?.id;
  }
  return (
    resolver.resolveName(file.path, route.handlerName)?.id ??
    resolver.resolveRouteHandler(file.path, route.handlerName)?.id ??
    resolver.resolveMemberName(file.path, route.handlerName)?.id
  );
}

/**
 * A call to the router's continuation: `next()` in a function Express calls,
 * where `next` is its third parameter of three or its fourth of four. The
 * router runs only registered handlers, which are entries already, so the site
 * reaches nothing the entries do not (decision 0028). Keyed to the entry and
 * the position, never to the name alone.
 */
function isRouterContinuation(call: CallRec, expressEntries: ReadonlySet<string>, fns: ReadonlyMap<string, FuncRec>): boolean {
  if (!expressEntries.has(call.caller) || call.prop) return false;
  const params = fns.get(call.caller)?.params ?? [];
  const index = params.findIndex((param) => param.name === call.calleeText);
  return (index === 2 && params.length === 3) || (index === 3 && params.length === 4);
}
