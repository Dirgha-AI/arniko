/**
 * Language maturity model (SEM-LANG-046).
 *
 * A language's maturity is a declared, tested capability set: lifecycle kind,
 * the capabilities its corpus proves, and what it does not claim. A language
 * with no record is `undeclared` with a reason.
 */

import {
  IDENTITY_BOUNDARY,
  LANGUAGE_IDENTITIES,
  languageIdentity,
  type LanguageIdentity,
  type LanguageReader,
} from './language-identity.js';

export type MaturityState = 'declared' | 'undeclared';

/** What a declared language proves, one flag per graph capability. */
export interface LanguageCapabilities {
  /** A parser reads the files, and a file it rejects is an explicit failure, never clean. */
  parse: boolean;
  functions: boolean;
  classes: boolean;
  calls: boolean;
  imports: boolean;
  entries: boolean;
  sinks: boolean;
  sources: boolean;
  taint: boolean;
  crossFile: boolean;
}

export interface LanguageMaturity {
  id: string;
  state: 'declared';
  lifecycle: LanguageReader;
  capabilities: LanguageCapabilities;
  limits: readonly string[];
  conformance: readonly string[];
}

/** The explicit reason an undeclared identity carries instead of a capability claim. */
export const UNDECLARED_REASON = 'no conformance corpus is recorded for this language; no capability is claimed';

const NO_CAPABILITIES: LanguageCapabilities = {
  parse: false,
  functions: false,
  classes: false,
  calls: false,
  imports: false,
  entries: false,
  sinks: false,
  sources: false,
  taint: false,
  crossFile: false,
};

/**
 * Declared maturity records, keyed by identity id.
 *
 * A record lands in the same change as the conformance corpus that proves it.
 * The corpus must exercise the grammar and source and span identity, and the
 * explicit unsupported or unresolved states the declaration relies on.
 */
export const LANGUAGE_MATURITY: Readonly<Record<string, LanguageMaturity>> = {
  bash: {
    id: 'bash',
    state: 'declared',
    lifecycle: 'extractor',
    capabilities: {
      ...NO_CAPABILITIES,
      parse: true,
      functions: true,
      calls: true,
      entries: true,
      sinks: true,
      sources: true,
      taint: true,
    },
    limits: [
      'A shell script is modelled as commands and functions; it has no classes and no import records.',
      'A command word that is an expansion stays an open call site; it never supports an absence claim.',
      'Calls into a sourced file are not bound across files by this corpus.',
    ],
    conformance: ['tests/graph/bash.test.ts'],
  },
  lua: {
    id: 'lua',
    state: 'declared',
    lifecycle: 'extractor',
    capabilities: {
      ...NO_CAPABILITIES,
      parse: true,
      functions: true,
      calls: true,
      imports: true,
      entries: true,
      sinks: true,
      sources: true,
      taint: true,
      crossFile: true,
    },
    limits: [
      'Lua tables are not classes; a function named through a table is a qualified function name.',
      'A computed table key stays an open call site rather than a guessed function.',
      'A required module binds a call to the function it names; other module loading stays unresolved.',
    ],
    conformance: ['tests/graph/lua.test.ts'],
  },
  json: {
    id: 'json',
    state: 'declared',
    lifecycle: 'data',
    capabilities: {
      ...NO_CAPABILITIES,
      parse: true,
    },
    limits: [
      'A JSON document is validated data, not a program; it contributes no function, call, entry or sink.',
      'A document the grammar rejects is a parse failure, never an empty and apparently clean file.',
    ],
    conformance: ['tests/graph/parse/json.test.ts'],
  },
  xml: {
    id: 'xml',
    state: 'declared',
    lifecycle: 'data',
    capabilities: {
      ...NO_CAPABILITIES,
      parse: true,
    },
    limits: [
      'An XML document is validated data, not a program; it contributes no function, call, entry or sink.',
      'A document the grammar rejects is a parse failure, never an empty and apparently clean file.',
      'Only `.xml` is mapped; `.xsd`, `.xsl` and `.svg` stay outside the modelled set.',
    ],
    conformance: ['tests/graph/parse/xml.test.ts'],
  },
  yaml: {
    id: 'yaml',
    state: 'declared',
    lifecycle: 'extractor',
    capabilities: {
      ...NO_CAPABILITIES,
      parse: true,
      entries: true,
      sinks: true,
    },
    limits: [
      'A YAML document is a module and, when it holds a command key, a script entry; it declares no call, import or class.',
      'A command sink reached from the document entry is `reachable`, never `exploitable`; an anchor and alias is a value flow, not taint, and generated lockfiles stay outside the modelled set.',
    ],
    conformance: ['tests/graph/parse/yaml.test.ts'],
  },
  html: {
    id: 'html',
    state: 'declared',
    lifecycle: 'data',
    capabilities: {
      ...NO_CAPABILITIES,
      parse: true,
    },
    limits: [
      'An HTML document is validated markup, not a program; it contributes no function, call, entry or sink.',
      'A document the grammar rejects is a parse failure, never an empty and apparently clean file; `.xhtml` stays outside the modelled set.',
    ],
    conformance: ['tests/graph/parse/html.test.ts'],
  },
  r: {
    id: 'r',
    state: 'declared',
    lifecycle: 'extractor',
    capabilities: {
      ...NO_CAPABILITIES,
      parse: true,
      functions: true,
      calls: true,
      entries: true,
      sinks: true,
      sources: true,
      taint: true,
    },
    limits: [
      'A function is an assignment whose right-hand side is a `function` definition; S3, S4 and R6 class systems are not modelled.',
      '`commandArgs`, `readline` and `scan` are the process inputs; a sink reached from them is `reachable`, never `exploitable`.',
      'A call through a value (`get(name)(x)`, `do.call`, `fns[[1]](x)`) stays dynamic and is never called unreachable; cross-file binding and imports are not claimed.',
    ],
    conformance: ['tests/graph/parse/r.test.ts'],
  },
  lisp: {
    id: 'lisp',
    state: 'declared',
    lifecycle: 'extractor',
    capabilities: {
      ...NO_CAPABILITIES,
      parse: true,
      functions: true,
      calls: true,
      entries: true,
      sinks: true,
      sources: true,
      taint: true,
      crossFile: true,
    },
    limits: [
      'Common Lisp has no statement syntax: a list whose head is a symbol is a call and the core binding and clause forms are read by name; macros cannot be enumerated.',
      'The command line (`uiop:command-line-arguments`, `*posix-argv*`) and the standard-input readers `read`, `read-line` and `read-char` are the process inputs; a sink reached from them is `reachable`, never `exploitable`.',
      '`.cl` stays unmodelled because it also names OpenCL; imports are not claimed.',
    ],
    conformance: ['tests/graph/parse/lisp.test.ts'],
  },
  clojure: {
    id: 'clojure',
    state: 'declared',
    lifecycle: 'extractor',
    capabilities: {
      ...NO_CAPABILITIES,
      parse: true,
      functions: true,
      calls: true,
      imports: true,
      entries: true,
      sinks: true,
      sources: true,
      taint: true,
      crossFile: true,
    },
    limits: [
      'A Clojure namespace is not a class; `defn` defines a function and `-main` is the CLI entry.',
      'A `:require` alias expands for sink matching, a `:refer` red helper binds across files, and `.edn` data is not mapped.',
      'A call through a value stays open: the sink is `not_analysed`, never unreachable; a literal shell call is reachable, never exploitable.',
    ],
    conformance: ['tests/graph/clojure.test.ts'],
  },
  jsx: {
    id: 'jsx',
    state: 'declared',
    lifecycle: 'extractor',
    capabilities: {
      ...NO_CAPABILITIES,
      parse: true,
      functions: true,
      classes: true,
      calls: true,
      imports: true,
      entries: true,
      sinks: true,
      taint: true,
      crossFile: true,
    },
    limits: [
      'JSX is read by the JavaScript grammar and extractor; it is a separate identity, not a separate parser.',
      'A `.jsx` file reports the `jsx` identity and is never silently folded into JavaScript.',
      'Cross-file binding is claimed only from an explicit import of a `.jsx` module; the JavaScript scope is not inherited silently.',
      'This corpus records no request, argv or stdin source record; entry parameters are the source it proves.',
    ],
    conformance: ['tests/graph/languages/jsx.test.ts'],
  },
  solidity: {
    id: 'solidity',
    state: 'declared',
    lifecycle: 'extractor',
    capabilities: {
      ...NO_CAPABILITIES,
      parse: true,
      functions: true,
      classes: true,
      calls: true,
      imports: true,
      entries: true,
      sinks: true,
      sources: true,
      taint: true,
    },
    limits: [
      'A contract, interface or library is a class; a public or external function is an entry whose arguments are caller input.',
      'Calls across files are not claimed by this corpus; named imports record their alias.',
      'A literal sink argument is reachable, never exploitable.',
    ],
    conformance: ['tests/graph/parse/solidity.test.ts'],
  },
  move: {
    id: 'move',
    state: 'declared',
    lifecycle: 'extractor',
    capabilities: {
      ...NO_CAPABILITIES,
      parse: true, functions: true, classes: true, calls: true, imports: true, entries: true,
    },
    limits: [
      'Aptos and Sui share this identity. Naming a dialect standard library does not establish execution, authorization, ownership or nonlocal dataflow.',
      'Local calls are bound; object dispatch, generic dispatch and cross-file bindings stay unresolved and are not absence claims.',
      'Entry parameters use an untainted transaction record; this is caller evidence, not an attacker, authorization or execution claim.',
      'Events and value flow are recorded; this corpus models no vulnerability sink, so `sinks` and `taint` are false.',
      'Dialect-unknown `.move` files still parse as Move. Classes are resource/type declarations, not object-oriented classes.',
      'Scoped visibility and literal struct abilities are declaration evidence, not global visibility, ownership, authorization or execution.',
    ],
    conformance: ['tests/graph/parse/move.test.ts', 'tests/graph/parse/move-sui.test.ts'],
  },
  hack: {
    id: 'hack',
    state: 'declared',
    lifecycle: 'extractor',
    capabilities: {
      ...NO_CAPABILITIES,
      parse: true, functions: true, classes: true, calls: true, imports: true, sinks: true,
    },
    limits: [
      'Hack is read by the `@mmissey/tree-sitter-hacklang` grammar through the PHP value model: `$x` is a variable, `C::m()` a static call and `$o->m()` a method call.',
      'A variable callee (`$f()`) stays a dynamic call site; cross-file binding is not claimed by this corpus.',
      'The PHP sink table applies because the standard-library names are the same; a literal argument is reachable, never exploitable.',
      'No request, argv or stdin source record, taint or cross-file maturity is claimed by this corpus.',
    ],
    conformance: ['tests/graph/parse/hack.test.ts'],
  },
  dart: {
    id: 'dart',
    state: 'declared',
    lifecycle: 'extractor',
    capabilities: {
      ...NO_CAPABILITIES,
      parse: true, functions: true, classes: true, calls: true, imports: true, entries: true, sinks: true, sources: true,
    },
    limits: [
      'A `main` function\'s parameters are the command line; a class method and constructor are qualified names and `this` is a method parameter.',
      'A method called on a call\'s result stays a dynamic call site; cross-file binding is not claimed by this corpus.',
      '`Process.run`/`Process.start` are command sinks, `File` read/write methods are file sinks and `stdin.readLineSync` is a stdin source; a literal argument is reachable, never exploitable.',
      'No taint or cross-file maturity is established; a parse error is `parse_failure`, not an empty analysis.',
    ],
    conformance: ['tests/graph/parse/dart.test.ts'],
  },
  terraform: {
    id: 'terraform',
    state: 'declared',
    lifecycle: 'infrastructure',
    capabilities: {
      ...NO_CAPABILITIES,
      parse: true,
    },
    limits: [
      'Checks evaluate the parsed resource model; this is source analysis, not cloud-resource execution.',
      'A `.tf.json` document is not read by this reader; it stays a JSON file.',
      'A file the HCL parser rejects is recorded as unreadable, never as an empty or compliant file.',
      'A `variable`, `locals` or `module` block is not a resource; a module output is an unresolved reference.',
    ],
    conformance: ['tests/graph/languages/terraform.test.ts'],
  },
  dockerfile: {
    id: 'dockerfile',
    state: 'declared',
    lifecycle: 'infrastructure',
    capabilities: {
      ...NO_CAPABILITIES,
      parse: true,
    },
    limits: [
      'The reader evaluates the instruction sequence against the IaC check pack; it is not a claim to build or execute containers.',
      'Dockerfile and Containerfile names are matched case-sensitively; `dockerfile.yml` and `.dockerignore` files are not read as a Dockerfile.',
      'A file with no instruction is unreadable, never compliant.',
      'The whole file is one resource; it has no functions, calls, imports or entries.',
    ],
    conformance: ['tests/graph/languages/dockerfile.test.ts'],
  },
  c: {
    id: 'c',
    state: 'declared',
    lifecycle: 'extractor',
    capabilities: {
      ...NO_CAPABILITIES,
      parse: true,
      functions: true,
      calls: true,
      imports: true,
      entries: true,
      sinks: true,
      taint: true,
      crossFile: true,
    },
    limits: [
      'C and C++ are read by two grammars; a `.h` header is the `cpp` identity and a `.c` file is the `c` identity.',
      'A `static` function is not bound from a call in another file; the sink stays `not_analysed` with an unknown reason, never unreachable.',
      'Preprocessor macros are not expanded; a macro call stays an open call site.',
      'This corpus records no request or stdin source; entry parameters are the source it proves.',
    ],
    conformance: ['tests/graph/languages/c.test.ts'],
  },
  cpp: {
    id: 'cpp',
    state: 'declared',
    lifecycle: 'extractor',
    capabilities: {
      ...NO_CAPABILITIES,
      parse: true,
      functions: true,
      classes: true,
      calls: true,
      imports: true,
      entries: true,
      sinks: true,
      taint: true,
      crossFile: true,
    },
    limits: [
      'A `.h` header is read with the C++ grammar and counted as a `cpp` file; a `.c` file is the `c` identity.',
      'Templates and macros are not instantiated or expanded; a call through a template stays an open call site.',
      'A call is bound across files only through a declared type or a definition; an unresolved call stays open, never an absence claim.',
      'This corpus records no request or stdin source; entry parameters are the source it proves.',
    ],
    conformance: ['tests/graph/languages/cpp.test.ts'],
  },
  javascript: {
    id: 'javascript',
    state: 'declared',
    lifecycle: 'extractor',
    capabilities: {
      ...NO_CAPABILITIES,
      parse: true,
      functions: true,
      classes: true,
      calls: true,
      imports: true,
      entries: true,
      sinks: true,
      sources: true,
      taint: true,
      crossFile: true,
    },
    limits: [
      'A named CommonJS export or an ESM import binds a call across files; a class method constructed from another module stays unresolved, and the sink is `not_analysed` with an unknown reason.',
      'A handler chosen by a computed key is reported reachable, never exploitable; it is not an absence claim.',
      'A method on a class that no entry point calls is reported unreachable, never clean.',
      'JSX is a separate identity (`jsx`); a `.jsx` file is not counted as JavaScript.',
    ],
    conformance: ['tests/graph/languages/js.test.ts'],
  },
  typescript: {
    id: 'typescript',
    state: 'declared',
    lifecycle: 'extractor',
    capabilities: {
      ...NO_CAPABILITIES,
      parse: true,
      functions: true,
      classes: true,
      calls: true,
      imports: true,
      entries: true,
      sinks: true,
      sources: true,
      taint: true,
      crossFile: true,
    },
    limits: [
      'A `.tsx` file maps to the `typescript` identity through `LANG_EXTENSIONS`; this corpus proves `.ts` sources only.',
      'A handler chosen by a computed key is reported reachable, never exploitable; it is not an absence claim.',
      'A call on a dynamic receiver stays an open call site, never an absence claim.',
      'A method on a class that no entry point calls is reported unreachable, never clean.',
    ],
    conformance: ['tests/graph/languages/ts.test.ts'],
  },
  java: {
    id: 'java',
    state: 'declared',
    lifecycle: 'extractor',
    capabilities: {
      ...NO_CAPABILITIES,
      parse: true,
      functions: true,
      classes: true,
      calls: true,
      imports: true,
      entries: true,
      sinks: true,
      sources: true,
      taint: true,
      crossFile: true,
    },
    limits: [
      'A Spring or servlet route and `main` are entry points; a method no entry point reaches is reported unreachable, never clean.',
      'A call binds across files through its import or package; a same-named class in another package stays a separate type.',
      'A constant-argument sink is reported reachable, never exploitable.',
      'Reflection and dynamic class loading are not modelled; a call through them stays an open call site.',
    ],
    conformance: ['tests/graph/languages/java.test.ts'],
  },
  kotlin: {
    id: 'kotlin',
    state: 'declared',
    lifecycle: 'extractor',
    capabilities: {
      ...NO_CAPABILITIES,
      parse: true,
      functions: true,
      classes: true,
      calls: true,
      imports: true,
      entries: true,
      sinks: true,
      sources: true,
      taint: true,
      crossFile: true,
    },
    limits: [
      'A Spring or servlet route and `main` on a top-level function, an `object` or a `@JvmStatic` companion are entry points; a method no entry point reaches is reported unreachable, never clean.',
      'A call binds across files through its package or import; an import from another package is not rebound to a local function of the same name.',
      'A constant-argument sink is reported reachable, never exploitable.',
      'A `$name` and `${expr}` interpolation is a concatenation, so it carries its references into the sink.',
    ],
    conformance: ['tests/graph/languages/kotlin.test.ts'],
  },
  scala: {
    id: 'scala',
    state: 'declared',
    lifecycle: 'extractor',
    capabilities: {
      ...NO_CAPABILITIES,
      parse: true,
      functions: true,
      classes: true,
      calls: true,
      imports: true,
      entries: true,
      sinks: true,
      sources: true,
      taint: true,
      crossFile: true,
    },
    limits: [
      'A Spring route, a Play action named by `conf/routes` and an object `main` or `@main` method are entry points; a method no entry point reaches is reported unreachable, never clean.',
      'A call binds across files through its import; a call on an untyped or dynamic receiver stays an open call site.',
      'A constant-argument sink is reported reachable, never exploitable.',
      'A Scala 3 `given` or macro expansion is not modelled by this corpus.',
    ],
    conformance: ['tests/graph/languages/scala.test.ts'],
  },
  php: {
    id: 'php',
    state: 'declared',
    lifecycle: 'extractor',
    capabilities: {
      ...NO_CAPABILITIES,
      parse: true,
      functions: true,
      classes: true,
      calls: true,
      imports: true,
      entries: true,
      sinks: true,
      sources: true,
      taint: true,
      crossFile: true,
    },
    limits: [
      'A request value enters through a superglobal (`$_GET`, `$_REQUEST`, `$_POST`) or a request object; a script body reading one is a start.',
      'A call binds across files through its namespace and `use`; a class name in another namespace without `use` is not bound and the sink is never exploitable.',
      'A dynamic dispatch through `call_user_func` is reported `not_analysed` with an unknown reason, never unreachable.',
      '`preg_replace` and `assert` are not code-injection sinks; only `eval` and its siblings execute text.',
    ],
    conformance: ['tests/graph/languages/php.test.ts'],
  },
  ruby: {
    id: 'ruby',
    state: 'declared',
    lifecycle: 'extractor',
    capabilities: {
      ...NO_CAPABILITIES,
      parse: true,
      functions: true,
      classes: true,
      calls: true,
      imports: true,
      entries: true,
      sinks: true,
      sources: true,
      taint: true,
      crossFile: true,
    },
    limits: [
      'A route block in `config/routes.rb` is a handler; a `private` method is not an action and has no entry.',
      'A call binds to a class the file never required by its global constant; a class two files declare (`Duplicate`) stays unresolved and the sink is `not_analysed` with an unknown reason.',
      'A dispatch through `send` is reported `not_analysed` with an unknown reason, never unreachable.',
      '`ARGV` is the process source and `params` is the request source; a literal shell command is reported reachable, never exploitable.',
    ],
    conformance: ['tests/graph/languages/ruby.test.ts'],
  },
  csharp: {
    id: 'csharp',
    state: 'declared',
    lifecycle: 'extractor',
    capabilities: {
      ...NO_CAPABILITIES,
      parse: true,
      functions: true,
      classes: true,
      calls: true,
      imports: true,
      entries: true,
      sinks: true,
      sources: true,
      taint: true,
      crossFile: true,
    },
    limits: [
      'A call through a field binds through the declared field type; an interface resolves to the class its `AddScoped` registration names, and a delegate held in a field is reported `not_analysed` with an unknown reason, never unreachable.',
      '`Request.Query` is the request source and `Main(string[] args)` is the process source; a constant-argument sink is reported reachable, never exploitable.',
      'A method no entry point reaches is reported unreachable, never clean.',
      'Build output under `obj/` is skipped, never counted as source.',
    ],
    conformance: ['tests/graph/languages/csharp.test.ts'],
  },
  go: {
    id: 'go',
    state: 'declared',
    lifecycle: 'extractor',
    capabilities: {
      ...NO_CAPABILITIES,
      parse: true,
      functions: true,
      classes: true,
      calls: true,
      imports: true,
      entries: true,
      sinks: true,
      sources: true,
      taint: true,
      crossFile: true,
    },
    limits: [
      'A call to a function in a sibling file of the same package binds without an import; a third-party import is not bound to a local directory of the same name.',
      '`os.Args` is the process source and `r.URL.Query()` is the request source; a constant-argument sink is reported reachable, never exploitable.',
      'A function no entry point reaches is reported unreachable, never clean.',
      'A tree with no `func main` and no registered route answers `not_analysed` with an unknown reason, never unreachable.',
    ],
    conformance: ['tests/graph/languages/go.test.ts'],
  },
  python: {
    id: 'python',
    state: 'declared',
    lifecycle: 'extractor',
    capabilities: {
      ...NO_CAPABILITIES,
      parse: true,
      functions: true,
      classes: true,
      calls: true,
      imports: true,
      entries: true,
      sinks: true,
      sources: true,
      taint: true,
      crossFile: true,
    },
    limits: [
      'A Flask or FastAPI route, a `__main__` block and `sys.argv` are entry points; a function no entry point reaches is reported unreachable, never clean.',
      'A call binds across files through an explicit import; a dynamic import or a call on a dynamic receiver stays an open call site.',
      'A tree with no entry point answers `not_analysed` with an unknown reason, never unreachable.',
      'A constant-argument sink in a called function is reported reachable with call-graph evidence, never exploitable.',
    ],
    conformance: ['tests/graph/languages/python.test.ts'],
  },
  rust: {
    id: 'rust',
    state: 'declared',
    lifecycle: 'extractor',
    capabilities: {
      ...NO_CAPABILITIES,
      parse: true,
      functions: true,
      classes: true,
      calls: true,
      imports: true,
      entries: true,
      sinks: true,
      sources: true,
      taint: true,
      crossFile: true,
    },
    limits: [
      'An Axum, Actix, Rocket, Warp or Tonic route and `main` are entry points; a function no entry point reaches is reported unreachable, never clean.',
      'A call binds across files through a `crate::` module path or an `impl` method; a trait-object dispatch stays an open call site.',
      '`std::env::args` is the process source; an `unsafe` block is a code-injection sink.',
      'A tree with no entry point answers `not_analysed` with an unknown reason, never unreachable.',
    ],
    conformance: ['tests/graph/languages/rust.test.ts'],
  },
  swift: {
    id: 'swift',
    state: 'declared',
    lifecycle: 'extractor',
    capabilities: {
      ...NO_CAPABILITIES,
      parse: true,
      functions: true,
      classes: true,
      calls: true,
      imports: true,
      entries: true,
      sinks: true,
      sources: true,
      taint: true,
      crossFile: true,
    },
    limits: [
      'A Vapor route, `main.swift` top-level code and `@main` are entry points; a sink no entry point reaches is reported unreachable, never clean.',
      'A call binds across files of the same module without an import; a method on a parameter binds through its declared type.',
      '`CommandLine.arguments` and `req.parameters` are the sources; a literal command is not a sink, and a value spelled like a request is not tainted by its name.',
      'A method declared in an extension belongs to the type it extends; a same-named method on another type is a separate function.',
    ],
    conformance: ['tests/graph/languages/swift.test.ts'],
  },
};

/** One identity with its maturity state: declared record or explicit unknown. */
export interface LanguageStatus {
  identity: LanguageIdentity;
  maturity: LanguageMaturity | null;
  undeclaredReason: string | null;
}

export function languageStatus(idOrName: string): LanguageStatus | null {
  const identity = languageIdentity(idOrName);
  if (!identity) return null;
  const maturity = LANGUAGE_MATURITY[identity.id] ?? null;
  return {
    identity,
    maturity,
    undeclaredReason: maturity ? null : UNDECLARED_REASON,
  };
}

export function languageStatuses(): LanguageStatus[] {
  return LANGUAGE_IDENTITIES.map((identity) => {
    const maturity = LANGUAGE_MATURITY[identity.id] ?? null;
    return { identity, maturity, undeclaredReason: maturity ? null : UNDECLARED_REASON };
  });
}

/** One language as `arniko graph languages --json` prints it. */
export interface LanguageReportEntry extends LanguageIdentity {
  maturity: MaturityState;
  capabilities: LanguageCapabilities | null;
  limits: readonly string[] | null;
  conformance: readonly string[] | null;
  undeclaredReason: string | null;
}

export interface LanguageReport {
  version: 1;
  boundary: string;
  languages: LanguageReportEntry[];
}

function reportEntry(status: LanguageStatus): LanguageReportEntry {
  return {
    ...status.identity,
    maturity: status.maturity ? 'declared' : 'undeclared',
    capabilities: status.maturity ? status.maturity.capabilities : null,
    limits: status.maturity ? status.maturity.limits : null,
    conformance: status.maturity ? status.maturity.conformance : null,
    undeclaredReason: status.undeclaredReason,
  };
}

/** The full identity and maturity report, deterministic and versioned. */
export function languageReport(): LanguageReport {
  return {
    version: 1,
    boundary: IDENTITY_BOUNDARY,
    languages: languageStatuses().map(reportEntry),
  };
}

export function languageReportEntry(idOrName: string): LanguageReportEntry | null {
  const status = languageStatus(idOrName);
  return status ? reportEntry(status) : null;
}
