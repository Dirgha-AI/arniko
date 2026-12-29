/**
 * tree-sitter loading and file selection.
 *
 * The native grammars ship prebuilt binaries inside their npm tarballs, and the
 * WebAssembly ones ship as `.wasm` inside `tree-sitter-wasm`, so this needs no
 * compiler at install time. Everything is loaded lazily: a Python-only repo
 * never loads the TypeScript grammar.
 */

import path from 'node:path';
import type { Language } from 'web-tree-sitter';
import type { Lang } from './types.js';

export interface TsNode {
  /** Stable per-tree node identity, used to compare a node with a field node. */
  id: number;
  type: string;
  text: string;
  startPosition: { row: number; column: number };
  endPosition: { row: number; column: number };
  namedChildren: TsNode[];
  children: TsNode[];
  /** False for a token the grammar does not name, such as the `*` of a wildcard import. */
  isNamed: boolean;
  childCount: number;
  parent: TsNode | null;
  childForFieldName(name: string): TsNode | null;
  /** The field a child sits in, by index: several children can share one field name. */
  fieldNameForChild(index: number): string | null;
  descendantForPosition(pos: { row: number; column: number }): TsNode;
  hasError: boolean;
}

/** True when any node in the subtree failed to parse. */
export function hasErrorDeep(node: TsNode): boolean {
  if (node.hasError) return true;
  return node.namedChildren.some((child) => hasErrorDeep(child));
}

/** True when any node in the subtree has one of the given node types. */
export function containsNodeType(node: TsNode, types: ReadonlySet<string>): boolean {
  if (types.has(node.type)) return true;
  return node.namedChildren.some((child) => containsNodeType(child, types));
}

export interface TsParser {
  setLanguage(lang: unknown): void;
  parse(source: string): { rootNode: TsNode };
}

interface ParserCtor {
  new (): TsParser;
}

let parserCtor: ParserCtor | null = null;
const grammars = new Map<Lang, unknown>();

async function loadParser(): Promise<ParserCtor> {
  if (parserCtor) return parserCtor;
  const mod = await import('tree-sitter');
  const ctor = (mod as unknown as { default?: ParserCtor }).default ?? (mod as unknown as ParserCtor);
  parserCtor = ctor;
  return ctor;
}

async function loadGrammar(lang: Lang): Promise<unknown> {
  const cached = grammars.get(lang);
  if (cached) return cached;
  let grammar: unknown;
  if (lang === 'py') {
    const mod = await import('tree-sitter-python');
    grammar = (mod as unknown as { default?: unknown }).default ?? mod;
  } else if (lang === 'js') {
    const mod = await import('tree-sitter-javascript');
    grammar = (mod as unknown as { default?: unknown }).default ?? mod;
  } else if (lang === 'go') {
    const mod = await import('tree-sitter-go');
    grammar = (mod as unknown as { default?: unknown }).default ?? mod;
  } else if (lang === 'java') {
    const mod = await import('tree-sitter-java');
    grammar = (mod as unknown as { default?: unknown }).default ?? mod;
  } else if (lang === 'rb') {
    const mod = await import('tree-sitter-ruby');
    grammar = (mod as unknown as { default?: unknown }).default ?? mod;
  } else if (lang === 'c') {
    // C and C++ are two grammars, not one. The C grammar refuses a class, a
    // template and a namespace, so it cannot read a C++ file: the parse would
    // report errors and the file would count as a parse failure rather than as
    // analysed. The C++ grammar is the superset and reads C, which is why a
    // header whose language is unknown is tried with it second.
    const mod = await import('tree-sitter-c');
    grammar = (mod as unknown as { default?: unknown }).default ?? mod;
  } else if (lang === 'cpp') {
    const mod = await import('tree-sitter-cpp');
    grammar = (mod as unknown as { default?: unknown }).default ?? mod;
  } else if (lang === 'kt') {
    // The maintained Kotlin grammar, which ships prebuilds for every platform
    // this product installs on. The older `tree-sitter-kotlin` package compiles
    // from source at install time.
    const mod = await import('@tree-sitter-grammars/tree-sitter-kotlin');
    grammar = (mod as unknown as { default?: unknown }).default ?? mod;
  } else if (lang === 'scala') {
    const mod = await import('tree-sitter-scala');
    grammar = (mod as unknown as { default?: unknown }).default ?? mod;
  } else if (lang === 'cs') {
    // tree-sitter/tree-sitter-c-sharp, MIT, taken from npm at 0.24.0: the
    // tarball carries the compiled grammar for every supported platform, so
    // nothing here is vendored source we would keep in step by hand.
    const mod = await import('tree-sitter-c-sharp/bindings/node/index.js');
    grammar = (mod as unknown as { default?: unknown }).default ?? mod;
    grammar = (mod as unknown as { default?: unknown }).default ?? mod;
  } else if (lang === 'php') {
    // The PHP package ships two grammars: `php` for a file that opens with
    // `<?php`, and `php_only` for a fragment without tags. A repository file
    // has the tag, so the tagged grammar is the one that reads it.
    const mod = (await import('tree-sitter-php')) as unknown as Record<string, unknown>;
    const inner = (mod.default ?? mod) as Record<string, unknown>;
    grammar = inner.php;
  } else if (lang === 'swift') {
    const mod = await import('tree-sitter-swift');
    grammar = (mod as unknown as { default?: unknown }).default ?? mod;
  } else if (lang === 'rs') {
    const mod = await import('tree-sitter-rust');
    grammar = (mod as unknown as { default?: unknown }).default ?? mod;
  } else if (lang === 'sh') {
    const mod = await import('tree-sitter-bash');
    grammar = (mod as unknown as { default?: unknown }).default ?? mod;
  } else if (lang === 'lua') {
    // The package is ESM with a directory `main`, which Node's ESM resolver
    // still loads but TypeScript's Node16 resolution does not; the explicit
    // entry file is the same module the package's `main` names.
    const mod = await import('@tree-sitter-grammars/tree-sitter-lua/bindings/node/index.js');
    grammar = (mod as unknown as { default?: unknown }).default ?? mod;
  } else if (lang === 'json') {
    // tree-sitter/tree-sitter-json, MIT, 0.24.8. The tarball carries a prebuilt
    // binary for every platform this product installs on, so nothing compiles
    // at install time.
    const mod = await import('tree-sitter-json');
    grammar = (mod as unknown as { default?: unknown }).default ?? mod;
  } else if (lang === 'xml') {
    // tree-sitter-grammars/tree-sitter-xml, MIT, 0.7.0. The package carries two
    // grammars, `xml` and `dtd`; a repository file is a document, so the XML
    // grammar is the one that reads it. Prebuilds ship for every platform this
    // product installs on.
    const mod = (await import('@tree-sitter-grammars/tree-sitter-xml')) as unknown as {
      default?: { xml?: unknown };
      xml?: unknown;
    };
    grammar = mod.default?.xml ?? mod.xml;
  } else if (lang === 'sol') {
    // tree-sitter-solidity ships prebuilt binaries for every platform this
    // product installs on, so the grammar needs no compiler at install time.
    const mod = await import('tree-sitter-solidity');
    grammar = (mod as unknown as { default?: unknown }).default ?? mod;
  } else if (lang === 'jl') {
    // tree-sitter-julia ships prebuilt binaries for every platform this product
    // installs on, so the grammar needs no compiler at install time.
    const mod = await import('tree-sitter-julia');
    grammar = (mod as unknown as { default?: unknown }).default ?? mod;
  } else if (lang === 'html') {
    // tree-sitter-html ships prebuilt binaries for every platform this product
    // installs on, so the grammar needs no compiler at install time.
    const mod = await import('tree-sitter-html');
    grammar = (mod as unknown as { default?: unknown }).default ?? mod;
  } else if (lang === 'hack') {
    // tree-sitter-hack fork, MIT, packaged with prebuilt binaries by
    // `@mmissey/tree-sitter-hacklang`; the binding exposes the grammar as `.hack`.
    const mod = (await import('@mmissey/tree-sitter-hacklang')) as unknown as { default?: { hack?: unknown }; hack?: unknown };
    grammar = mod.default?.hack ?? mod.hack;
  } else if (lang === 'yaml') {
    const mod = await import('@tree-sitter-grammars/tree-sitter-yaml');
    grammar = (mod as unknown as { default?: unknown }).default ?? mod;
  } else if (lang === 'r') {
    // r-lib/tree-sitter-r, MIT. The tarball carries a prebuilt binary for
    // every platform this product installs on, so nothing compiles here.
    const mod = await import('@davisvaughan/tree-sitter-r');
    grammar = (mod as unknown as { default?: unknown }).default ?? mod;
  } else if (lang === 'lisp') {
    // The package's `main` is also a directory, so the explicit binding file is
    // named for the same reason as Lua's. The tarball carries a prebuilt binary
    // for every supported platform.
    const mod = await import('tree-sitter-commonlisp/bindings/node/index.js');
    grammar = (mod as unknown as { default?: unknown }).default ?? mod;
  } else if (lang === 'ml') {
    // tree-sitter-ocaml ships prebuilt binaries for every platform this product
    // installs on. The package carries three grammars; `.ml` implementation
    // files use the `ocaml` one.
    const mod = (await import('tree-sitter-ocaml')) as unknown as Record<string, unknown>;
    const inner = (mod.default ?? mod) as Record<string, unknown>;
    grammar = inner.ocaml;
  } else if (lang === 'dart') {
    // tree-sitter-dart (sengac fork), ISC, 1.1.6: the tarball ships a prebuilt
    // binary for every platform this product installs on, so nothing compiles.
    const mod = await import('@sengac/tree-sitter-dart');
    grammar = (mod as unknown as { default?: unknown }).default ?? mod;
  } else {
    const mod = (await import('tree-sitter-typescript')) as unknown as Record<string, unknown>;
    const inner = (mod.default ?? mod) as Record<string, unknown>;
    grammar = inner.typescript;
  }
  if (!grammar) throw new Error(`tree-sitter grammar unavailable for ${lang}`);
  grammars.set(lang, grammar);
  return grammar;
}

/**
 * Grammars that ship only as WebAssembly, keyed by the language and named by
 * their directory in `tree-sitter-wasm` (MIT). `web-tree-sitter` loads the
 * `.wasm` with its own runtime, so a grammar with no native prebuild needs no
 * compiler at install time. Its syntax nodes expose the same fields the
 * extractors read (`type`, `text`, positions, named children, field names,
 * `hasError`), so the same `TsNode` walk reads them.
 */
const WASM_GRAMMARS: Partial<Record<Lang, string>> = {
  clj: 'clojure',
  scm: 'scheme',
};

let wasmRuntime: Promise<void> | null = null;
const wasmLanguages = new Map<Lang, Language>();

async function loadWasmGrammar(lang: Lang, name: string): Promise<Language> {
  const cached = wasmLanguages.get(lang);
  if (cached) return cached;
  const mod = await import('web-tree-sitter');
  if (!wasmRuntime) wasmRuntime = mod.Parser.init();
  await wasmRuntime;
  const { getWasmPath } = await import('tree-sitter-wasm');
  const language = await mod.Language.load(getWasmPath(name as 'clojure' | 'scheme'));
  wasmLanguages.set(lang, language);
  return language;
}

export async function getParser(lang: Lang): Promise<TsParser> {
  const wasmName = WASM_GRAMMARS[lang];
  if (wasmName) {
    const { Parser } = await import('web-tree-sitter');
    const language = await loadWasmGrammar(lang, wasmName);
    const parser = new Parser();
    parser.setLanguage(language);
    return {
      setLanguage: (language: unknown) => parser.setLanguage(language as Language | null),
      parse: (source: string) => {
        const tree = parser.parse(source);
        if (!tree) throw new Error(`tree-sitter grammar unavailable for ${lang}`);
        return tree as unknown as { rootNode: TsNode };
      },
    };
  }
  const Ctor = await loadParser();
  const parser = new Ctor();
  parser.setLanguage(await loadGrammar(lang));
  return parser;
}

const TS_EXT = new Set(['.ts', '.tsx', '.mts', '.cts']);
const JS_EXT = new Set(['.js', '.jsx', '.mjs', '.cjs']);
const PY_EXT = new Set(['.py']);
const CS_EXT = new Set(['.cs']);
const JAVA_EXT = new Set(['.java']);
/** Kotlin: a source file, and a script (`.kts`) which the same grammar reads. */
const KT_EXT = new Set(['.kt', '.kts']);
/**
 * Scala source files.
 *
 * A `.sc` file is not here: Ammonite scripts use it and so does SuperCollider,
 * which is a different language, and reading one as the other would claim an
 * analysis of a file whose syntax we never matched.
 */
const SCALA_EXT = new Set(['.scala']);
const GO_EXT = new Set(['.go']);
/** Ruby's own executable files: a script, a Rack rackup, a rake task. */
const RB_EXT = new Set(['.rb', '.rake', '.ru']);
const PHP_EXT = new Set(['.php']);
/** Swift's own source files. A `.swiftinterface` is generated API text, not code. */
const SWIFT_EXT = new Set(['.swift']);
/** Rust source files. Generated code lives under `target/`, which the walk skips. */
const RS_EXT = new Set(['.rs']);
/**
 * Bash scripts.
 *
 * `.zsh` is not here: zsh has its own grammar and its own syntax, and reading
 * one with the Bash grammar would claim an analysis of a file whose syntax we
 * never matched. It stays a source file in a language the graph does not model.
 */
const SH_EXT = new Set(['.sh', '.bash']);
/**
 * Common Lisp source, and an ASDF system definition, which is Lisp forms.
 *
 * `.cl` is not here: OpenCL uses it and is a C dialect, and reading a kernel
 * with a Lisp grammar would claim an analysis of syntax it never matched.
 */
const LISP_EXT = new Set(['.lisp', '.lsp', '.asd']);
const LUA_EXT = new Set(['.lua']);
/** Cairo contract files. `.cairo` is the extension the compiler reads. */
const CAIRO_EXT = new Set(['.cairo']);
/**
 * Circom circuit files. `.circom` is the extension the compiler reads; the
 * extractor parses the text itself, so no grammar is loaded for it.
 */
const CIRCOM_EXT = new Set(['.circom']);
/**
 * Scheme source files: a program (`.scm`), a Chez or Racket script (`.ss`) and
 * an R7RS library definition (`.sld`). `.sc` is not here: Ammonite and
 * SuperCollider use it, and reading one as Scheme would claim an analysis of a
 * file whose syntax we never matched.
 */
const SCM_EXT = new Set(['.scm', '.ss', '.sld']);
/**
 * Clojure source files: a JVM program, a ClojureScript program, and a file a
 * reader loads from both. `.edn` is data notation rather than code, so it is
 * not mapped.
 */
const CLJ_EXT = new Set(['.clj', '.cljs', '.cljc']);
/**
 * JSON documents.
 *
 * `.jsonc` is not here: many JSON-with-comments files also carry trailing
 * commas, which the JSON grammar refuses, and reading one would report a parse
 * failure for a dialect we never claimed to read.
 */
const JSON_EXT = new Set(['.json']);
/**
 * XML documents.
 *
 * Only `.xml` is mapped. A dialect extension (`.xsd`, `.xsl`, `.svg`) names a
 * schema, a transformation or a drawing, and reading one with the XML grammar
 * would claim an analysis of a file whose syntax this build never declared.
 */
const XML_EXT = new Set(['.xml']);
/** Solidity source files. `.sol` is the extension every toolchain writes. */
const SOL_EXT = new Set(['.sol']);
/**
 * OCaml implementation files.
 *
 * `.mli` is not here: an interface file declares signatures and no body, so it
 * is counted as unmodelled source rather than read as implementation code.
 */
const ML_EXT = new Set(['.ml']);
/** Julia source files. `.jmd` is a literate notebook and is not source. */
const JL_EXT = new Set(['.jl']);
/**
 * HTML documents.
 *
 * `.xhtml` is not here: XHTML is an XML dialect with its own well-formedness
 * rules, and reading one with the HTML grammar would accept a document the
 * dialect rejects.
 */
const HTML_EXT = new Set(['.html', '.htm']);
/**
 * YAML documents.
 *
 * A YAML file is data rather than a program, but a CI document holds the
 * commands it runs and a configuration's anchors are its value flow, so the
 * extractor reads that structure instead of filing the file as unmodelled.
 * Lockfiles are skipped by name; they are generated dependency data, not code.
 */
const YAML_EXT = new Set(['.yaml', '.yml']);
/** Hack source files: the `<?hh` dialect of PHP. */
const HACK_EXT = new Set(['.hack']);
/** Dart source files. `.dart` is the extension the Dart toolchain reads. */
const DART_EXT = new Set(['.dart']);
/** R source files. The extension is matched case-insensitively, so `.R` too. */
const R_EXT = new Set(['.r']);
/**
 * Jsonnet source files: a program (`.jsonnet`) and a library (`.libsonnet`).
 * The extractor reads the text itself, so no grammar is loaded for it.
 */
const JSONNET_EXT = new Set(['.jsonnet', '.libsonnet']);
const C_EXT = new Set(['.c']);
/**
 * C++ extensions, and `.h` with them.
 *
 * A header's extension does not say which language it is, and the C grammar
 * cannot answer the question: it reads `class Reader { ... };` as a function
 * definition named `Reader` with a labelled statement inside, and reports no
 * error. The C++ grammar reads every C header tried here — `restrict`,
 * `_Static_assert`, `_Generic`, K&R parameter lists — so a `.h` is read with it
 * and counted as C++, because that is the grammar that read it.
 */
const CPP_EXT = new Set([
  '.cc',
  '.cpp',
  '.cxx',
  '.c++',
  '.h',
  '.hpp',
  '.hh',
  '.hxx',
  '.h++',
  '.ipp',
  '.tpp',
  '.ixx',
]);

/** Every file extension each native language reads, from the same sets `langOf` uses. */
const MOVE_EXT = new Set(['.move']);

export const LANG_EXTENSIONS: Readonly<Record<Lang, readonly string[]>> = {
  ts: [...TS_EXT],
  js: [...JS_EXT],
  py: [...PY_EXT],
  java: [...JAVA_EXT],
  kt: [...KT_EXT],
  scala: [...SCALA_EXT],
  go: [...GO_EXT],
  rb: [...RB_EXT],
  php: [...PHP_EXT],
  swift: [...SWIFT_EXT],
  rs: [...RS_EXT],
  cpp: [...CPP_EXT],
  c: [...C_EXT],
  cs: [...CS_EXT],
  sh: [...SH_EXT],
  lua: [...LUA_EXT],
  json: [...JSON_EXT],
  scm: [...SCM_EXT],
  cairo: [...CAIRO_EXT],
  circom: [...CIRCOM_EXT],
  jsonnet: [...JSONNET_EXT],
  sol: [...SOL_EXT],
  yaml: [...YAML_EXT],
  xml: [...XML_EXT],
  r: [...R_EXT],
  lisp: [...LISP_EXT],
  html: [...HTML_EXT],
  jl: [...JL_EXT],
  clj: [...CLJ_EXT],
  ml: [...ML_EXT],
  move: [...MOVE_EXT],
  hack: [...HACK_EXT],
  dart: [...DART_EXT],
};

export function langOf(file: string): Lang | null {
  const ext = path.extname(file).toLowerCase();
  if (TS_EXT.has(ext)) return 'ts';
  if (JS_EXT.has(ext)) return 'js';
  if (PY_EXT.has(ext)) return 'py';
  if (JAVA_EXT.has(ext)) return 'java';
  if (KT_EXT.has(ext)) return 'kt';
  if (SCALA_EXT.has(ext)) return 'scala';
  if (GO_EXT.has(ext)) return 'go';
  if (RB_EXT.has(ext)) return 'rb';
  if (PHP_EXT.has(ext)) return 'php';
  if (SWIFT_EXT.has(ext)) return 'swift';
  if (RS_EXT.has(ext)) return 'rs';
  if (SH_EXT.has(ext)) return 'sh';
  if (LUA_EXT.has(ext)) return 'lua';
  if (JSON_EXT.has(ext)) return 'json';
  if (SCM_EXT.has(ext)) return 'scm';
  if (CAIRO_EXT.has(ext)) return 'cairo';
  if (CIRCOM_EXT.has(ext)) return 'circom';
  if (JSONNET_EXT.has(ext)) return 'jsonnet';
  if (SOL_EXT.has(ext)) return 'sol';
  if (YAML_EXT.has(ext)) return 'yaml';
  if (XML_EXT.has(ext)) return 'xml';
  if (R_EXT.has(ext)) return 'r';
  if (LISP_EXT.has(ext)) return 'lisp';
  if (HTML_EXT.has(ext)) return 'html';
  if (JL_EXT.has(ext)) return 'jl';
  if (CLJ_EXT.has(ext)) return 'clj';
  if (ML_EXT.has(ext)) return 'ml';
  if (MOVE_EXT.has(ext)) return 'move';
  if (HACK_EXT.has(ext)) return 'hack';
  if (DART_EXT.has(ext)) return 'dart';
  if (CPP_EXT.has(ext)) return 'cpp';
  if (C_EXT.has(ext)) return 'c';
  if (CS_EXT.has(ext)) return 'cs';
  return null;
}

/**
 * Extensions that are source code, whether or not this graph has a grammar for
 * them. The distinction matters only for coverage: a `.c` file is a file nobody
 * analysed, while a `.png` was never in the denominator.
 */
const SOURCE_EXT = new Set([
  ...TS_EXT,
  ...JS_EXT,
  ...PY_EXT,
  ...GO_EXT,
  ...RB_EXT,
  ...PHP_EXT,
  ...SWIFT_EXT,
  ...RS_EXT,
  ...SH_EXT,
  ...LUA_EXT,
  ...JSON_EXT,
  ...YAML_EXT,
  ...XML_EXT,
  ...LISP_EXT,
  ...HTML_EXT,
  ...JL_EXT,
  ...CLJ_EXT,
  ...SCM_EXT,
  ...ML_EXT,
  '.mli',
  ...CAIRO_EXT,
  ...CIRCOM_EXT,
  ...JSONNET_EXT,
  ...MOVE_EXT,
  ...HACK_EXT,
  ...DART_EXT,
  ...C_EXT,
  ...CPP_EXT,
  ...KT_EXT,
  ...SCALA_EXT,
  ...CS_EXT,
  '.c',
  '.h',
  '.cc',
  '.cpp',
  '.cxx',
  '.hpp',
  '.hh',
  '.go',
  '.rs',
  '.java',
  '.sc',
  '.kt',
  '.kts',
  '.scala',
  '.m',
  '.mm',
  '.rb',
  '.php',
  '.pl',
  '.pm',
  '.lua',
  '.scm',
  '.ss',
  '.sld',
  '.dart',
  '.ex',
  '.exs',
  '.erl',
  '.hs',
  '.clj',
  '.groovy',
  '.jl',
  '.r',
  '.f90',
  '.sh',
  '.bash',
  '.zsh',
  '.yaml',
  '.yml',
  '.ps1',
  '.sol',
  '.vue',
  '.svelte',
  '.zig',
  '.nim',
  '.cr',
  '.v',
  '.sv',
  '.vhd',
]);

/**
 * True when the path is C or C++.
 *
 * One predicate, because the answer decides four things that must agree: which
 * extractor reads the file, whether the resolver applies C linkage, whether the
 * tracer seeds a source by name, and which grammar a header gets. Written twice
 * with slightly different patterns, `.hh` and `.ipp` fell through to the
 * TypeScript prefixes and `req` became attacker input in a C++ file.
 */
export function isCFamilyPath(file: string): boolean {
  return C_EXT.has(path.extname(file).toLowerCase()) || CPP_EXT.has(path.extname(file).toLowerCase());
}

/** True when the path is Common Lisp. One predicate, because the extractor, the
 * resolver and the tracer all have to agree about which files are Lisp. */
export function isLispPath(file: string): boolean {
  return LISP_EXT.has(path.extname(file).toLowerCase());
}

/** True when the file is source code, modelled or not. */
export function isSourceFile(file: string): boolean {
  return SOURCE_EXT.has(path.extname(file).toLowerCase());
}

const SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  'out',
  'coverage',
  'vendor',
  '__pycache__',
  '.venv',
  'venv',
  'env',
  '.tox',
  '.mypy_cache',
  '.pytest_cache',
  'target',
  '.next',
  '.turbo',
  '.arniko',
  'site-packages',
  'bower_components',
  // C# build output. `obj/` is where the compiler writes generated source
  // (`*.AssemblyInfo.cs`, `*.razor.g.cs`, `*.g.cs`), and a generated file is
  // not code anyone reviewed or can fix.
  'bin',
  'obj',
]);

const SKIP_FILE_SUFFIX = [
  '.min.js',
  '.min.mjs',
  '.bundle.js',
  '.d.ts',
  '.pyc',
  '.test.js',
  '.test.ts',
  '.spec.js',
  '.spec.ts',
  '.test.tsx',
  '.spec.tsx',
  '.lock.yaml',
  '.lock.yml',
  'pnpm-lock.yaml',
  '_test.py',
  '_test.go',
  '_tests.py',
  '_spec.rb',
  '_test.rb',
  'test_',
];

export function shouldSkipDir(name: string): boolean {
  return SKIP_DIRS.has(name);
}

/**
 * Dependencies and tests are skipped by default: a taint path through
 * `node_modules` is never the answer to "is this finding reachable", and test
 * code has no attacker-controlled entry.
 */
export function shouldSkipFile(rel: string): boolean {
  const base = path.basename(rel).toLowerCase();
  if (SKIP_FILE_SUFFIX.some((suffix) => base.endsWith(suffix))) return true;
  if (base.startsWith('test_')) return true;
  const segments = rel.split(path.sep);
  if (segments.some((s) => s === 'tests' || s === 'test' || s === '__tests__' || s === 'spec')) {
    return true;
  }
  return false;
}
