/**
 * C and C++ in the code graph.
 *
 * The claim this file checks is the one the gap register asks for: a C or C++
 * repository gets the same six-state treatment as every other language, and a
 * file the graph reads is never reported as a file it skipped. The fixture trees
 * are committed rather than written inline, because half of what is tested is
 * the walk: `.c`, `.h`, `.cpp` and `.hpp` files must be counted as analysed.
 *
 * Five things are pinned here, and each one is a way the analysis could lose an
 * edge and answer `unreachable` on a sink something reaches:
 *
 * - a call to a function defined in a *sibling* `.c` file, which no import
 *   statement mentions because C has one global namespace;
 * - a `static` function of the same name in another file, which is that file's
 *   private function and must not be bound;
 * - a function pointer assigned to a struct field, and one passed by name as an
 *   argument;
 * - a C++ method whose body lives in a different file from its class;
 * - and the argument that carries a buffer sink's danger, which is the source
 *   and not the destination.
 *
 * Every state assertion names the fixture and line it is about, so a failure
 * says which behaviour moved rather than only that a count changed.
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createRequire } from 'node:module';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildIndex, walkRepository } from '../../src/graph/indexer.js';
import { GraphStore, sqliteAvailable } from '../../src/graph/store.js';
import { Tracer } from '../../src/graph/trace.js';
import { reachabilityFromTrace } from '../../src/graph/provider.js';
import { parseCFile, parseCHeaderFile, parseCppFile } from '../../src/graph/parse/c.js';
import { unboundedScanFormat } from '../../src/graph/sinks.js';
import type { Graph } from '../../src/graph/types.js';

const HAS_SQLITE = sqliteAvailable();
const FIXTURES = path.join(__dirname, '..', 'fixtures', 'graph');
const SERVICE = path.join(FIXTURES, 'c-service');
const CPP_SERVICE = path.join(FIXTURES, 'cpp-service');
const LIBRARY = path.join(FIXTURES, 'c-library');

function copyTree(from: string, to: string): void {
  for (const entry of fs.readdirSync(from, { withFileTypes: true })) {
    const source = path.join(from, entry.name);
    const target = path.join(to, entry.name);
    if (entry.isDirectory()) {
      fs.mkdirSync(target, { recursive: true });
      copyTree(source, target);
    } else {
      fs.copyFileSync(source, target);
    }
  }
}

/** The 1-based line of the first line containing `needle`. */
function lineIn(source: string, needle: string): number {
  const index = source.split('\n').findIndex((line) => line.includes(needle));
  if (index === -1) throw new Error(`no line containing ${needle}`);
  return index + 1;
}

let root = '';
let graph: Graph;
let tracer: Tracer;

async function indexTree(fixture: string): Promise<void> {
  const dbPath = path.join(root, '.arniko', 'graph.db');
  fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  await buildIndex({ root, dbPath, full: true });
  const store = new GraphStore(dbPath);
  try {
    graph = store.loadGraph(root);
  } finally {
    store.close();
  }
  tracer = new Tracer(graph);
}

/** Write a fixture tree into the test's temporary root. */
function writeTree(files: Record<string, string>): void {
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(root, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content);
  }
}

/** Index the tree in `root` as it stands and load it. */
async function indexRoot(): Promise<void> {
  const dbPath = path.join(root, '.arniko', 'graph.db');
  fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  await buildIndex({ root, dbPath, full: true });
  const store = new GraphStore(dbPath);
  try {
    graph = store.loadGraph(root);
  } finally {
    store.close();
  }
  tracer = new Tracer(graph);
}

/** Every sink in the fixture with the state the tracer gives it. */
function states(): Array<{ state: string; kind: string; file: string; line: number; text: string }> {
  return graph.sinks.map((sink) => ({
    state: tracer.trace({ file: sink.file, line: sink.line, cwe: sink.cwe }).state,
    kind: sink.kind,
    file: sink.file,
    line: sink.line,
    text: sink.text,
  }));
}

beforeEach(() => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-c-'));
});

afterEach(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

describe('the C extractor', () => {
  const PAYLOAD = fs.readFileSync(path.join(SERVICE, 'src', 'payload.c'), 'utf8');
  const MAIN = fs.readFileSync(path.join(SERVICE, 'src', 'main.c'), 'utf8');

  it('reads `main` as the process start, with its arguments marked as outside input', async () => {
    const parsed = await parseCFile('src/main.c', MAIN);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.lang).toBe('c');
    const start = parsed.console.find((entry) => entry.kind === 'argv');
    expect(start?.handlerName).toBe('main');
    // `argv` reaches the sink through the parameter, so the parameter has to be
    // the thing the tracer seeds. A prefix table naming `argv` would taint every
    // local called `argv` in every function of the file.
    expect(parsed.functions.find((fn) => fn.name === 'main')?.params.map((param) => param.name)).toEqual([
      'argc',
      'argv',
    ]);
  });

  it('records a buffer sink as dangerous through its source, not its destination', async () => {
    const parsed = await parseCFile('src/payload.c', PAYLOAD);
    const copy = parsed.sinks.find((sink) => sink.line === lineIn(PAYLOAD, 'strcpy(dst, src)'));
    expect(copy?.kind).toBe('buffer_overflow');
    expect(copy?.cwe).toBe('CWE-787');
    expect(copy?.args.refs.some((ref) => ref.endsWith('::src'))).toBe(true);
    // The destination is where the overflow lands, not where the value comes
    // from. Recording it as a value path reported `strcpy(buf, "GET /")`.
    expect(copy?.args.refs.some((ref) => ref.endsWith('::dst'))).toBe(false);
  });

  it('drops a literal format string and keeps the one built from a value', async () => {
    const parsed = await parseCFile('src/payload.c', PAYLOAD);
    const formats = parsed.sinks.filter((sink) => sink.kind === 'format_string');
    expect(formats.map((sink) => sink.line)).toEqual([lineIn(PAYLOAD, 'printf(message)')]);
    expect(formats[0]?.cwe).toBe('CWE-134');
  });

  it('drops the literal format in main.c and the one a fixed destination can still overflow', async () => {
    const parsed = await parseCFile('src/main.c', MAIN);
    // `printf("%s\n", line)` is a correct program. A sink at that line would be
    // a finding on every C file that prints.
    expect(parsed.sinks.filter((sink) => sink.kind === 'format_string' && sink.line === lineIn(MAIN, 'printf("%s'))).toEqual([]);

    const literalIntoBuffer = `#include <stdio.h>
void show(const char *value) {
  char out[32];
  sprintf(out, "%s", value);
}
`;
    const spills = await parseCFile('spill.c', literalIntoBuffer);
    const sink = spills.sinks.find((entry) => entry.line === lineIn(literalIntoBuffer, 'sprintf'));
    // The format is a literal, so this is not CWE-134. It is a fixed
    // destination the values after the format can overflow, which is CWE-787.
    expect(sink?.kind).toBe('buffer_overflow');
    expect(sink?.args.refs.some((ref) => ref.endsWith('::value'))).toBe(true);
  });

  it('names the format argument of warn and warnx, which is their first', async () => {
    const source = `#include <err.h>
void report(const char *value) {
  warn(value);
  warn("bad value: %s", value);
  errx(1, value);
}
`;
    const parsed = await parseCFile('app.c', source);
    const sinks = parsed.sinks.filter((sink) => sink.kind === 'format_string');
    // `warn(fmt, ...)` takes the format first; `errx(eval, fmt, ...)` second.
    // Reading `warn("%s", x)` as a format sink reported a correct program.
    expect(sinks.map((sink) => sink.line)).toEqual([lineIn(source, 'warn(value)'), lineIn(source, 'errx(1, value)')]);
  });

  it('reads memcpy as dangerous through its length, not its source', async () => {
    const source = `#include <string.h>
#include <stdint.h>
void copy(const char *src, size_t length) {
  char buf[4];
  memcpy(buf, src, sizeof buf);
  memcpy(buf, src, length);
}
`;
    const parsed = await parseCFile('app.c', source);
    const sinks = parsed.sinks.filter((sink) => sink.text === 'memcpy');
    const sized = sinks.find((sink) => sink.line === lineIn(source, 'sizeof buf'));
    const measured = sinks.find((sink) => sink.line === lineIn(source, 'src, length'));
    // A constant length cannot overflow a destination it was written for; the
    // length taken from the caller can.
    expect(sized?.args.refs.some((ref) => ref.endsWith('::src'))).toBe(false);
    expect(measured?.args.refs.some((ref) => ref.endsWith('::length'))).toBe(true);
  });

  it('taints ShellExecuteA through the file it launches, not the window handle', async () => {
    const source = `#include <windows.h>
void launch(const char *path) {
  ShellExecuteA(NULL, "open", path, NULL, NULL, 1);
  pclose(NULL);
}
`;
    const parsed = await parseCFile('win.c', source);
    const sinks = parsed.sinks.filter((sink) => sink.kind === 'command_exec');
    expect(sinks.map((sink) => sink.text)).toEqual(['ShellExecuteA']);
    expect(sinks[0]?.args.refs.some((ref) => ref.endsWith('::path'))).toBe(true);
  });

  it('keeps an unbounded scanf read and drops a width-limited one', async () => {
    const source = `#include <stdio.h>
int read_name(char *input) {
  char name[16];
  scanf("%s", name);
  return sscanf(input, "%255s", name);
}
`;
    const parsed = await parseCFile('app.c', source);
    const sinks = parsed.sinks.filter((sink) => sink.kind === 'buffer_overflow');
    expect(sinks.map((sink) => sink.line)).toEqual([lineIn(source, 'scanf("%s"')]);
    expect(unboundedScanFormat('%s')).toBe(true);
    expect(unboundedScanFormat('%255s')).toBe(false);
    expect(unboundedScanFormat('%d %f')).toBe(false);
  });

  it('picks read or write from fopen\'s mode argument', async () => {
    const source = `#include <stdio.h>
void open_log(const char *path) {
  FILE *out = fopen(path, "a");
  FILE *in = fopen(path, "r");
  (void)out;
  (void)in;
}
`;
    const parsed = await parseCFile('app.c', source);
    const sinks = parsed.sinks.filter((sink) => sink.text === 'fopen');
    expect(sinks.map((sink) => [sink.line, sink.kind])).toEqual([
      [lineIn(source, '"a"'), 'fs_write'],
      [lineIn(source, '"r"'), 'fs_read'],
    ]);
  });

  it('records a call through a computed function pointer instead of dropping it', async () => {
    const source = `#include <string.h>
static void dangerous(const char *s) {
  char b[4];
  strcpy(b, s);
}
int main(int argc, char **argv) {
  void (*handlers[2])(const char *) = {dangerous, dangerous};
  handlers[0](argv[1]);
  return 0;
}
`;
    const parsed = await parseCFile('src/tbl.c', source);
    const computed = parsed.calls.find((call) => call.calleeText.startsWith('handlers'));
    // A callee read out of an array names no function at the site. Dropping the
    // call made the sink behind it read `unreachable` on nothing at all.
    expect(computed?.dynamic).toBe(true);
  });

  it('records `#include "payload.h"` as the file\'s dependency', async () => {
    const parsed = await parseCFile('src/payload.c', PAYLOAD);
    expect(parsed.imports.map((imp) => imp.source)).toContain('payload.h');
    expect(parsed.imports.find((imp) => imp.source === 'payload.h')?.line).toBe(1);
  });
});

describe('the C++ extractor', () => {
  const PARSER_CPP = fs.readFileSync(path.join(CPP_SERVICE, 'src', 'parser.cpp'), 'utf8');
  const PARSER_HPP = fs.readFileSync(path.join(CPP_SERVICE, 'include', 'parser.hpp'), 'utf8');

  it('keeps the qualified name a method was written with', async () => {
    // A body written outside its class spells the class with `::`, and the file
    // holding the body may not declare the class at all. The name is kept as
    // written; the resolver matches it to a class by its last two segments.
    const parsed = await parseCppFile('src/parser.cpp', PARSER_CPP);
    const qnames = parsed.functions.map((fn) => fn.qname);
    expect(qnames).toContain('app::Parser::parse');
    expect(qnames).toContain('app::route');
  });

  it('reads a class declared in a header, and the access sections inside it', async () => {
    const declared = await parseCppFile('include/parser.hpp', PARSER_HPP);
    expect(declared.parseError).toBeUndefined();
    expect(declared.classes.map((cls) => cls.name)).toEqual(['Parser']);
    // A prototype declares a method; it does not define one, and only a body is
    // a function the graph can walk into.
    expect(declared.functions.filter((fn) => fn.name !== '__module')).toEqual([]);

    const defined = await parseCppFile(
      'reader.hpp',
      `class Reader {
 public:
  int read(const char *input) { return 0; }
 private:
  int secret() { return 1; }
};
`,
    );
    // A `class` body defaults to private and a `struct` to public, so a private
    // method must not be exported as part of the library's API.
    expect(defined.functions.filter((fn) => fn.name !== '__module').map((fn) => `${fn.name}:${fn.exported}`)).toEqual([
      'read:true',
      'secret:false',
    ]);
  });

  it('names a namespace-qualified definition by its last segment', async () => {
    const parsed = await parseCppFile(
      'src/p.cpp',
      `int app::Parser::parse(const char *input) {
  char out[8];
  strcpy(out, input);
  return 0;
}
`,
    );
    // `int app::Parser::parse(...)` is the ordinary out-of-namespace spelling.
    // Its declared name is `parse`, not the whole qualified path.
    expect(parsed.functions.filter((fn) => fn.kind !== 'module').map((fn) => fn.name)).toEqual(['parse']);
  });

  it('records a namespace-block definition and a qualified one under one name', async () => {
    const inside = await parseCppFile('src/n.cpp', `namespace N {
void f() {}
}
`);
    const outside = await parseCppFile('src/m.cpp', `void N::f() {}
`);
    // The two spellings are the same function to the linker, so they have to be
    // the same name to the resolver: a call written `N::f()` must find a
    // definition written either way.
    const names = (parsed: typeof inside): string[] =>
      parsed.functions.filter((fn) => fn.kind !== 'module').map((fn) => fn.qname);
    expect(names(inside)).toEqual(['N::f']);
    expect(names(outside)).toEqual(['N::f']);
  });

  it('records a function template once', async () => {
    const parsed = await parseCppFile(
      'src/t.cpp',
      `template <typename T>
void run(T x) {
  (void)x;
}
`,
    );
    // The template declaration wraps the definition; walking both would give
    // the function two records and the call two candidates.
    expect(parsed.functions.filter((fn) => fn.kind !== 'module').map((fn) => fn.qname)).toEqual(['run']);
  });

  it('makes a constructor and a destructor defined outside the class members of it', async () => {
    const parsed = await parseCppFile(
      'src/reader.cpp',
      `Reader::Reader(const char *in) { (void)in; }
Reader::~Reader() {}
`,
    );
    const ctor = parsed.functions.find((fn) => fn.name === 'Reader');
    const dtor = parsed.functions.find((fn) => fn.name === '~Reader');
    // A member written out of class is still a member: the class is the scope
    // before the name, and the resolver's method lookup reads that, not `kind`.
    expect([ctor?.className, ctor?.kind]).toEqual(['Reader', 'method']);
    expect([dtor?.className, dtor?.kind]).toEqual(['Reader', 'method']);
  });

  it('reads a header with the C++ grammar, because the C grammar cannot reject one', async () => {
    const header = `class Reader {
 public:
  int read(const char *input);
};
`;
    // The premise of the rule in `languages.ts`, asserted rather than assumed:
    // the C grammar parses this C++ header into a wrong tree and reports no
    // error, so no retry-on-error rule can tell the languages apart.
    const asC = await parseCFile('reader.h', header);
    expect(asC.parseError).toBeUndefined();
    expect(asC.classes).toEqual([]);
    const parsed = await parseCppFile('reader.h', header);
    expect(parsed.classes.map((cls) => cls.name)).toEqual(['Reader']);
  });
});

describe.skipIf(!HAS_SQLITE)('C and C++ in the graph', () => {
  it('counts a C tree as analysed rather than as a language nobody modelled', () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-c-walk-'));
    try {
      copyTree(SERVICE, root);
      const walk = walkRepository(root);
      expect(walk.unanalysed.filter((entry) => entry.reason === 'language_not_modelled')).toEqual([]);
      // Two headers are read by the C++ grammar, because the C grammar cannot
      // reject a C++ header and the C++ grammar reads a C one. The count is the
      // grammar that read each file, not the extension.
      expect(walk.modelled.map((file) => file.lang).sort()).toEqual(['c', 'c', 'c', 'cpp', 'cpp']);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('binds a call to a function defined in a sibling .c file through the one global namespace', async () => {
    copyTree(SERVICE, root);
    await indexTree(SERVICE);
    expect(graph.stats.internalCalls).toBe(graph.stats.resolvedInternal);
    // `decode_frame` is declared in a header and defined in another file; the
    // sink it reaches is in a third. All three are one program to the linker.
    const trace = tracer.trace({ file: 'src/payload.c', line: lineIn(fs.readFileSync(path.join(SERVICE, 'src', 'payload.c'), 'utf8'), 'printf(message)'), cwe: 'CWE-134' });
    expect(trace.state).toBe('exploitable');
    expect(trace.path.map((hop) => hop.function)).toContain('main');
  });

  it('binds a function pointer assigned to a struct field, and one passed by name', async () => {
    copyTree(SERVICE, root);
    await indexTree(SERVICE);
    const ops = fs.readFileSync(path.join(SERVICE, 'src', 'ops.c'), 'utf8');
    // `table.run(value)` reaches `run_cmd`, which shells out.
    const system = states().find((entry) => entry.file === 'src/ops.c' && entry.kind === 'command_exec');
    expect(system?.line).toBe(lineIn(ops, 'system(line)'));
    expect(system?.state).toBe('exploitable');
    // `invoke(on_line, value)` names the callback as an argument. That is an
    // edge from `invoke` to `on_line`, so the sink there is reached; the value
    // path through a parameter cannot be proven, so it is `reachable`.
    const callback = states().find((entry) => entry.file === 'src/ops.c' && entry.kind === 'buffer_overflow');
    expect(callback?.line).toBe(lineIn(ops, 'strcpy(buf, line)'));
    expect(callback?.state).toBe('reachable');
  });

  it('answers unknown, not unreachable, when a call through a value sits in reachable code', async () => {
    copyTree(SERVICE, root);
    await indexTree(SERVICE);
    // `invoke` calls `cb(value)`, and `cb` is a parameter: the site can reach any
    // function in the tree, so nothing behind it can be called unreachable.
    const unused = states().find((entry) => entry.file === 'src/payload.c' && entry.line === lineIn(fs.readFileSync(path.join(SERVICE, 'src', 'payload.c'), 'utf8'), 'strcpy(local, path)'));
    expect(unused?.state).toBe('not_analysed');
    const trace = tracer.trace({ file: 'src/payload.c', line: unused?.line ?? 0, cwe: 'CWE-787' });
    expect(trace.reason).toContain('name no function the graph can follow');
  });

  it('binds a C++ method through the receiver\'s declared type, across files', async () => {
    copyTree(CPP_SERVICE, root);
    await indexTree(CPP_SERVICE);
    expect(graph.stats.internalCalls).toBe(graph.stats.resolvedInternal);
    const parser = fs.readFileSync(path.join(CPP_SERVICE, 'src', 'parser.cpp'), 'utf8');
    const parse = states().find((entry) => entry.file === 'src/parser.cpp' && entry.line === lineIn(parser, 'strcpy(out, input)'));
    expect(parse?.state).toBe('exploitable');
    const trace = tracer.trace({ file: 'src/parser.cpp', line: parse?.line ?? 0, cwe: 'CWE-787' });
    expect(trace.path.map((hop) => hop.function)).toContain('main');
  });

  it('leaves a private method nothing calls unreachable in a C++ tree', async () => {
    copyTree(CPP_SERVICE, root);
    await indexTree(CPP_SERVICE);
    const parser = fs.readFileSync(path.join(CPP_SERVICE, 'src', 'parser.cpp'), 'utf8');
    // `strcpy(out, input)` is written twice, once in `parse` and once in
    // `retry`; the second one is the one nothing calls.
    const lines = parser.split('\n');
    const signature = lines.findIndex((entry) => entry.includes('int Parser::retry'));
    const at = lines.findIndex((entry, index) => index > signature && entry.includes('strcpy(out, input)')) + 1;
    const trace = tracer.trace({ file: 'src/parser.cpp', line: at, cwe: 'CWE-787' });
    expect(trace.state).toBe('unreachable');
    expect(trace.reason).toContain('app::Parser::retry');
    expect(states().find((entry) => entry.file === 'src/parser.cpp' && entry.line === at)?.state).toBe('unreachable');
  });

  it('binds a C++ function pointer held in a struct, and the sink behind it', async () => {
    copyTree(CPP_SERVICE, root);
    await indexTree(CPP_SERVICE);
    const relay = fs.readFileSync(path.join(CPP_SERVICE, 'src', 'relay.cpp'), 'utf8');
    const sink = states().find((entry) => entry.file === 'src/relay.cpp' && entry.line === lineIn(relay, 'strcpy(slot, payload)'));
    expect(sink?.state).toBe('exploitable');
  });

  it('makes a library\'s exported symbols the entries, and never calls their arguments attacker input', async () => {
    copyTree(LIBRARY, root);
    await indexTree(LIBRARY);
    const details = graph.entries.map((entry) => entry.detail).sort();
    expect(details).toEqual(['library export api_copy', 'library export api_init']);
    // `api_copy`'s argument is the caller's, and the caller is not in this tree.
    // Reachability applies; a proven injection does not.
    for (const entry of graph.entries) expect(entry.paramsTainted).toBe(false);
    const source = fs.readFileSync(path.join(LIBRARY, 'lib', 'string_copy.c'), 'utf8');
    const all = states();
    const reached = all.find((entry) => entry.line === lineIn(source, 'strcpy(dst, src)'));
    expect(reached?.state).toBe('reachable');
    const detached = all.find((entry) => entry.line === lineIn(source, 'strcpy(small, src)'));
    expect(detached?.state).toBe('unreachable');
  });

  it('does not treat an exported symbol as an entry when the tree has a main', async () => {
    copyTree(SERVICE, root);
    await indexTree(SERVICE);
    expect(graph.entries.map((entry) => entry.detail)).toEqual(['main(argc, argv)']);
  });

  it('leaves a name two files define unresolved rather than binding one of them', async () => {
    fs.mkdirSync(path.join(root, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(root, 'src', 'a.c'),
      `void shared(const char *value);
int main(int argc, char **argv) {
  shared(argv[1]);
  return 0;
}
`,
    );
    fs.writeFileSync(
      path.join(root, 'src', 'b.c'),
      `#include <string.h>
void shared(const char *value) {
  char buf[4];
  strcpy(buf, value);
}
`,
    );
    fs.writeFileSync(
      path.join(root, 'src', 'c.c'),
      `#include <string.h>
void shared(const char *value) {
  char buf[4];
  strcpy(buf, value);
}
`,
    );
    const dbPath = path.join(root, '.arniko', 'graph.db');
    await buildIndex({ root, dbPath, full: true });
    const store = new GraphStore(dbPath);
    try {
      graph = store.loadGraph(root);
    } finally {
      store.close();
    }
    tracer = new Tracer(graph);
    const unresolved = (graph.unresolved ?? []).find((item) => item.call.calleeText === 'shared');
    expect(unresolved?.candidates).toHaveLength(2);
    // The sink may be behind either definition, and the call site says which
    // file is not. Both sinks answer unknown, and neither answers unreachable.
    expect(states().map((entry) => entry.state)).toEqual(['not_analysed', 'not_analysed']);
  });

  it('does not bind a static function from another file', async () => {
    fs.mkdirSync(path.join(root, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(root, 'src', 'main.c'),
      `int helper(const char *value);
int main(int argc, char **argv) {
  return helper(argv[1]);
}
`,
    );
    fs.writeFileSync(
      path.join(root, 'src', 'helper.c'),
      `#include <string.h>
static int helper(const char *value) {
  char buf[4];
  strcpy(buf, value);
  return 0;
}
`,
    );
    const dbPath = path.join(root, '.arniko', 'graph.db');
    await buildIndex({ root, dbPath, full: true });
    const store = new GraphStore(dbPath);
    try {
      graph = store.loadGraph(root);
    } finally {
      store.close();
    }
    tracer = new Tracer(graph);
    expect(graph.entries.map((entry) => entry.detail)).toEqual(['main(argc, argv)']);
    // `helper` is static: another translation unit cannot call it, so the call
    // in `main.c` is not this function. The sink behind it stays unknown
    // because the call site names a function the graph could not place.
    const unresolved = (graph.unresolved ?? []).find((item) => item.call.calleeText === 'helper');
    expect(unresolved).toBeDefined();
    expect(states().map((entry) => entry.state)).toEqual(['not_analysed']);
  });

  it('treats a qualified call as a name, so one std:: call does not make every absence unknown', async () => {
    fs.mkdirSync(path.join(root, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(root, 'src', 'app.cpp'),
      `#include <cstring>

static void never(const char *p) {
  char b[4];
  strcpy(b, p);
}

int main(int argc, char **argv) {
  unsigned long n = std::strlen(argv[1]);
  return (int)n;
}
`,
    );
    const dbPath = path.join(root, '.arniko', 'graph.db');
    await buildIndex({ root, dbPath, full: true });
    const store = new GraphStore(dbPath);
    try {
      graph = store.loadGraph(root);
    } finally {
      store.close();
    }
    tracer = new Tracer(graph);
    // `std::strlen` names a function; it is not a field holding a pointer. Read
    // as a call through a value it would be an open site, and every absence
    // claim in the tree would answer unknown.
    expect((graph.unresolved ?? []).map((item) => item.call.calleeText)).toEqual([]);
    expect(states().map((entry) => entry.state)).toEqual(['unreachable']);
  });

  it('binds a method called on a member object of its own class', async () => {
    fs.mkdirSync(path.join(root, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(root, 'src', 'server.hpp'),
      `class Parser {
 public:
  int parse(const char *input);
};

class Server {
 public:
  int run(const char *input);

 private:
  Parser parser;
};
`,
    );
    fs.writeFileSync(
      path.join(root, 'src', 'server.cpp'),
      `#include "server.hpp"

#include <cstring>

int Parser::parse(const char *input) {
  char out[8];
  strcpy(out, input);
  return 0;
}

int Server::run(const char *input) {
  return parser.parse(input);
}
`,
    );
    fs.writeFileSync(
      path.join(root, 'src', 'boot.cpp'),
      `#include "server.hpp"

int main(int argc, char **argv) {
  Server server;
  return server.run(argv[1]);
}
`,
    );
    const dbPath = path.join(root, '.arniko', 'graph.db');
    await buildIndex({ root, dbPath, full: true });
    const store = new GraphStore(dbPath);
    try {
      graph = store.loadGraph(root);
    } finally {
      store.close();
    }
    tracer = new Tracer(graph);
    // `parser` is a member of `Server`, declared where no function body runs.
    // Its type is what binds `parser.parse(...)`, and without it the route from
    // main through `Server::run` is lost.
    expect((graph.unresolved ?? []).map((item) => item.call.calleeText)).toEqual([]);
    const body = fs.readFileSync(path.join(root, 'src', 'server.cpp'), 'utf8');
    const trace = tracer.trace({ file: 'src/server.cpp', line: lineIn(body, 'strcpy(out, input)'), cwe: 'CWE-787' });
    expect(trace.state).toBe('exploitable');
    expect(trace.path.map((hop) => hop.function)).toContain('Parser::parse');
    expect(graph.callEdges.some((edge) => edge.callee === 'Server::run' || graph.fns.get(edge.callee)?.name === 'run')).toBe(
      true,
    );
  });

  it('seeds no name in a C++ file, whatever its extension', async () => {
    fs.mkdirSync(path.join(root, 'lib'), { recursive: true });
    // A header-only library with no `main`, so the export is the entry. `req`
    // is a C++ identifier here, not a request object: seeding taint by that
    // name would call this a proven injection. `.hh`, `.ipp` and `.tpp` are the
    // extensions a hand-written pattern missed.
    for (const extension of ['.hh', '.ipp']) {
      const dir = path.join(root, extension.slice(1));
      fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(
        path.join(dir, `api${extension}`),
        `#include <cstring>

void handle(const char *req) {
  char out[4];
  strcpy(out, req);
}
`,
      );
    }
    const dbPath = path.join(root, '.arniko', 'graph.db');
    await buildIndex({ root, dbPath, full: true });
    const store = new GraphStore(dbPath);
    try {
      graph = store.loadGraph(root);
    } finally {
      store.close();
    }
    tracer = new Tracer(graph);
    expect(states().map((entry) => entry.state)).toEqual(['reachable', 'reachable']);
  });

  it('binds a static inline helper in a header the file includes', async () => {
    fs.mkdirSync(path.join(root, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(root, 'src', 'util.h'),
      `#ifndef UTIL_H
#define UTIL_H

#include <string.h>

static inline void copy_name(char *dst, const char *src) {
  strcpy(dst, src);
}

#endif
`,
    );
    fs.writeFileSync(
      path.join(root, 'src', 'main.c'),
      `#include "util.h"

int main(int argc, char **argv) {
  char name[8];
  copy_name(name, argv[1]);
  return 0;
}
`,
    );
    const dbPath = path.join(root, '.arniko', 'graph.db');
    await buildIndex({ root, dbPath, full: true });
    const store = new GraphStore(dbPath);
    try {
      graph = store.loadGraph(root);
    } finally {
      store.close();
    }
    tracer = new Tracer(graph);
    // After preprocessing the helper is in the same translation unit, so this
    // is the caller's own code and not another file's private function.
    const trace = tracer.trace({ file: 'src/util.h', line: 7, cwe: 'CWE-787' });
    expect(trace.state).toBe('exploitable');
    expect(trace.path.map((hop) => hop.function)).toContain('main');
  });

  it('reports a C++ header it could not read rather than reading it as C', async () => {
    // A class the C++ grammar read, and a K&R function it rejected. The C
    // grammar accepts the whole file without an error and drops the class, so a
    // retry on any error would replace a partly-read C++ header with a wrong
    // tree and call the result analysed.
    const mixed = `class Reader {
 public:
  int read(const char *input);
};

int add(a, b)
int a;
int b;
{
  return a + b;
}
`;
    const parsed = await parseCHeaderFile('mixed.h', mixed);
    expect(parsed.parseError).toBe('syntax errors present');
    expect(parsed.classes.map((cls) => cls.name)).toEqual(['Reader']);
  });

  it('binds a class-qualified call to a method defined in another file, both spellings', async () => {
    for (const [label, body] of [
      [
        'written at global scope',
        `int app::Util::copy(const char *input) {
  char out[8];
  strcpy(out, input);
  return 0;
}
`,
      ],
      [
        'written inside its namespace',
        `namespace app {
int Util::copy(const char *input) {
  char out[8];
  strcpy(out, input);
  return 0;
}
}
`,
      ],
    ] as const) {
      fs.rmSync(root, { recursive: true, force: true });
      fs.mkdirSync(path.join(root, 'include'), { recursive: true });
      fs.mkdirSync(path.join(root, 'src'), { recursive: true });
      fs.writeFileSync(
        path.join(root, 'include', 'util.hpp'),
        `namespace app {
class Util {
 public:
  static int copy(const char *input);
};
}
`,
      );
      fs.writeFileSync(path.join(root, 'src', 'u.cpp'), `#include "util.hpp"\n\n#include <cstring>\n\n${body}`);
      fs.writeFileSync(
        path.join(root, 'src', 'main.cpp'),
        `#include "util.hpp"\n\nint main(int argc, char **argv) {\n  return app::Util::copy(argv[1]);\n}\n`,
      );
      const dbPath = path.join(root, '.arniko', 'graph.db');
      await buildIndex({ root, dbPath, full: true });
      const store = new GraphStore(dbPath);
      try {
        graph = store.loadGraph(root);
      } finally {
        store.close();
      }
      tracer = new Tracer(graph);
      // `app::Util::copy` names a repository function. A qualified call the
      // graph cannot bind must never be read as external code while a function
      // of that name exists here: the site would vanish and the sink behind it
      // would answer `unreachable`.
      expect(graph.callEdges.length, label).toBeGreaterThan(0);
      expect(states().map((entry) => entry.state), label).toEqual(['exploitable']);
    }
  });

  it('leaves a method two classes claim unresolved instead of picking one', async () => {
    fs.mkdirSync(path.join(root, 'src'), { recursive: true });
    const duplicate = (namespace: string): string => `#include <cstring>

namespace ${namespace} {
class P {
 public:
  int run(const char *input);
};
int P::run(const char *input) {
  char out[4];
  strcpy(out, input);
  return 0;
}
}
`;
    // `b` sorts first, so a first-match fallback binds `b::P::run` for a call
    // that names `a::P`.
    fs.writeFileSync(path.join(root, 'src', 'aa.cpp'), duplicate('b'));
    fs.writeFileSync(path.join(root, 'src', 'zz.cpp'), duplicate('a'));
    fs.writeFileSync(
      path.join(root, 'src', 'main.cpp'),
      `namespace a {
class P {
 public:
  int run(const char *input);
};
}

int main(int argc, char **argv) {
  a::P parser;
  parser.run(argv[1]);
  return 0;
}
`,
    );
    const dbPath = path.join(root, '.arniko', 'graph.db');
    await buildIndex({ root, dbPath, full: true });
    const store = new GraphStore(dbPath);
    try {
      graph = store.loadGraph(root);
    } finally {
      store.close();
    }
    tracer = new Tracer(graph);
    // `a::P` declares `run`, and so does `b::P`. `parser` is `a::P`, so the
    // exact qualified name decides. A first-match fallback bound `a::P` or
    // `b::P` by file order and then reported the other one unreachable.
    const bound = graph.callEdges.map((edge) => graph.fns.get(edge.callee)?.qname).filter(Boolean);
    expect(bound).toEqual(['a::P::run']);
    expect(states().find((entry) => entry.file === 'src/zz.cpp')?.state).toBe('exploitable');
    expect(states().find((entry) => entry.file === 'src/aa.cpp')?.state).toBe('unreachable');
  });

  it('resolves an unqualified parameter type by the namespace the call sits in', async () => {
    fs.mkdirSync(path.join(root, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(root, 'src', 'a.cpp'),
      `#include <cstring>

namespace a {
class P {
 public:
  int run(const char *input);
};
int P::run(const char *input) {
  char out[4];
  strcpy(out, input);
  return 0;
}
int go(P *p, const char *input) {
  return p->run(input);
}
}
`,
    );
    fs.writeFileSync(
      path.join(root, 'src', 'b.cpp'),
      `#include <cstring>

namespace b {
class P {
 public:
  int run(const char *input);
};
int P::run(const char *input) {
  char out[4];
  strcpy(out, input);
  return 0;
}
}
`,
    );
    fs.writeFileSync(
      path.join(root, 'src', 'main.cpp'),
      `namespace a {
class P {
 public:
  int run(const char *input);
};
int go(P *p, const char *input);
}

int main(int argc, char **argv) {
  a::P parser;
  return a::go(&parser, argv[1]);
}
`,
    );
    const dbPath = path.join(root, '.arniko', 'graph.db');
    await buildIndex({ root, dbPath, full: true });
    const store = new GraphStore(dbPath);
    try {
      graph = store.loadGraph(root);
    } finally {
      store.close();
    }
    tracer = new Tracer(graph);
    // `P` is written without its namespace, and two classes are called `P`. C++
    // resolves the name in the enclosing namespace first, so the call is
    // `a::P::run` and the other class's sink is not on any route.
    const bound = graph.callEdges.map((edge) => graph.fns.get(edge.callee)?.qname);
    expect(bound).toContain('a::P::run');
    expect(bound).not.toContain('b::P::run');
    expect(states().find((entry) => entry.file === 'src/a.cpp')?.state).toBe('exploitable');
    expect(states().find((entry) => entry.file === 'src/b.cpp')?.state).toBe('unreachable');
  });

  it('binds a method inherited from a base class this file declares', async () => {
    fs.mkdirSync(path.join(root, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(root, 'src', 'derived.cpp'),
      `#include <cstring>

class Base {
 public:
  int run(const char *input);
};

class Derived : public Base {};

int Base::run(const char *input) {
  char out[4];
  strcpy(out, input);
  return 0;
}

int main(int argc, char **argv) {
  Derived derived;
  return derived.run(argv[1]);
}
`,
    );
    const dbPath = path.join(root, '.arniko', 'graph.db');
    await buildIndex({ root, dbPath, full: true });
    const store = new GraphStore(dbPath);
    try {
      graph = store.loadGraph(root);
    } finally {
      store.close();
    }
    tracer = new Tracer(graph);
    // `Derived` declares no `run`; its base does. The class chain is the only
    // place the answer is.
    expect(graph.callEdges.map((edge) => graph.fns.get(edge.callee)?.qname)).toEqual(['Base::run']);
    expect(states().map((entry) => entry.state)).toEqual(['exploitable']);
  });

  it('leaves an unqualified receiver with two claiming classes undefined', async () => {
    fs.mkdirSync(path.join(root, 'src'), { recursive: true });
    const duplicate = (namespace: string): string => `#include <cstring>

namespace ${namespace} {
class P {
 public:
  int run(const char *input);
};
int P::run(const char *input) {
  char out[4];
  strcpy(out, input);
  return 0;
}
}
`;
    fs.writeFileSync(path.join(root, 'src', 'aa.cpp'), duplicate('b'));
    fs.writeFileSync(path.join(root, 'src', 'zz.cpp'), duplicate('a'));
    fs.writeFileSync(
      path.join(root, 'src', 'main.cpp'),
      `class P {
 public:
  int run(const char *input);
};

int main(int argc, char **argv) {
  P plain;
  return plain.run(argv[1]);
}
`,
    );
    const dbPath = path.join(root, '.arniko', 'graph.db');
    await buildIndex({ root, dbPath, full: true });
    const store = new GraphStore(dbPath);
    try {
      graph = store.loadGraph(root);
    } finally {
      store.close();
    }
    tracer = new Tracer(graph);
    // `P` here is the file's own `P`, and two other classes share the name. The
    // resolver may not choose, so the sinks answer unknown rather than claiming
    // a route through the wrong class or an absence for the right one.
    expect(graph.callEdges.filter((edge) => !edge.inferred)).toEqual([]);
    expect(states().map((entry) => entry.state)).toEqual(['not_analysed', 'not_analysed']);
  });

  it('does not treat a qualified constructor call as a name that went missing', async () => {
    fs.mkdirSync(path.join(root, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(root, 'src', 'box.cpp'),
      `#include <cstring>

namespace app {
class Box {
 public:
  explicit Box(const char *value);
  int width;
};
Box::Box(const char *value) : width(0) {
  (void)value;
}
}

static void never_called(const char *value) {
  char out[4];
  strcpy(out, value);
}

int main(int argc, char **argv) {
  app::Box box = app::Box(argv[1]);
  return box.width + argc;
}
`,
    );
    const dbPath = path.join(root, '.arniko', 'graph.db');
    await buildIndex({ root, dbPath, full: true });
    const store = new GraphStore(dbPath);
    try {
      graph = store.loadGraph(root);
    } finally {
      store.close();
    }
    tracer = new Tracer(graph);
    // `app::Box(...)` names a class the repository declares. Read as a missing
    // function it became an open site, and every absence claim in the file
    // turned into unknown because of a constructor call.
    expect((graph.unresolved ?? []).map((item) => item.call.calleeText)).toEqual([]);
    expect(states().map((entry) => entry.state)).toEqual(['unreachable']);
  });

  it('answers unknown when a qualified call names a class the repository does not declare', async () => {
    fs.mkdirSync(path.join(root, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(root, 'src', 'a.cpp'),
      `#include <cstring>

namespace a {
class P {
 public:
  static int run(const char *input);
};
int P::run(const char *input) {
  char out[4];
  strcpy(out, input);
  return 0;
}
}
`,
    );
    fs.writeFileSync(
      path.join(root, 'src', 'main.cpp'),
      `int main(int argc, char **argv) {
  return zz::P::run(argv[1]);
}
`,
    );
    const dbPath = path.join(root, '.arniko', 'graph.db');
    await buildIndex({ root, dbPath, full: true });
    const store = new GraphStore(dbPath);
    try {
      graph = store.loadGraph(root);
    } finally {
      store.close();
    }
    tracer = new Tracer(graph);
    // `zz::P::run` does not exist, and `run` does. The site cannot be read as
    // external code while the repository defines a function of that name, so it
    // is an open site and the sink behind it is unknown, not unreachable.
    expect((graph.unresolved ?? []).map((item) => item.call.calleeText)).toEqual(['zz::P::run']);
    expect(states().map((entry) => entry.state)).toEqual(['not_analysed']);
  });

  it('reads a K&R header with the C grammar when the C++ one cannot', async () => {
    const legacy = `int add(a, b)
int a;
int b;
{
  return a + b;
}
`;
    const parsed = await parseCFile('legacy.h', legacy);
    expect(parsed.parseError).toBeUndefined();
    // The C++ grammar rejects K&R parameter declarations, so a header is read
    // with it first and with C second, and recorded under the grammar that read
    // it whole.
    const asHeader = await parseCHeaderFile('legacy.h', legacy);
    expect(asHeader.parseError).toBeUndefined();
    expect(asHeader.lang).toBe('c');
    expect(asHeader.functions.filter((fn) => fn.kind !== 'module').map((fn) => fn.name)).toEqual(['add']);
  });

  it('maps a scanner finding\'s CWE onto the sink at its line', async () => {
    copyTree(SERVICE, root);
    await indexTree(SERVICE);
    const main = fs.readFileSync(path.join(SERVICE, 'src', 'main.c'), 'utf8');
    const trace = tracer.trace({ file: 'src/main.c', line: lineIn(main, 'strcpy(line, argv[1])'), cwe: 'CWE-787' });
    expect(trace.sink?.kind).toBe('buffer_overflow');
    const asContract = reachabilityFromTrace(trace, 'analysis_c');
    expect(asContract.status).toBe('analysed');
    if (asContract.status === 'analysed') {
      expect(asContract.reachable).toBe(true);
      expect(asContract.sinkConfirmed).toBe(true);
      expect(asContract.path.length).toBeGreaterThan(1);
    }
  });

  it('answers not_modelled for a weakness class no sink kind covers', async () => {
    copyTree(LIBRARY, root);
    await indexTree(LIBRARY);
    const library = fs.readFileSync(path.join(LIBRARY, 'lib', 'string_copy.c'), 'utf8');
    const trace = tracer.trace({ file: 'lib/string_copy.c', line: lineIn(library, 'free(block)'), cwe: 'CWE-416' });
    // `free` is not a sink in this table. Lifetime defects — use after free,
    // double free — need the object's lifetime, and a name match cannot supply
    // one. No sink means no path and nothing excluded, which is `not_modelled`.
    expect(trace.state).toBe('not_modelled');
    expect(trace.reason).toContain('no sink kind for CWE-416');
  });

  it('re-derives the C edges when the resolver version moves', async () => {
    copyTree(SERVICE, root);
    const dbPath = path.join(root, '.arniko', 'graph.db');
    await buildIndex({ root, dbPath, full: true });

    // The state of an index written by the resolver before it bound C: the
    // derived rows are there, produced by a resolver that did not make these
    // edges, and the signature has to notice.
    const nodeRequire = createRequire(import.meta.url);
    const { DatabaseSync } = nodeRequire('node:sqlite') as {
      DatabaseSync: new (file: string) => { exec(sql: string): void; close(): void };
    };
    const raw = new DatabaseSync(dbPath);
    raw.exec('DELETE FROM call_edge');
    raw.exec("DELETE FROM meta WHERE key = 'resolver_signature'");
    raw.exec("INSERT INTO meta(key, value) VALUES ('resolver_signature', 'resolver-v8|unique|')");
    raw.close();

    const rebuilt = await buildIndex({ root, dbPath });
    expect(rebuilt.reparsed).toBe(0);
    const store = new GraphStore(dbPath);
    try {
      graph = store.loadGraph(root);
    } finally {
      store.close();
    }
    tracer = new Tracer(graph);
    expect(graph.callEdges.length).toBeGreaterThan(0);
    const ops = fs.readFileSync(path.join(SERVICE, 'src', 'ops.c'), 'utf8');
    const system = states().find((entry) => entry.file === 'src/ops.c' && entry.line === lineIn(ops, 'system(line)'));
    expect(system?.state).toBe('exploitable');
  });
});

describe.skipIf(!HAS_SQLITE)('C++ depth: the edges a name has to keep', () => {
  it('binds a qualified call to a function defined inside its namespace block', async () => {
    writeTree({
      'src/n.hpp': `namespace N {
void f(const char *in);
}
`,
      'src/n.cpp': `#include "n.hpp"
#include <cstring>
namespace N {
void f(const char *in) {
  char b[4];
  strcpy(b, in);
}
}
`,
      'src/main.cpp': `#include "n.hpp"
int main(int argc, char **argv) {
  N::f(argv[1]);
  return 0;
}
`,
    });
    await indexRoot();
    const source = fs.readFileSync(path.join(root, 'src', 'n.cpp'), 'utf8');
    const trace = tracer.trace({ file: 'src/n.cpp', line: lineIn(source, 'strcpy(b, in)'), cwe: 'CWE-787' });
    // `N::f` is a call to the function the namespace block defines, and the
    // argument crosses the namespace boundary like any other call.
    expect(trace.state).toBe('exploitable');
    expect(trace.path.map((hop) => hop.function)).toContain('N::f');
  });

  it('reaches a sink inside a constructor from a default construction', async () => {
    writeTree({
      'src/reader.hpp': `class Reader {
 public:
  Reader();
};
`,
      'src/reader.cpp': `#include "reader.hpp"
#include <cstring>
Reader::Reader() {
  char b[4];
  strcpy(b, "d");
}
`,
      'src/main.cpp': `#include "reader.hpp"
int main(int argc, char **argv) {
  Reader r;
  return argc;
}
`,
    });
    await indexRoot();
    const source = fs.readFileSync(path.join(root, 'src', 'reader.cpp'), 'utf8');
    const trace = tracer.trace({ file: 'src/reader.cpp', line: lineIn(source, 'strcpy(b, "d")'), cwe: 'CWE-787' });
    // `Reader r;` runs the constructor. A declaration is not a call in the
    // grammar, so without a call record the constructor has no caller and its
    // sink answers unreachable however plainly the program builds the object.
    expect(trace.state).toBe('reachable');
    expect(trace.path.map((hop) => hop.function)).toContain('Reader::Reader');
  });

  it('reaches a constructor through new, with the argument it was given', async () => {
    writeTree({
      'src/reader.hpp': `class Reader {
 public:
  Reader(const char *in);
};
`,
      'src/reader.cpp': `#include "reader.hpp"
#include <cstring>
Reader::Reader(const char *in) {
  char b[4];
  strcpy(b, in);
}
`,
      'src/main.cpp': `#include "reader.hpp"
int main(int argc, char **argv) {
  Reader *r = new Reader(argv[1]);
  (void)r;
  return argc;
}
`,
    });
    await indexRoot();
    const source = fs.readFileSync(path.join(root, 'src', 'reader.cpp'), 'utf8');
    const trace = tracer.trace({ file: 'src/reader.cpp', line: lineIn(source, 'strcpy(b, in)'), cwe: 'CWE-787' });
    // A `new` expression is a construction too, and its arguments are the
    // constructor's arguments: dropping them loses the value path as well as
    // the edge.
    expect(trace.state).toBe('exploitable');
  });

  it('binds this->read to the method of the class the body belongs to', async () => {
    writeTree({
      'src/a.cpp': `#include <cstring>
namespace a {
class P {
 public:
  int read(const char *in) { return 0; }
  int run(const char *in) { return this->read(in); }
};
}
`,
      'src/b.cpp': `#include <cstring>
namespace b {
class P {
 public:
  int read(const char *in) {
    char b[4];
    strcpy(b, in);
    return 0;
  }
};
}
`,
      'src/main.cpp': `namespace a {
class P {
 public:
  int run(const char *in);
};
}
int main(int argc, char **argv) {
  a::P p;
  return p.run(argv[1]);
}
`,
    });
    await indexRoot();
    const bound = graph.callEdges.map((edge) => graph.fns.get(edge.callee)?.qname);
    // `this` is `a::P`, and `b::P` has a `read` too. A lookup that keeps only
    // the simple class name has two answers and picks neither, which leaves the
    // right one unplaced.
    expect(bound).toContain('a::P.read');
    expect(bound).not.toContain('b::P.read');
    expect(states().find((entry) => entry.file === 'src/b.cpp')?.state).toBe('unreachable');
  });

  it('follows this-> to a method the base class declares in another file', async () => {
    writeTree({
      'src/a.hpp': `class Base {
 public:
  int read(const char *in);
};
class Derived : public Base {
 public:
  int run(const char *in);
};
`,
      'src/a.cpp': `#include "a.hpp"
#include <cstring>
int Base::read(const char *in) {
  char b[4];
  strcpy(b, in);
  return 0;
}
int Derived::run(const char *in) {
  return this->read(in);
}
`,
      'src/main.cpp': `#include "a.hpp"
int main(int argc, char **argv) {
  Derived d;
  return d.run(argv[1]);
}
`,
    });
    await indexRoot();
    const source = fs.readFileSync(path.join(root, 'src', 'a.cpp'), 'utf8');
    const trace = tracer.trace({ file: 'src/a.cpp', line: lineIn(source, 'strcpy(b, in)'), cwe: 'CWE-787' });
    // `read` is not `Derived`'s own method; the base chain is in the header, and
    // the body's file declares neither class.
    expect(trace.state).toBe('exploitable');
    expect(trace.path.map((hop) => hop.function)).toContain('Base::read');
  });

  it('binds an instantiated member function template', async () => {
    writeTree({
      'src/t.hpp': `class R {
 public:
  template <typename T>
  void run(T x);
};
`,
      'src/t.cpp': `#include "t.hpp"
#include <cstring>
template <typename T>
void R::run(T x) {
  char b[4];
  strcpy(b, x);
}
`,
      'src/main.cpp': `#include "t.hpp"
int main(int argc, char **argv) {
  R r;
  r.run<int>(argc);
  return 0;
}
`,
    });
    await indexRoot();
    const source = fs.readFileSync(path.join(root, 'src', 't.cpp'), 'utf8');
    const trace = tracer.trace({ file: 'src/t.cpp', line: lineIn(source, 'strcpy(b, x)'), cwe: 'CWE-787' });
    // The call is spelled `run<int>`; the definition is `run`. The template
    // arguments are not part of the name the repository defines.
    expect(trace.state).toBe('exploitable');
    expect(trace.path.map((hop) => hop.function)).toContain('R::run');
  });

  it('binds a call to a class template method defined in another file', async () => {
    writeTree({
      'src/t.hpp': `template <typename T>
class Reader {
 public:
  int read(const T *in);
};
`,
      'src/t.cpp': `#include "t.hpp"
#include <cstring>
template <typename T>
int Reader<T>::read(const T *in) {
  char b[4];
  strcpy(b, in);
  return 0;
}
`,
      'src/main.cpp': `#include "t.hpp"
int main(int argc, char **argv) {
  Reader<char> r;
  return r.read(argv[1]);
}
`,
    });
    await indexRoot();
    const source = fs.readFileSync(path.join(root, 'src', 't.cpp'), 'utf8');
    const trace = tracer.trace({ file: 'src/t.cpp', line: lineIn(source, 'strcpy(b, in)'), cwe: 'CWE-787' });
    // The header declares `Reader<T>::read` and the source defines it. The
    // class segment carries the template argument only in one of the two
    // spellings, so the name has to be read with it removed.
    expect(trace.state).toBe('exploitable');
  });
});
