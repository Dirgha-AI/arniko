/**
 * Swift in the code graph.
 *
 * The claim this file checks is the one the gap register asks for: a Swift
 * repository gets the same six-state treatment as every other modelled
 * language, and a file the graph reads is never reported as a file it skipped.
 * The fixture trees are committed rather than written inline, because half of
 * what is tested is the walk: `.swift` files must be counted as analysed.
 *
 * Five things are pinned here, and each one is a way the analysis could lose an
 * edge and answer `unreachable` on a sink something reaches:
 *
 * - a Vapor route's handler, named by a label and declared as a method of the
 *   class that registered it;
 * - a method on a type declared in another file of the same module, which no
 *   import names because Swift has none between its own files;
 * - an app delegate as the process start, and a library's public functions as
 *   the entries when the tree has no start;
 * - the argument label that decides whether `Data(contentsOf:)` is a read, and
 *   the assignment that carries a `Process`'s command;
 * - and the closure a route or a `map` receives, which is a function with an
 *   owner of its own.
 *
 * Every state assertion names the fixture and the line it is about, so a
 * failure says which behaviour moved rather than only that a count changed.
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildIndex, walkRepository } from '../../src/graph/indexer.js';
import { GraphStore } from '../../src/graph/store.js';
import { Tracer } from '../../src/graph/trace.js';
import { parseSwiftFile } from '../../src/graph/parse/swift.js';
import type { Graph } from '../../src/graph/types.js';

const FIXTURES = path.join(__dirname, '..', 'fixtures', 'graph');
const SERVICE = path.join(FIXTURES, 'swift-service');
const LIBRARY = path.join(FIXTURES, 'swift-library');
const APP = path.join(FIXTURES, 'swift-app');
const CLI = path.join(FIXTURES, 'swift-cli');
const CLI_ARGV = path.join(FIXTURES, 'swift-cli-argv');
const RUNNER = path.join(FIXTURES, 'swift-runner');
const TARGETS = path.join(FIXTURES, 'swift-targets');
const INLINE = path.join(FIXTURES, 'swift-inline');
const HELPER = path.join(FIXTURES, 'swift-helper');
const MODULES = path.join(FIXTURES, 'swift-modules');
const ROUTES = path.join(FIXTURES, 'swift-routes');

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
  fs.cpSync(fixture, root, { recursive: true });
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

beforeEach(() => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-swift-'));
});

afterEach(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

describe('the Swift extractor', () => {
  it('reads a process launch as the assignment that carries the command, not the call to run', async () => {
    const source = `import Foundation
func backup(_ name: String) throws {
    let task = Process()
    task.launchPath = "/bin/sh"
    task.arguments = ["-c", "tar czf backup.tgz " + name]
    try task.run()
}

func fixedBackup() throws {
    let task = Process()
    task.launchPath = "/bin/sh"
    task.arguments = ["-c", "tar czf backup.tgz ./data"]
    try task.run()
}
`;
    const parsed = await parseSwiftFile('Backup.swift', source);
    const launches = parsed.sinks.filter((sink) => sink.kind === 'command_exec');
    // The value is in `arguments`; `launchPath` and `run()` carry none. A sink
    // on the literal list in `fixedBackup` would flag every process a program
    // starts with a command it wrote itself.
    expect(launches.map((sink) => sink.line)).toEqual([lineIn(source, 'task.arguments = ["-c", "tar czf backup.tgz " + name]')]);
    expect(launches[0]?.cwe).toBe('CWE-78');
    expect(launches[0]?.args.refs.some((ref) => ref.endsWith('::name'))).toBe(true);
  });

  it('reads an argument label as part of the callee, so a read is not an allocation', async () => {
    const source = `import Foundation
func load(_ name: String) throws -> Data {
    return try Data(contentsOf: URL(fileURLWithPath: name))
}

func allocate(_ size: Int) -> Data {
    return Data(count: size)
}
`;
    const parsed = await parseSwiftFile('Files.swift', source);
    const reads = parsed.sinks.filter((sink) => sink.kind === 'fs_read');
    expect(reads.map((sink) => sink.line)).toEqual([lineIn(source, 'Data(contentsOf:')]);
    expect(parsed.sinks.filter((sink) => sink.text === 'Data' && sink.line === lineIn(source, 'Data(count:'))).toEqual([]);
  });

  it('marks an interpolated or concatenated string as built, so it is not a constant', async () => {
    const source = `import Foundation
func find(_ term: String, _ db: Database) throws {
    let a = try db.execute("SELECT * FROM items WHERE name = '\\(term)'")
    let b = try db.execute("SELECT * FROM items WHERE name = '" + term + "'")
    let c = try db.execute("SELECT count(*) FROM items")
}
`;
    const parsed = await parseSwiftFile('Query.swift', source);
    const sinks = parsed.sinks.filter((sink) => sink.kind === 'sql_injection');
    expect(sinks).toHaveLength(3);
    expect(sinks[0]?.args.built).toBe(true);
    expect(sinks[1]?.args.built).toBe(true);
    expect(sinks[2]?.args.built).toBeUndefined();
    expect(sinks[2]?.args.refs).toEqual([]);
  });

  it('records a closure as a function of its own, so its sink has an owner', async () => {
    const source = `import Foundation
func each(_ items: [String]) {
    items.forEach { item in
        try? run(item)
    }
}
func run(_ command: String) {
    let task = Process()
    task.launchPath = "/bin/sh"
    task.arguments = ["-c", command]
    try? task.run()
}
`;
    const parsed = await parseSwiftFile('Each.swift', source);
    const anon = parsed.functions.filter((fn) => fn.qname.startsWith('<anon@'));
    expect(anon).toHaveLength(1);
    expect(parsed.callbacks.some((edge) => edge.callee === anon[0]?.id)).toBe(true);
    expect(parsed.calls.some((call) => call.caller === anon[0]?.id && call.calleeText === 'run')).toBe(true);
  });

  it('keys a process to the function that built it, so a same-named value is not a command', async () => {
    const source = `import Foundation
func run(_ command: String) {
    let task = Process()
    task.launchPath = "/bin/sh"
    task.arguments = ["-c", command]
    try? task.run()
}

struct Task {
    var arguments: [String] = []
}

func updateValues(_ values: [String]) {
    var task = Task()
    task.arguments = values
}
`;
    const parsed = await parseSwiftFile('Tasks.swift', source);
    const launches = parsed.sinks.filter((sink) => sink.kind === 'command_exec');
    // `task.arguments` on a struct is a field write. Only the value that came
    // from a `Process` in its own function is a command.
    expect(launches.map((sink) => sink.line)).toEqual([lineIn(source, 'task.arguments = ["-c", command]')]);
  });

  it('reads a FileManager call but not a same-named method on another type', async () => {
    const source = `import Foundation
struct Cache {
    func contents(atPath path: String) -> String {
        return "cached:" + path
    }
}

func load(_ name: String, _ cache: Cache) -> String {
    return cache.contents(atPath: name)
}

func read(_ name: String) -> Data? {
    return FileManager.default.contents(atPath: name)
}
`;
    const parsed = await parseSwiftFile('Files.swift', source);
    const reads = parsed.sinks.filter((sink) => sink.kind === 'fs_read');
    // `contents`, `removeItem` and `copyItem` are ordinary method names. The
    // receiver is what makes the call a filesystem operation.
    expect(reads.map((sink) => sink.line)).toEqual([lineIn(source, 'FileManager.default.contents(atPath: name)')]);
  });

  it('attaches a method declared in an extension to the type it extends', async () => {
    const source = `struct Report {
    let name: String
}

extension Report {
    func render() -> String {
        return name
    }
}
`;
    const parsed = await parseSwiftFile('Report.swift', source);
    // An extension is not a second declaration of the type: one class record,
    // and the method belongs to Report rather than to a type named by the brace.
    expect(parsed.classes.map((entry) => entry.name)).toEqual(['Report']);
    const render = parsed.functions.find((fn) => fn.name === 'render');
    expect(render?.className).toBe('Report');
    expect(render?.qname).toBe('Report.render');
  });

  it('reads a Core Data predicate format as a query sink', async () => {
    const source = `import CoreData
func find(_ term: String) {
    let predicate = NSPredicate(format: "name == %@", term)
    _ = predicate
}
`;
    const parsed = await parseSwiftFile('Predicate.swift', source);
    const sinks = parsed.sinks.filter((sink) => sink.kind === 'sql_injection');
    expect(sinks.map((sink) => sink.line)).toEqual([lineIn(source, 'NSPredicate(format:')]);
    // Predicate injection is CWE-943, not the SQL id: the value is parsed as
    // part of a query language that is not SQL.
    expect(sinks[0]?.cwe).toBe('CWE-943');
  });

  it('reads `@main` as a process start and a type without one as a library', async () => {
    const main = `import Foundation
@main
struct Tool {
    static func main() {
        print(CommandLine.arguments.count)
    }
}
`;
    const parsed = await parseSwiftFile('Tool.swift', main);
    const start = parsed.console.find((entry) => entry.detail.startsWith('@main'));
    expect(start?.handlerName).toBe('main');
    expect(start?.handlerId).toBe(`${parsed.path}:Tool.main:${lineIn(main, 'static func main')}`);
  });
});

describe('Swift in the indexed graph', () => {
  it('counts every .swift file as analysed, and none as skipped', async () => {
    await indexTree(SERVICE);
    expect(graph.stats.byLang).toEqual({ swift: 4 });
    const walk = walkRepository(root);
    expect(walk.modelled.map((file) => file.lang)).toEqual(['swift', 'swift', 'swift', 'swift']);
    expect(walk.unanalysed).toEqual([]);
  });

  it('reads a Vapor registration as a route entry whose handler is the named method', async () => {
    await indexTree(SERVICE);
    const controller = fs.readFileSync(path.join(root, 'Sources', 'App', 'Controller.swift'), 'utf8');
    const http = graph.entries.filter((entry) => entry.kind === 'http');
    expect(http.map((entry) => entry.detail)).toEqual([
      'vapor GET /items/:id',
      'vapor GET /search',
      'vapor GET /files',
      'vapor POST /import',
      'vapor POST /backup',
      'vapor GET /listing',
      'vapor GET /fixed',
      'vapor GET /via-parameter',
    ]);
    const show = http.find((entry) => entry.detail === 'vapor GET /items/:id');
    expect(show?.file).toBe('Sources/App/Controller.swift');
    expect(show?.line).toBe(lineIn(controller, 'routes.get("items"'));
    expect(show?.paramsTainted).toBe(true);
    // `Exporter` is declared first in the file and also has a `show`. The route
    // names the method of the class that registered it, not the first one the
    // file declares.
    expect(show?.fnId).toContain('ItemController.show');
    expect(graph.fns.get(show!.fnId)?.className).toBe('ItemController');
  });

  it('binds a method on a store that arrives as a parameter', async () => {
    await indexTree(SERVICE);
    const controller = fs.readFileSync(path.join(root, 'Sources', 'App', 'Controller.swift'), 'utf8');
    const viaParameter = lineIn(controller, 'func viaParameter');
    const edge = graph.callEdges.find(
      (candidate) => candidate.file === 'Sources/App/Controller.swift' && candidate.line > viaParameter,
    );
    // `lookup(store, id)` passes the store to a helper, and the helper calls
    // `store.load(id)`. A parameter has no assignment of its own, so the type
    // has to be recorded as one or the call binds nowhere.
    const intoStore = graph.callEdges.filter((candidate) => candidate.callee.includes('ItemStore.load'));
    expect(intoStore.length).toBeGreaterThanOrEqual(2);
    // `registered` is a parameter and nothing else constructs it, so the edge
    // can only come from the type the parameter declares. Without that record
    // the call binds nowhere and the sink answers `unreachable`.
    expect(intoStore.every((candidate) => !candidate.inferred)).toBe(true);
    expect(intoStore.some((candidate) => candidate.caller.includes('lookup'))).toBe(true);
    const route = graph.entries.find((entry) => entry.detail === 'vapor GET /via-parameter');
    expect(route).toBeDefined();
    expect(edge).toBeDefined();
  });

  it('follows a route parameter into a method declared in another file', async () => {
    await indexTree(SERVICE);
    const store = fs.readFileSync(path.join(root, 'Sources', 'App', 'Store.swift'), 'utf8');
    const result = tracer.trace({
      file: 'Sources/App/Store.swift',
      line: lineIn(store, 'SELECT * FROM items WHERE id = " + id'),
      cwe: 'CWE-89',
    });
    expect(result.state).toBe('exploitable');
    expect(result.evidence).toBe('taint');
    expect(result.entry?.detail).toBe('vapor GET /items/:id');
    // The path crosses three files: the route in Controller.swift, the call to
    // ItemStore.load, and the sink in Store.swift.
    expect(new Set(result.path.map((hop) => hop.file)).size).toBeGreaterThan(1);
    expect(result.path.some((hop) => hop.inferred)).toBe(false);
  });

  it('reaches a command sink through an interpolation, and refuses to reach a literal one', async () => {
    await indexTree(SERVICE);
    const exec = fs.readFileSync(path.join(root, 'Sources', 'App', 'Exec.swift'), 'utf8');
    const built = tracer.trace({ file: 'Sources/App/Exec.swift', line: lineIn(exec, 'tar czf backup.tgz " + name'), cwe: 'CWE-78' });
    expect(built.state).toBe('exploitable');
    expect(built.entry?.detail).toBe('vapor POST /backup');
    // The same function with a literal argument list is not a sink at all, so
    // there is no line to trace. Asserting only that the state is not
    // `exploitable` would pass with the guard reverted, because a sink nothing
    // reaches answers `unreachable`.
    const literalLine = lineIn(exec, 'backup.tgz ./data');
    expect(graph.sinks.filter((sink) => sink.file === 'Sources/App/Exec.swift' && sink.line === literalLine)).toEqual([]);
    const literal = tracer.trace({ file: 'Sources/App/Exec.swift', line: literalLine, cwe: 'CWE-78' });
    expect(literal.state).not.toBe('exploitable');
  });

  it('reads a request body into a deserialiser and a request path into a file read', async () => {
    await indexTree(SERVICE);
    const store = fs.readFileSync(path.join(root, 'Sources', 'App', 'Store.swift'), 'utf8');
    const deserialise = tracer.trace({
      file: 'Sources/App/Store.swift',
      line: lineIn(store, 'unarchiveObject'),
      cwe: 'CWE-502',
    });
    expect(deserialise.state).toBe('exploitable');
    expect(deserialise.entry?.detail).toBe('vapor POST /import');

    const fileRead = tracer.trace({
      file: 'Sources/App/Store.swift',
      line: lineIn(store, 'FileManager.default.contents'),
      cwe: 'CWE-22',
    });
    expect(fileRead.state).toBe('exploitable');
    expect(fileRead.entry?.detail).toBe('vapor GET /listing');
  });

  it('does not taint a value because of how it is spelled', async () => {
    await indexTree(SERVICE);
    const controller = fs.readFileSync(path.join(root, 'Sources', 'App', 'Controller.swift'), 'utf8');
    // `fixedReport` has a local literally called `req`, and a route reaches it.
    // A language prefix table naming `req` would make that local attacker data
    // and report the constant statement as an injection.
    const result = tracer.trace({
      file: 'Sources/App/Controller.swift',
      line: lineIn(controller, 'SELECT count(*) FROM " + req'),
      cwe: 'CWE-89',
    });
    expect(result.state).toBe('reachable');
    expect(result.evidence).toBe('callgraph');
    // The route exists and reaches it: the absence of taint is the assertion,
    // not the absence of a path.
    expect(result.path.length).toBeGreaterThan(0);
  });

  it('answers unreachable, not unknown, for a sink no route reaches', async () => {
    await indexTree(SERVICE);
    const controller = fs.readFileSync(path.join(root, 'Sources', 'App', 'Controller.swift'), 'utf8');
    const result = tracer.trace({
      file: 'Sources/App/Controller.swift',
      line: lineIn(controller, 'SELECT count(*) FROM items'),
      cwe: 'CWE-89',
    });
    expect(result.state).toBe('unreachable');
    expect(result.reason).toContain('no entry point reaches');
  });
});

describe('Swift facts the walk has to get right', () => {
  it('reads main.swift as the program start, and its CommandLine read as input', async () => {
    await indexTree(CLI);
    expect(graph.entries.map((entry) => entry.detail)).toEqual(['main.swift top-level code']);
    const main = fs.readFileSync(path.join(root, 'Sources', 'tool', 'main.swift'), 'utf8');
    const result = tracer.trace({ file: 'Sources/tool/main.swift', line: lineIn(main, '"tar czf backup.tgz " + target'), cwe: 'CWE-78' });
    // Top-level code is legal only in main.swift, and a tool written that way is
    // the whole program: without the entry every sink in it answers `unknown`.
    expect(result.state).toBe('exploitable');
    expect(result.entry?.detail).toBe('main.swift top-level code');
  });

  it('reads an argument array held in a local as the input of the tool', async () => {
    await indexTree(CLI_ARGV);
    const main = fs.readFileSync(path.join(root, 'Sources', 'tool', 'main.swift'), 'utf8');
    const result = tracer.trace({
      file: 'Sources/tool/main.swift',
      line: lineIn(main, '"open -a Terminal " + target'),
      cwe: 'CWE-78',
    });
    // `let args = CommandLine.arguments` is how most Swift tools start, and the
    // subscript is two lines away from the read. Seeding only the dotted
    // `CommandLine.arguments` path seeds nothing, because a dotted prefix only
    // covers the member paths below it, and this shape then reads clean.
    expect(result.state).toBe('exploitable');
    expect(result.entry?.detail).toBe('main.swift top-level code');
  });

  it('records the command written to a Process the enclosing class holds', async () => {
    await indexTree(RUNNER);
    const main = fs.readFileSync(path.join(root, 'Sources', 'tool', 'main.swift'), 'utf8');
    const result = tracer.trace({
      file: 'Sources/tool/main.swift',
      line: lineIn(main, '"open " + command'),
      cwe: 'CWE-78',
    });
    // The `Process` is a property, so the assignment that carries the command
    // happens in a method while the property is declared at type level. Keying
    // the property by the function alone records the declaration under the
    // module and never matches the method: the sink disappears.
    expect(result.state).toBe('exploitable');
    expect(result.reason).toContain('reaches the command_exec sink');
  });

  it('reads a request value used inline in the expression that reaches the sink', async () => {
    await indexTree(INLINE);
    const routes = fs.readFileSync(path.join(root, 'Sources', 'App', 'Routes.swift'), 'utf8');
    const result = tracer.trace({
      file: 'Sources/App/Routes.swift',
      line: lineIn(routes, 'String(contentsOfFile:'),
      cwe: 'CWE-22',
    });
    // `"/srv/files/" + req.parameters.get("name")!` is how a Vapor handler is
    // written. The grammar nests the chain under the addition, and naming the
    // chain by its last segment alone records `parameters.get`, which no
    // parameter matches: the sink then reads `reachable` on the idiom every
    // real handler uses.
    expect(result.state).toBe('exploitable');
    expect(result.entry?.detail).toBe('vapor GET /files/:name');
  });

  it('names a self-qualified member chain from its head', async () => {
    const source = fs.readFileSync(path.join(FIXTURES, 'swift-runner', 'Sources', 'tool', 'main.swift'), 'utf8');
    const parsed = await parseSwiftFile('Sources/tool/main.swift', source);
    // `self` is a `self_expression` in this grammar, so a chain that starts at
    // it has a head only if that node is read as one. Without it the write is
    // recorded as `task.arguments`, which is the same name a different `task`
    // in the same method would carry.
    const targets = parsed.assigns.map((assign) => assign.target);
    expect(targets).toContain('self.task.arguments');
  });

    it('does not treat the arguments of a helper that reads a flag as tainted', async () => {
    await indexTree(HELPER);
    const main = fs.readFileSync(path.join(root, 'Sources', 'tool', 'main.swift'), 'utf8');
    const result = tracer.trace({
      file: 'Sources/tool/main.swift',
      line: lineIn(main, 'String(contentsOfFile: name)'),
      cwe: 'CWE-22',
    });
    // `loadConfig` reads the command line to decide whether to be verbose, and
    // the path it opens comes from its caller as a constant. Tainting every
    // cli source's parameters calls that constant attacker data.
    expect(result.state).toBe('reachable');
    expect(result.reason).toContain('no value path');
  });

    it('binds no receiver type two targets declare under one name', async () => {
    await indexTree(TARGETS);
    // `Apps/iOS/Store.swift` and `Apps/macOS/Store.swift` are two Xcode targets,
    // not two modules under a `Sources/` layout, and the only `load` is the iOS
    // one. No source file says which target a receiver is in, so the call is
    // unbound: an edge here would walk into a target the caller never saw.
    expect(graph.callEdges).toEqual([]);
    const store = fs.readFileSync(path.join(root, 'Apps', 'iOS', 'Store.swift'), 'utf8');
    const result = tracer.trace({
      file: 'Apps/iOS/Store.swift',
      line: lineIn(store, 'Data(contentsOf:'),
      cwe: 'CWE-22',
    });
    expect(result.state).toBe('not_analysed');
  });

    it('refuses to bind a receiver type the repository declares in two files', async () => {
    await indexTree(MODULES);
    const edgeIntoA = graph.callEdges.filter((candidate) => candidate.callee.includes('LibA') && candidate.callee.includes('Store.load'));
    expect(edgeIntoA).toEqual([]);
    const store = fs.readFileSync(path.join(root, 'Sources', 'LibA', 'Store.swift'), 'utf8');
    const result = tracer.trace({ file: 'Sources/LibA/Store.swift', line: lineIn(store, 'Data(contentsOf:'), cwe: 'CWE-22' });
    // The call site names a `Store` that is LibB's. An invented edge would read
    // as a path that does not exist; the honest answer is that the graph does
    // not know, with the site named. The site is a call through a static member
    // chain, which no name in the repository matches, so the reason is the
    // open-site one rather than a list of candidates.
    expect(result.state).toBe('not_analysed');
    expect(result.reason).toContain('name no function');
  });
});

describe('a route written the way Vapor documents it', () => {
  it('reads a trailing closure as the route handler', async () => {
    await indexTree(ROUTES);
    const routes = fs.readFileSync(path.join(root, 'Sources', 'App', 'Routes.swift'), 'utf8');
    expect(graph.entries.map((entry) => entry.detail)).toEqual(['vapor GET /items/:id']);
    // `app.get("items", ":id") { req in … }` names no handler; the closure is
    // the handler, and its own parameters are the request.
    expect(graph.entries[0]?.fnId).toContain('<anon@');
    const result = tracer.trace({
      file: 'Sources/App/Routes.swift',
      line: lineIn(routes, 'String(contentsOfFile:'),
      cwe: 'CWE-22',
    });
    expect(result.state).toBe('exploitable');
    expect(result.entry?.detail).toBe('vapor GET /items/:id');
  });
});

describe('a Swift library and a Swift app', () => {
  it('enters a library at its public functions, and never claims their arguments are attacker data', async () => {
    await indexTree(LIBRARY);
    expect(graph.entries.map((entry) => entry.detail)).toEqual(['library export readDocument']);
    expect(graph.entries[0]?.paramsTainted).toBe(false);
    const text = fs.readFileSync(path.join(root, 'Sources', 'TextKit', 'Text.swift'), 'utf8');
    const result = tracer.trace({ file: 'Sources/TextKit/Text.swift', line: lineIn(text, 'contentsOfFile'), cwe: 'CWE-22' });
    // Control reaches it, so the sink is reachable. Nothing in the tree reads
    // the attacker's string, so `exploitable` would be a claim about work the
    // analysis never did.
    expect(result.state).toBe('reachable');
    expect(result.evidence).toBe('callgraph');
  });

  it('enters an app at its delegate, and does not treat the tree as a library', async () => {
    await indexTree(APP);
    expect(graph.entries.map((entry) => entry.detail)).toEqual([
      'app delegate AppDelegate.application (UIApplicationDelegate)',
    ]);
    expect(graph.entries[0]?.paramsTainted).toBe(false);
    const settings = fs.readFileSync(path.join(root, 'Sources', 'App', 'Settings.swift'), 'utf8');
    const result = tracer.trace({ file: 'Sources/App/Settings.swift', line: lineIn(settings, 'contentsOfFile'), cwe: 'CWE-22' });
    expect(result.state).toBe('reachable');
  });
});

describe('honesty under a failed parse', () => {
  it('counts a .swift file the grammar rejects as a parse failure, and answers unknown about its sinks', async () => {
    fs.mkdirSync(path.join(root, 'Sources'), { recursive: true });
    fs.writeFileSync(
      path.join(root, 'Sources', 'Broken.swift'),
      `import Foundation
func broken( {
    let data = try? Data(contentsOf: URL(fileURLWithPath: name))
}
`,
    );
    fs.writeFileSync(
      path.join(root, 'Sources', 'Fine.swift'),
      `import Foundation
func fine() -> Int {
    return 1
}
`,
    );
    const dbPath = path.join(root, '.arniko', 'graph.db');
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    const result = await buildIndex({ root, dbPath, full: true });
    const failure = result.census.notAnalysed.find((group) => group.reason === 'parse_failure');
    expect(failure?.files).toContain('Sources/Broken.swift');
    expect(result.census.indexed).toBe(1);

    const store = new GraphStore(dbPath);
    let broken: Graph;
    try {
      broken = store.loadGraph(root);
    } finally {
      store.close();
    }
    const sink = broken.sinks.find((entry) => entry.file === 'Sources/Broken.swift');
    // The grammar salvages the read today. The assertion is unconditional: if a
    // grammar bump stops salvaging it, this test has to say so rather than
    // quietly assert nothing.
    expect(sink, 'the grammar no longer reads the sink in the rejected file').toBeDefined();
    const answer = new Tracer(broken).trace({ file: sink!.file, line: sink!.line, cwe: sink!.cwe });
    expect(answer.state).not.toBe('unreachable');
    // The file must be in the parse-failure set whatever the grammar salvaged,
    // because a sink inside it cannot be called unreachable.
    expect(broken.parseFailures?.has('Sources/Broken.swift')).toBe(true);
  });
});
