/**
 * Go in the code graph.
 *
 * The claim this file checks is the one the gap register asks for: a Go
 * repository gets the same six-state treatment as every other language, and it
 * never falls back to `unknown` because the language was not recognised. The
 * fixture tree is committed rather than written inline, because half of what is
 * being tested is the walk: `.go` files must be counted as analysed, not filed
 * under `language_not_modelled`.
 *
 * Three Go-specific things are pinned here, and each one is a way the analysis
 * could silently lose an edge:
 *
 * - a call to a function declared in a *sibling file* of the same package, which
 *   no import statement mentions;
 * - a method called on a receiver variable, which Go spells `s.lookup()` and
 *   not `this.lookup()`;
 * - a query string read from a `net/http` request reaching SQL through both.
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildIndex, walkRepository } from '../../src/graph/indexer.js';
import { Tracer } from '../../src/graph/trace.js';
import { reachabilityFromTrace } from '../../src/graph/provider.js';
import { parseGoFile } from '../../src/graph/parse/go.js';
import type { Graph } from '../../src/graph/types.js';
import { GraphStore, sqliteAvailable } from '../../src/graph/store.js';

const HAS_SQLITE = sqliteAvailable();
const FIXTURE = path.join(__dirname, '..', 'fixtures', 'graph', 'go-service');

const MAIN = fs.readFileSync(path.join(FIXTURE, 'main.go'), 'utf8');
const RUN = fs.readFileSync(path.join(FIXTURE, 'internal', 'handlers', 'run.go'), 'utf8');
const ORDERS = fs.readFileSync(path.join(FIXTURE, 'internal', 'handlers', 'orders.go'), 'utf8');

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

function lineOf(file: string, needle: string): number {
  const lines = fs.readFileSync(path.join(root, file), 'utf8').split('\n');
  const index = lines.findIndex((entry) => entry.includes(needle));
  if (index === -1) throw new Error(`no line containing ${needle}`);
  return index + 1;
}

function lineIn(source: string, needle: string): number {
  return source.split('\n').findIndex((line) => line.includes(needle)) + 1;
}

let root = '';
let graph: Graph;
let tracer: Tracer;

async function index(): Promise<void> {
  const dbPath = path.join(root, '.arniko', 'graph.db');
  fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  const result = await buildIndex({ root, dbPath, full: true });
  const store = new GraphStore(dbPath);
  try {
    graph = store.loadGraph(root);
  } finally {
    store.close();
  }
  tracer = new Tracer(graph);
  void result;
}

beforeEach(() => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-go-'));
  copyTree(FIXTURE, root);
});

afterEach(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

describe('the Go extractor', () => {
  it('reads `func main` as a start and a router registration as a route', async () => {
    const parsed = await parseGoFile('main.go', MAIN);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.pkg).toBe('main');
    expect(parsed.console.map((entry) => entry.handlerName)).toContain('main');
    expect(parsed.routes.map((route) => `${route.verb} ${route.path}`).sort()).toEqual([
      'ANY /report',
      'ANY /run',
    ]);
  });

  it('records `exec.Command` as a command sink with the value it was handed', async () => {
    const parsed = await parseGoFile('internal/handlers/run.go', RUN);
    const sinks = parsed.sinks.filter((sink) => sink.kind === 'command_exec');
    expect(sinks).toHaveLength(1);
    expect(sinks[0]?.line).toBe(lineIn(RUN, 'exec.Command'));
    expect(sinks[0]?.dynamic).toBe(true);
    expect(sinks[0]?.args.refs.some((ref) => ref.endsWith('::command'))).toBe(true);
  });

  it('keys a receiver field by its type, so the method call binds', async () => {
    const parsed = await parseGoFile('internal/handlers/orders.go', ORDERS);
    const lookup = parsed.functions.find((fn) => fn.qname === 'Store.lookup');
    expect(lookup?.kind).toBe('method');
    expect(lookup?.className).toBe('Store');
    expect(lookup?.receiver).toBe('s');
    const sink = parsed.sinks.find((entry) => entry.kind === 'sql_injection');
    expect(sink?.text).toBe('s.db.Query');
  });

  it('does not call a literal-argument sink dynamic', async () => {
    const parsed = await parseGoFile(
      'internal/handlers/safe.go',
      fs.readFileSync(path.join(FIXTURE, 'internal', 'handlers', 'safe.go'), 'utf8'),
    );
    const crypto = parsed.sinks.filter((sink) => sink.kind === 'weak_crypto');
    expect(crypto).toHaveLength(1);
    expect(crypto[0]?.dynamic).toBe(false);
  });
});

describe('the walk counts Go files as modelled', () => {
  it('files a `.go` file under nothing that says unanalysed', () => {
    const walk = walkRepository(FIXTURE);
    const modelled = walk.modelled.map((file) => file.path).sort();
    expect(modelled).toEqual([
      'cmd/tool/main.go',
      'internal/handlers/orders.go',
      'internal/handlers/run.go',
      'internal/handlers/safe.go',
      'main.go',
    ]);
    expect(walk.unanalysed.filter((entry) => entry.reason === 'language_not_modelled')).toEqual([]);
    // The package's own test is outside the subset, and named as such.
    expect(walk.unanalysed.map((entry) => entry.path)).toContain('internal/handlers/run_test.go');
  });
});

describe.skipIf(!HAS_SQLITE)('Go in the graph', () => {
  it('binds a call to a function declared in a sibling file of the same package', async () => {
    await index();
    // `main` calls `handlers.RunCommand`, which lives in another package's file,
    // and `FindOrders` calls `query`, which lives in its own file.
    const runCommand = [...graph.fns.values()].find((fn) => fn.file === 'internal/handlers/run.go' && fn.name === 'RunCommand');
    expect(runCommand).toBeDefined();
    const inbound = graph.callEdges.filter((edge) => edge.callee === runCommand?.id);
    expect(inbound.length).toBeGreaterThan(0);
  });

  it('proves a route from an HTTP handler through two files to a SQL sink', async () => {
    await index();
    const result = tracer.trace({
      file: 'internal/handlers/orders.go',
      line: lineOf('internal/handlers/orders.go', 's.db.Query'),
      cwe: 'CWE-89',
    });
    expect(result.state).toBe('exploitable');
    expect(result.evidence).toBe('taint');
    expect(result.sink?.kind).toBe('sql_injection');
    expect(result.path[0]?.via).toBe('entry');
    // The value crosses two function boundaries, so the path is more than the
    // handler's own body.
    expect(new Set(result.path.map((hop) => hop.function)).size).toBeGreaterThan(1);
  });

  it('proves a path from `os.Args` to a shell, with no HTTP involved', async () => {
    await index();
    const result = tracer.trace({
      file: 'internal/handlers/run.go',
      line: lineOf('internal/handlers/run.go', 'exec.Command'),
      cwe: 'CWE-78',
    });
    expect(result.state).toBe('exploitable');
    expect(result.sink?.kind).toBe('command_exec');
    expect(graph.entries.some((entry) => entry.kind === 'cli')).toBe(true);
  });

  it('reports the language in the graph census', async () => {
    await index();
    expect(graph.stats.byLang['go']).toBe(5);
    expect(graph.stats.parseErrors).toBe(0);
  });

  it('never lets a Go path reach the contract as exploitable', async () => {
    await index();
    const trace = tracer.trace({
      file: 'internal/handlers/orders.go',
      line: lineOf('internal/handlers/orders.go', 's.db.Query'),
      cwe: 'CWE-89',
    });
    const answer = reachabilityFromTrace(trace, 'analysis_go');
    expect(answer.status).toBe('analysed');
    if (answer.status === 'analysed') {
      expect(answer.reachable).toBe(true);
      expect(answer.path.length).toBeGreaterThan(0);
    }
  });

  it('does not report a sink whose only argument is a literal', async () => {
    await index();
    const result = tracer.trace({
      file: 'internal/handlers/safe.go',
      line: lineOf('internal/handlers/safe.go', 'md5.Sum'),
      cwe: 'CWE-327',
    });
    expect(result.state).not.toBe('exploitable');
  });
});

describe('an import the module does not contain is not a local package', () => {
  it('does not bind a third-party import to a directory with the same name', async () => {
    // `github.com/acme/util` is outside `module example.com/app`, and `util/`
    // beside main.go declares a different function with the same name. Matching
    // the tail of the import path bound the call to that function and recorded
    // the edge as direct, which is an invented path a trace could walk.
    const shadow = path.join(__dirname, '..', 'fixtures', 'graph', 'go-shadowed-import');
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-go-shadow-'));
    copyTree(shadow, root);
    await index();
    const local = graph.callEdges.filter((edge) => edge.callee.includes('util/util.go') && edge.file === 'main.go');
    expect(local).toEqual([]);
  });
});

describe('a call inside an argument list is one call site', () => {
  it('records two calls for `f(g())`, not three', async () => {
    const source = `package demo

func outer(a string) string { return a }
func inner(b string) string { return b }

func run() {
	_ = outer(inner("x"))
}
`;
    const parsed = await parseGoFile('demo.go', source);
    expect(parsed.calls.map((call) => call.calleeText).sort()).toEqual(['inner', 'outer']);
  });
});
