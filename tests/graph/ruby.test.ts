/**
 * Ruby in the code graph.
 *
 * The claim this file checks is the same one the Go and Java suites check: a
 * Ruby repository gets the six-state treatment rather than a
 * `language_not_modelled` line, and a Ruby-specific binding either works or is
 * reported as unknown — never guessed.
 *
 * Four Ruby facts are pinned here, and each is a way the analysis could silently
 * lose an edge:
 *
 * - a call to a class the file never required, because `Foo.bar` names a global
 *   constant and `require_relative` is a hint rather than the binding;
 * - a method called on a module's constant, which is the shape a shared helper
 *   takes;
 * - a route block in `config/routes.rb`, whose handler is a closure that a
 *   request reaches;
 * - `private`, which decides that a method is not an action and therefore has no
 *   entry.
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildIndex, walkRepository } from '../../src/graph/indexer.js';
import { Tracer } from '../../src/graph/trace.js';
import { reachabilityFromTrace } from '../../src/graph/provider.js';
import { parseRubyFile } from '../../src/graph/parse/ruby.js';
import type { Graph } from '../../src/graph/types.js';
import { GraphStore, sqliteAvailable } from '../../src/graph/store.js';

const HAS_SQLITE = sqliteAvailable();
const FIXTURE = path.join(__dirname, '..', 'fixtures', 'graph', 'ruby-service');
const DYNAMIC = path.join(__dirname, '..', 'fixtures', 'graph', 'ruby-dynamic');

const ROUTES = fs.readFileSync(path.join(FIXTURE, 'config', 'routes.rb'), 'utf8');
const CONTROLLER = fs.readFileSync(path.join(FIXTURE, 'app', 'controllers', 'orders_controller.rb'), 'utf8');
const STORE = fs.readFileSync(path.join(FIXTURE, 'app', 'models', 'store.rb'), 'utf8');
const SHELL = fs.readFileSync(path.join(FIXTURE, 'lib', 'shell.rb'), 'utf8');
const SERVICE = fs.readFileSync(path.join(FIXTURE, 'lib', 'service.rb'), 'utf8');
const REPORT = fs.readFileSync(path.join(FIXTURE, 'tools', 'report.rb'), 'utf8');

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

function lineIn(source: string, needle: string): number {
  const index = source.split('\n').findIndex((entry) => entry.includes(needle));
  if (index === -1) throw new Error(`no line containing ${needle}`);
  return index + 1;
}

let root = '';
let graph: Graph;
let tracer: Tracer;

async function index(): Promise<void> {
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
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-rb-'));
  copyTree(FIXTURE, root);
});

afterEach(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

describe('the Ruby extractor', () => {
  it('reads a route registration and a route block as routes', async () => {
    const parsed = await parseRubyFile('config/routes.rb', ROUTES);
    expect(parsed.parseError).toBeUndefined();
    const pairs = parsed.routes.map((route) => `${route.verb} ${route.path}`);
    expect(pairs).toContain('GET /orders');
    expect(pairs).toContain('GET /run');
    // The named route carries Rails' `controller#action` spelling, which the
    // resolver turns into a method.
    expect(parsed.routes.find((route) => route.path === '/orders')?.handlerName).toBe('orders#index');
    // The block route carries the function the block became.
    expect(parsed.routes.find((route) => route.path === '/run')?.handlerId).toContain('<block@L');
  });

  it('marks a public action as reachable and a private method as not', async () => {
    const parsed = await parseRubyFile('app/controllers/orders_controller.rb', CONTROLLER);
    const actions = parsed.routes.filter((route) => route.framework === 'rails').map((route) => route.path);
    expect(actions).toContain('/orders/index');
    expect(actions).not.toContain('/orders/flush_queue');
    const flush = parsed.functions.find((fn) => fn.name === 'flush_queue');
    expect(flush?.exported).toBe(false);
  });

  it('records an interpolated shell command as a command sink with the value it holds', async () => {
    const parsed = await parseRubyFile('lib/shell.rb', SHELL);
    const command = parsed.sinks.filter((sink) => sink.kind === 'command_exec');
    expect(command).toHaveLength(2);
    const dynamic = command.find((sink) => sink.dynamic);
    expect(dynamic?.line).toBe(lineIn(SHELL, 'system(command)'));
    // The literal twin is a sink the table still reports, and it is not dynamic.
    expect(command.find((sink) => !sink.dynamic)?.line).toBe(lineIn(SHELL, "system('uptime'"));
  });

  it('records `ARGV` as a process source rather than a request read', async () => {
    const parsed = await parseRubyFile('tools/report.rb', REPORT);
    const argv = parsed.sources.find((source) => source.root.startsWith('ARGV'));
    expect(argv?.kind).toBe('cli');
    expect(parsed.console.map((entry) => entry.kind)).toContain('argv');
  });

  it('treats `CSV.open` as a read, and as a write only when the mode says so', async () => {
    const reads = await parseRubyFile(
      'lib/csv_read.rb',
      "class Reader\n  def load(path)\n    CSV.open(path).first\n  end\nend\n",
    );
    expect(reads.sinks.find((sink) => sink.text === 'CSV.open')?.kind).toBe('fs_read');
    const writes = await parseRubyFile(
      'lib/csv_write.rb',
      "class Writer\n  def save(path)\n    CSV.open(path, 'w').close\n  end\nend\n",
    );
    expect(writes.sinks.find((sink) => sink.text === 'CSV.open')?.kind).toBe('fs_write');
  });

  it('records the class a variable was built from', async () => {
    const parsed = await parseRubyFile('lib/service.rb', SERVICE);
    expect(parsed.functions.find((fn) => fn.name === 'handle')?.className).toBe('Service');
    const controller = await parseRubyFile('app/controllers/orders_controller.rb', CONTROLLER);
    const built = controller.assigns.find((assign) => assign.target === 'service');
    expect(built?.ctor).toBe('Service');
  });

  it('reads a class method and a module method as one value each', async () => {
    const store = await parseRubyFile('app/models/store.rb', STORE);
    const sink = store.sinks.find((entry) => entry.kind === 'sql_injection');
    expect(sink?.text).toBe('connection.query');
    expect(sink?.dynamic).toBe(true);
    const shell = await parseRubyFile('lib/shell.rb', SHELL);
    expect(shell.classes.map((cls) => cls.name)).toContain('Shell');
    expect(shell.functions.find((fn) => fn.name === 'run')?.className).toBe('Shell');
  });
});

describe('a Ruby file the grammar cannot read', () => {
  it('reports a parse error rather than an empty, clean result', async () => {
    const parsed = await parseRubyFile('broken.rb', 'class Broken\n  def run(\n    system(params[:x])\n');
    expect(parsed.parseError).toBe('syntax errors present');
  });

  it.skipIf(!HAS_SQLITE)('answers unknown for a sink in it, not unreachable', async () => {
    // A tree with one entry point and one broken file: the method parses, the
    // rest does not, so the call that might reach the sink may be in the part
    // nobody read.
    fs.rmSync(root, { recursive: true, force: true });
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-rb-broken-'));
    fs.writeFileSync(
      path.join(root, 'app.rb'),
      "class AppController < ApplicationController\n  def show\n    params[:x]\n  end\nend\n",
    );
    fs.writeFileSync(
      path.join(root, 'broken.rb'),
      "class Broken\n  def run(value)\n    system(value)\n  end\n\n  def unfinished(\n",
    );
    await index();
    const result = tracer.trace({ file: 'broken.rb', line: 3, cwe: 'CWE-78' });
    expect(result.state).toBe('not_analysed');
    expect(result.reason).toContain('parse error');
  });
});

describe('the walk counts Ruby files as modelled', () => {
  it('files a `.rb` file under nothing that says unanalysed', () => {
    const walk = walkRepository(FIXTURE);
    const modelled = walk.modelled.map((file) => file.path).sort();
    expect(modelled).toEqual([
      'app/controllers/orders_controller.rb',
      'app/models/store.rb',
      'config/routes.rb',
      'lib/duplicate_one.rb',
      'lib/duplicate_two.rb',
      'lib/service.rb',
      'lib/shell.rb',
      'tools/report.rb',
    ]);
    expect(walk.unanalysed.filter((entry) => entry.reason === 'language_not_modelled')).toEqual([]);
    // A spec file is outside the subset, and named as such.
    expect(walk.unanalysed.find((entry) => entry.path === 'app/models/store_spec.rb')?.reason).toBe('excluded');
  });
});

describe.skipIf(!HAS_SQLITE)('Ruby in the graph', () => {
  it('binds a call to a class no file required', async () => {
    await index();
    const fetch = [...graph.fns.values()].find((fn) => fn.file === 'app/models/store.rb' && fn.name === 'fetch');
    expect(fetch).toBeDefined();
    expect(graph.callEdges.some((edge) => edge.callee === fetch?.id)).toBe(true);
    const run = [...graph.fns.values()].find((fn) => fn.file === 'lib/shell.rb' && fn.name === 'run');
    expect(graph.callEdges.some((edge) => edge.callee === run?.id)).toBe(true);
  });

  it('binds a method called on a variable built from `X.new`', async () => {
    await index();
    const handle = [...graph.fns.values()].find((fn) => fn.file === 'lib/service.rb' && fn.name === 'handle');
    expect(handle).toBeDefined();
    expect(graph.callEdges.some((edge) => edge.callee === handle?.id)).toBe(true);
    const result = tracer.trace({ file: 'lib/service.rb', line: lineIn(SERVICE, 'system(command)'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
  });

  it('refuses to bind a class two files declare, and says unknown rather than unreachable', async () => {
    await index();
    const duplicate = [...graph.fns.values()].filter((fn) => fn.name === 'run' && fn.file.startsWith('lib/duplicate'));
    expect(duplicate).toHaveLength(2);
    expect(graph.callEdges.some((edge) => duplicate.some((fn) => fn.id === edge.callee))).toBe(false);
    const result = tracer.trace({ file: 'lib/duplicate_one.rb', line: lineIn(fs.readFileSync(path.join(FIXTURE, 'lib', 'duplicate_one.rb'), 'utf8'), 'system(value)'), cwe: 'CWE-78' });
    expect(result.state).toBe('not_analysed');
    expect(result.reason).toContain('Duplicate');
  });

  it('proves a request value reaching SQL through a controller and a model', async () => {
    await index();
    const result = tracer.trace({
      file: 'app/models/store.rb',
      line: lineIn(STORE, 'connection.query'),
      cwe: 'CWE-89',
    });
    expect(result.state).toBe('exploitable');
    expect(result.evidence).toBe('taint');
    expect(result.sink?.kind).toBe('sql_injection');
    // The value crosses a file boundary, so the path holds more than one function.
    expect(new Set(result.path.map((hop) => hop.file)).size).toBeGreaterThan(1);
  });

  it('proves a route block reaching a shell, with the block as the handler', async () => {
    await index();
    const result = tracer.trace({ file: 'lib/shell.rb', line: lineIn(SHELL, 'system(command)'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.entry?.detail).toContain('GET /run');
  });

  it('proves an argv read reaching a file open', async () => {
    await index();
    const result = tracer.trace({ file: 'tools/report.rb', line: lineIn(fs.readFileSync(path.join(FIXTURE, 'tools', 'report.rb'), 'utf8'), 'File.read'), cwe: 'CWE-22' });
    expect(result.state).toBe('exploitable');
    expect(result.entry?.kind).toBe('cli');
  });

  it('stops at reachable for the literal twin, and says so', async () => {
    await index();
    const result = tracer.trace({ file: 'lib/shell.rb', line: lineIn(SHELL, "system('uptime'"), cwe: 'CWE-78' });
    expect(result.state).toBe('reachable');
    expect(result.evidence).toBe('callgraph');
  });

  it('never lets a Ruby path reach the contract as exploitable', async () => {
    await index();
    const trace = tracer.trace({ file: 'app/models/store.rb', line: lineIn(STORE, 'connection.query'), cwe: 'CWE-89' });
    const answer = reachabilityFromTrace(trace, 'analysis_ruby');
    expect(answer.status).toBe('analysed');
    if (answer.status === 'analysed') {
      expect(answer.reachable).toBe(true);
      expect(answer.sinkConfirmed).toBe(true);
      expect(answer.path.length).toBeGreaterThan(0);
    }
  });

  it('reports the language in the graph census', async () => {
    await index();
    expect(graph.stats.byLang['rb']).toBe(8);
    expect(graph.stats.parseErrors).toBe(0);
  });
});

describe.skipIf(!HAS_SQLITE)('a dispatch the graph cannot follow', () => {
  it('answers unknown with a reason instead of unreachable', async () => {
    fs.rmSync(root, { recursive: true, force: true });
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-rb-dyn-'));
    copyTree(DYNAMIC, root);
    await index();
    const source = fs.readFileSync(path.join(root, 'lib', 'dispatcher.rb'), 'utf8');
    const result = tracer.trace({ file: 'lib/dispatcher.rb', line: lineIn(source, 'tar -xf'), cwe: 'CWE-78' });
    expect(result.state).toBe('not_analysed');
    expect(result.reason).toContain('unknown:');
    expect(result.reason).toContain('send');
    const answer = reachabilityFromTrace(result, 'analysis_ruby_dynamic');
    expect(answer.status).toBe('inconclusive');
  });
});
