/**
 * Ruby language boundary (SEM-LANG-022).
 *
 * The claim this file checks is the declared Ruby boundary: the identity maps
 * `.rb`, `.rake` and `.ru` to the Ruby grammar and extractor, the maturity
 * record names what the corpus proves and what it does not claim, and the
 * corpus holds routes and route blocks, a controller and model taint path, an
 * `ARGV` source, a literal sink reported reachable, a duplicate class and a
 * `send` dispatch answered unknown, and a parse failure.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { buildIndex, walkRepository } from '../../../src/graph/indexer.js';
import { identityForFile, languageIdentity } from '../../../src/graph/language-identity.js';
import { languageReport, languageStatus } from '../../../src/graph/language-maturity.js';
import { parseRubyFile } from '../../../src/graph/parse/ruby.js';
import { GraphStore, sqliteAvailable } from '../../../src/graph/store.js';
import { Tracer } from '../../../src/graph/trace.js';
import type { Graph } from '../../../src/graph/types.js';

const HAS_SQLITE = sqliteAvailable();
const SERVICE = path.join(__dirname, '..', '..', 'fixtures', 'graph', 'ruby-service');
const DYNAMIC = path.join(__dirname, '..', '..', 'fixtures', 'graph', 'ruby-dynamic');
const dirs: string[] = [];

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

function workspace(from: string): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-rb-'));
  dirs.push(root);
  copyTree(from, root);
  return root;
}

function lineIn(source: string, needle: string): number {
  return source.split('\n').findIndex((line) => line.includes(needle)) + 1;
}

function read(root: string, rel: string): string {
  return fs.readFileSync(path.join(root, rel), 'utf8');
}

async function index(root: string): Promise<{ graph: Graph; tracer: Tracer }> {
  const dbPath = path.join(root, '.arniko', 'graph.db');
  fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  await buildIndex({ root, dbPath, full: true });
  const store = new GraphStore(dbPath);
  try {
    const graph = store.loadGraph(root);
    return { graph, tracer: new Tracer(graph) };
  } finally {
    store.close();
  }
}

afterEach(() => {
  while (dirs.length > 0) fs.rmSync(dirs.pop()!, { recursive: true, force: true });
});

describe('the Ruby identity and maturity declaration', () => {
  it('maps .rb, .rake and .ru to the Ruby grammar and extractor', () => {
    const identity = languageIdentity('ruby');
    expect(identity?.id).toBe('ruby');
    expect(identity?.lang).toBe('rb');
    expect(identity?.reader).toBe('extractor');
    expect(identity?.grammar).toBe('tree-sitter-ruby');
    expect(identity?.extensions).toEqual(['.rb', '.rake', '.ru']);
    expect(languageIdentity('rb')?.id).toBe('ruby');
    expect(identityForFile('app/models/store.rb')?.id).toBe('ruby');
    expect(identityForFile('config/routes.rb')?.id).toBe('ruby');
    expect(identityForFile('src/App.php')?.id).toBe('php');
  });

  it('declares the proven capabilities and the limits named in the boundary', () => {
    const status = languageStatus('ruby');
    expect(status?.maturity?.state).toBe('declared');
    expect(status?.maturity?.lifecycle).toBe('extractor');
    expect(status?.maturity?.capabilities).toEqual({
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
    });
    const limits = status?.maturity?.limits.join(' ') ?? '';
    expect(limits).toContain('private');
    expect(limits).toContain('Duplicate');
    expect(limits).toContain('send');
    expect(limits).toContain('ARGV');
    expect(status?.maturity?.conformance).toContain('tests/graph/languages/ruby.test.ts');
    expect(languageReport().languages.find((language) => language.id === 'ruby')?.maturity).toBe('declared');
  });
});

describe('the Ruby extractor corpus', () => {
  it('reads routes, route blocks and controller actions with exact spans', async () => {
    const root = workspace(SERVICE);
    const routes = await parseRubyFile('config/routes.rb', read(root, 'config/routes.rb'));
    expect(routes.parseError).toBeUndefined();
    const pairs = routes.routes.map((route) => `${route.verb} ${route.path}`);
    expect(pairs).toContain('GET /orders');
    expect(pairs).toContain('GET /run');
    expect(routes.routes.find((route) => route.path === '/orders')?.handlerName).toBe('orders#index');
    expect(routes.routes.find((route) => route.path === '/run')?.handlerId).toContain('<block@L');
    const source = read(root, 'app/controllers/orders_controller.rb');
    const controller = await parseRubyFile('app/controllers/orders_controller.rb', source);
    expect(controller.parseError).toBeUndefined();
    const klass = controller.classes.find((decl) => decl.name === 'OrdersController');
    expect(klass?.startLine).toBe(lineIn(source, 'class OrdersController'));
    expect(klass?.endLine).toBe(source.split('\n').length - 1);
    const indexAction = controller.functions.find((fn) => fn.name === 'index');
    expect(indexAction?.kind).toBe('method');
    expect(indexAction?.className).toBe('OrdersController');
    expect(indexAction?.startLine).toBe(lineIn(source, 'def index'));
    expect(indexAction?.endLine).toBe(lineIn(source, 'def dispatch') - 2);
    expect(controller.functions.find((fn) => fn.name === 'flush_queue')?.exported).toBe(false);
  });

  it('reads a module method, the shell sinks and an ARGV source', async () => {
    const root = workspace(SERVICE);
    const shellSource = read(root, 'lib/shell.rb');
    const shell = await parseRubyFile('lib/shell.rb', shellSource);
    expect(shell.classes.map((cls) => cls.name)).toContain('Shell');
    expect(shell.functions.find((fn) => fn.name === 'run')?.className).toBe('Shell');
    const command = shell.sinks.filter((sink) => sink.kind === 'command_exec');
    expect(command).toHaveLength(2);
    expect(command.find((sink) => sink.dynamic)?.line).toBe(lineIn(shellSource, 'system(command)'));
    expect(command.find((sink) => !sink.dynamic)?.line).toBe(lineIn(shellSource, "system('uptime'"));
    const report = await parseRubyFile('tools/report.rb', read(root, 'tools/report.rb'));
    expect(report.sources.find((source) => source.root.startsWith('ARGV'))?.kind).toBe('cli');
    expect(report.console.map((entry) => entry.kind)).toContain('argv');
  });

  it('reports malformed Ruby as a parse error, never as an empty parse', async () => {
    const parsed = await parseRubyFile('broken.rb', 'class Broken\n  def run(\n    system(params[:x])\n');
    expect(parsed.parseError).toBe('syntax errors present');
  });
});

describe.skipIf(!HAS_SQLITE)('Ruby in the graph', () => {
  it('counts .rb files as modelled and proves a request value through a controller to SQL and to a shell', async () => {
    const root = workspace(SERVICE);
    const walk = walkRepository(root);
    expect(walk.modelled.map((file) => file.path).sort()).toEqual([
      'app/controllers/orders_controller.rb',
      'app/models/store.rb',
      'config/routes.rb',
      'lib/duplicate_one.rb',
      'lib/duplicate_two.rb',
      'lib/service.rb',
      'lib/shell.rb',
      'tools/report.rb',
    ]);
    expect(walk.unanalysed.find((entry) => entry.path === 'app/models/store_spec.rb')?.reason).toBe('excluded');
    const { graph, tracer } = await index(root);
    expect(graph.stats.byLang['rb']).toBe(8);
    expect(graph.stats.parseErrors).toBe(0);
    const store = read(root, 'app/models/store.rb');
    const sql = tracer.trace({ file: 'app/models/store.rb', line: lineIn(store, 'connection.query'), cwe: 'CWE-89' });
    expect(sql.state).toBe('exploitable');
    expect(sql.evidence).toBe('taint');
    expect(sql.sink?.kind).toBe('sql_injection');
    expect(new Set(sql.path.map((hop) => hop.file)).size).toBeGreaterThan(1);
    const shellSource = read(root, 'lib/shell.rb');
    const command = tracer.trace({ file: 'lib/shell.rb', line: lineIn(shellSource, 'system(command)'), cwe: 'CWE-78' });
    expect(command.state).toBe('exploitable');
    expect(command.entry?.detail).toContain('GET /run');
    const report = read(root, 'tools/report.rb');
    const argv = tracer.trace({ file: 'tools/report.rb', line: lineIn(report, 'File.read'), cwe: 'CWE-22' });
    expect(argv.state).toBe('exploitable');
    expect(argv.entry?.kind).toBe('cli');
  });

  it('reports a literal sink reachable and a duplicate class unresolved', async () => {
    const root = workspace(SERVICE);
    const { tracer } = await index(root);
    const shellSource = read(root, 'lib/shell.rb');
    const literal = tracer.trace({ file: 'lib/shell.rb', line: lineIn(shellSource, "system('uptime'"), cwe: 'CWE-78' });
    expect(literal.state).toBe('reachable');
    expect(literal.evidence).toBe('callgraph');
    const duplicate = read(root, 'lib/duplicate_one.rb');
    const unresolved = tracer.trace({ file: 'lib/duplicate_one.rb', line: lineIn(duplicate, 'system(value)'), cwe: 'CWE-78' });
    expect(unresolved.state).toBe('not_analysed');
    expect(unresolved.reason).toContain('Duplicate');
  });

  it('answers not_analysed with an unknown reason when a send dispatch cannot be followed', async () => {
    const root = workspace(DYNAMIC);
    const { tracer } = await index(root);
    const dispatcher = read(root, 'lib/dispatcher.rb');
    const result = tracer.trace({ file: 'lib/dispatcher.rb', line: lineIn(dispatcher, 'tar -xf'), cwe: 'CWE-78' });
    expect(result.state).toBe('not_analysed');
    expect(result.reason.startsWith('unknown:')).toBe(true);
    expect(result.reason).toContain('send');
  });
});
