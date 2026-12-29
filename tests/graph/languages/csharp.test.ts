/**
 * C# language boundary (SEM-LANG-005).
 *
 * The claim this file checks is the declared C# boundary: the identity maps
 * `.cs` to the C# grammar and extractor, the maturity record names what the
 * corpus proves and what it does not claim, and the corpus holds class and
 * method spans, ASP.NET attribute and minimal-API routes, a field-typed call
 * bound through an interface registration, an argv source, a constant-argument
 * sink reported reachable, an uncalled method reported unreachable, a delegate
 * answered unknown and a parse failure.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { buildIndex, walkRepository } from '../../../src/graph/indexer.js';
import { identityForFile, languageIdentity } from '../../../src/graph/language-identity.js';
import { languageReport, languageStatus } from '../../../src/graph/language-maturity.js';
import { parseCSharpFile } from '../../../src/graph/parse/csharp.js';
import { GraphStore, sqliteAvailable } from '../../../src/graph/store.js';
import { Tracer } from '../../../src/graph/trace.js';
import type { Graph } from '../../../src/graph/types.js';

const HAS_SQLITE = sqliteAvailable();
const SERVICE = path.join(__dirname, '..', '..', 'fixtures', 'graph', 'csharp-service');
const DYNAMIC = path.join(__dirname, '..', '..', 'fixtures', 'graph', 'csharp-dynamic');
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
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-cs-'));
  dirs.push(root);
  copyTree(from, root);
  return root;
}

function lineIn(source: string, needle: string): number {
  return source.split('\n').findIndex((line) => line.includes(needle)) + 1;
}

function blockEnd(source: string, needle: string): number {
  const lines = source.split('\n');
  const start = lines.findIndex((line) => line.includes(needle));
  for (let i = start + 1; i < lines.length; i += 1) {
    if (lines[i] === '    }') return i + 1;
  }
  return 0;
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

describe('the C# identity and maturity declaration', () => {
  it('maps .cs to the C# grammar and extractor', () => {
    const identity = languageIdentity('csharp');
    expect(identity?.id).toBe('csharp');
    expect(identity?.lang).toBe('cs');
    expect(identity?.reader).toBe('extractor');
    expect(identity?.grammar).toBe('tree-sitter-c-sharp');
    expect(identity?.extensions).toEqual(['.cs']);
    expect(languageIdentity('c#')?.id).toBe('csharp');
    expect(identityForFile('src/Http/OrdersController.cs')?.id).toBe('csharp');
    expect(identityForFile('src/App.java')?.id).toBe('java');
  });

  it('declares the proven capabilities and the limits named in the boundary', () => {
    const status = languageStatus('csharp');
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
    expect(limits).toContain('delegate');
    expect(limits).toContain('Request');
    expect(limits).toContain('unreachable');
    expect(limits).toContain('obj/');
    expect(status?.maturity?.conformance).toContain('tests/graph/languages/csharp.test.ts');
    expect(languageReport().languages.find((language) => language.id === 'csharp')?.maturity).toBe('declared');
  });
});

describe('the C# extractor corpus', () => {
  it('reads an ASP.NET controller, its fields and both kinds of route with exact spans', async () => {
    const root = workspace(SERVICE);
    const source = read(root, 'src/Http/OrdersController.cs');
    const parsed = await parseCSharpFile('src/Http/OrdersController.cs', source);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.pkg).toBe('App.Http');
    expect(parsed.imports.map((entry) => entry.source)).toEqual(
      expect.arrayContaining(['App.Service', 'Microsoft.AspNetCore.Mvc']),
    );
    const controller = parsed.classes.find((decl) => decl.name === 'OrdersController');
    expect(controller?.startLine).toBe(lineIn(source, '[ApiController]'));
    expect(controller?.endLine).toBe(source.split('\n').length - 1);
    expect(controller?.bases).toEqual(['ControllerBase']);
    const show = parsed.functions.find((fn) => fn.qname === 'OrdersController.Show');
    expect(show?.kind).toBe('method');
    expect(show?.className).toBe('OrdersController');
    expect(show?.startLine).toBe(lineIn(source, '[HttpGet("{id}")]'));
    expect(show?.endLine).toBe(blockEnd(source, 'public IActionResult Show'));
    expect(parsed.routes.map((route) => `${route.verb} ${route.path}`)).toEqual([
      'GET /api/Orders/{id}',
      'POST /api/Orders/run',
    ]);
    expect(parsed.fields).toEqual([{ className: 'OrdersController', name: '_svc', type: 'IOrderService' }]);
    expect(parsed.sources.map((entry) => entry.root)).toContain('Request');
    const program = await parseCSharpFile('Program.cs', read(root, 'Program.cs'));
    expect(program.routes.map((route) => `${route.verb} ${route.path}`)).toEqual(['GET /run']);
    expect(program.diRegistrations).toEqual([
      { service: 'IOrderService', implementation: 'OrderService', file: 'Program.cs', line: lineIn(read(root, 'Program.cs'), 'AddScoped') },
    ]);
  });

  it('reads interfaces, classes and the dynamic and literal sinks with exact spans', async () => {
    const root = workspace(SERVICE);
    const source = read(root, 'src/Service/OrderService.cs');
    const parsed = await parseCSharpFile('src/Service/OrderService.cs', source);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.classes.map((decl) => `${decl.name}:${decl.bases.join(',')}`)).toEqual([
      'IOrderService:',
      'OrderService:IOrderService',
    ]);
    const sql = parsed.sinks.filter((sink) => sink.kind === 'sql_injection');
    expect(sql.map((sink) => `${sink.line}:${sink.dynamic}`)).toEqual([
      `${lineIn(source, 'new SqlCommand')}:true`,
      `${lineIn(source, 'cmd.ExecuteReader')}:false`,
    ]);
    const command = parsed.sinks.filter((sink) => sink.kind === 'command_exec');
    expect(command.find((sink) => sink.dynamic)?.line).toBe(lineIn(source, '"-c " + command'));
    expect(command.find((sink) => !sink.dynamic)?.line).toBe(lineIn(source, 'Process.Start("uptime")'));
  });

  it('reads an argv source in a console program and reports malformed C# as a parse error', async () => {
    const root = workspace(SERVICE);
    const report = await parseCSharpFile('tools/Report.cs', read(root, 'tools/Report.cs'));
    expect(report.sources.find((source) => source.kind === 'cli')?.root).toBe('Main(string[] args)');
    expect(report.sinks.filter((sink) => sink.kind === 'fs_read')).toHaveLength(1);
    const broken = await parseCSharpFile('broken.cs', 'class Broken {\n  public void Run( {\n');
    expect(broken.parseError).toBe('syntax errors present');
  });
});

describe.skipIf(!HAS_SQLITE)('C# in the graph', () => {
  it('counts .cs files as modelled and proves a request value through an interface to SQL and to a shell', async () => {
    const root = workspace(SERVICE);
    const walk = walkRepository(root);
    expect(walk.modelled.map((file) => file.path).sort()).toEqual([
      'Program.cs',
      'src/Http/OrdersController.cs',
      'src/Http/ReportsController.cs',
      'src/Service/OrderService.cs',
      'tools/Report.cs',
    ]);
    expect(walk.unanalysed.filter((entry) => entry.reason === 'language_not_modelled')).toEqual([]);
    const { graph, tracer } = await index(root);
    expect(graph.stats.byLang['cs']).toBe(5);
    expect(graph.stats.parseErrors).toBe(0);
    const service = read(root, 'src/Service/OrderService.cs');
    const sql = tracer.trace({ file: 'src/Service/OrderService.cs', line: lineIn(service, 'new SqlCommand'), cwe: 'CWE-89' });
    expect(sql.state).toBe('exploitable');
    expect(sql.evidence).toBe('taint');
    expect(sql.sink?.kind).toBe('sql_injection');
    expect(new Set(sql.path.map((hop) => hop.file)).size).toBeGreaterThan(1);
    const command = tracer.trace({ file: 'src/Service/OrderService.cs', line: lineIn(service, '"-c " + command'), cwe: 'CWE-78' });
    expect(command.state).toBe('exploitable');
    expect(command.entry?.detail).toContain('POST /api/Orders/run');
  });

  it('proves an argv path and a minimal-API path, and separates reachable from unreachable', async () => {
    const root = workspace(SERVICE);
    const { tracer } = await index(root);
    const report = read(root, 'tools/Report.cs');
    const argv = tracer.trace({ file: 'tools/Report.cs', line: lineIn(report, 'File.ReadAllText'), cwe: 'CWE-22' });
    expect(argv.state).toBe('exploitable');
    expect(argv.entry?.kind).toBe('cli');
    const program = read(root, 'Program.cs');
    const minimal = tracer.trace({ file: 'Program.cs', line: lineIn(program, 'Process.Start'), cwe: 'CWE-78' });
    expect(minimal.state).toBe('exploitable');
    expect(minimal.entry?.detail).toBe('aspnet-minimal GET /run');
    const service = read(root, 'src/Service/OrderService.cs');
    const literal = tracer.trace({ file: 'src/Service/OrderService.cs', line: lineIn(service, 'cmd.ExecuteReader'), cwe: 'CWE-89' });
    expect(literal.state).toBe('reachable');
    expect(literal.evidence).toBe('callgraph');
    const unused = tracer.trace({ file: 'src/Service/OrderService.cs', line: lineIn(service, 'Process.Start("uptime")'), cwe: 'CWE-78' });
    expect(unused.state).toBe('unreachable');
    expect(unused.path).toHaveLength(0);
  });

  it('answers not_analysed with an unknown reason when a delegate field holds the target', async () => {
    const root = workspace(DYNAMIC);
    const { graph, tracer } = await index(root);
    const worker = read(root, 'src/Worker.cs');
    const result = tracer.trace({ file: 'src/Worker.cs', line: lineIn(worker, 'Process.Start'), cwe: 'CWE-78' });
    expect(result.state).toBe('not_analysed');
    expect(result.reason.startsWith('unknown:')).toBe(true);
    expect(result.reason).toContain('Launch');
    expect(graph.unresolved?.some((item) => item.call.calleeText === 'Launch.Invoke')).toBe(true);
  });
});
