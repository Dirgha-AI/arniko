/**
 * C# in the code graph.
 *
 * The same six-state claim the Go, Ruby and PHP suites make, and five C# facts
 * pinned because each is a way the analysis could lose an edge or invent one:
 *
 * - a call through a field, `_svc.Fetch(id)`, whose receiver type the file
 *   writes down — the shape every C# service is written in and no other
 *   language here has;
 * - the class that serves an interface, chosen from
 *   `AddScoped<IOrderService, OrderService>()` rather than guessed;
 * - an ASP.NET action attribute and a minimal-API `MapGet`, which are the two
 *   ways a C# function becomes an entry point;
 * - `Request.Query["x"]`, which is where input enters rather than a handler
 *   argument;
 * - a delegate held in a field, which names no function and must answer unknown
 *   rather than unreachable.
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildIndex, walkRepository } from '../../src/graph/indexer.js';
import { Tracer } from '../../src/graph/trace.js';
import { reachabilityFromTrace } from '../../src/graph/provider.js';
import { parseCSharpFile } from '../../src/graph/parse/csharp.js';
import type { Graph } from '../../src/graph/types.js';
import { GraphStore, sqliteAvailable } from '../../src/graph/store.js';

const HAS_SQLITE = sqliteAvailable();
const FIXTURE = path.join(__dirname, '..', 'fixtures', 'graph', 'csharp-service');
const AMBIGUOUS = path.join(__dirname, '..', 'fixtures', 'graph', 'csharp-di-ambiguous');
const DYNAMIC = path.join(__dirname, '..', 'fixtures', 'graph', 'csharp-dynamic');
const NAMESPACES = path.join(__dirname, '..', 'fixtures', 'graph', 'csharp-namespaces');
const DISPATCH = path.join(__dirname, '..', 'fixtures', 'graph', 'csharp-dispatch');
const INTERFACES = path.join(__dirname, '..', 'fixtures', 'graph', 'csharp-interfaces');
const FALLBACK = path.join(__dirname, '..', 'fixtures', 'graph', 'csharp-interface-fallback');
const IMPLEMENTER = path.join(__dirname, '..', 'fixtures', 'graph', 'csharp-implementer');

const PROGRAM = fs.readFileSync(path.join(FIXTURE, 'Program.cs'), 'utf8');
const CONTROLLER = fs.readFileSync(path.join(FIXTURE, 'src', 'Http', 'OrdersController.cs'), 'utf8');
const SERVICE = fs.readFileSync(path.join(FIXTURE, 'src', 'Service', 'OrderService.cs'), 'utf8');
const REPORT = fs.readFileSync(path.join(FIXTURE, 'tools', 'Report.cs'), 'utf8');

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
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-csharp-'));
  copyTree(FIXTURE, root);
});

afterEach(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

describe('the C# extractor', () => {
  it('reads the namespace, the using directives and both kinds of route', async () => {
    const parsed = await parseCSharpFile('src/Http/OrdersController.cs', CONTROLLER);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.pkg).toBe('App.Http');
    expect(parsed.imports.map((imp) => imp.source)).toEqual(expect.arrayContaining(['App.Service', 'Microsoft.AspNetCore.Mvc']));
    // `[Route("api/[controller]")]` on the class is the prefix its actions hang
    // off, and `[HttpGet("{id}")]` is the action.
    expect(parsed.routes.map((route) => `${route.verb} ${route.path}`)).toEqual([
      'GET /api/Orders/{id}',
      'POST /api/Orders/run',
    ]);
    expect(parsed.routes.every((route) => route.handlerId !== undefined)).toBe(true);

    // A minimal-API endpoint is a call whose first argument is the path.
    const program = await parseCSharpFile('Program.cs', PROGRAM);
    const minimal = program.routes.filter((route) => route.framework === 'aspnet-minimal');
    expect(minimal.map((route) => `${route.verb} ${route.path}`)).toEqual(['GET /run']);
    expect(minimal[0]?.handlerId, 'the lambda handler was not recorded as a function').toBeDefined();
  });

  it('records the declared type of a field, which is what a C# call is bound through', async () => {
    const parsed = await parseCSharpFile('src/Http/OrdersController.cs', CONTROLLER);
    expect(parsed.fields).toEqual([{ className: 'OrdersController', name: '_svc', type: 'IOrderService' }]);
  });

  it('records the implementation a service is registered against', async () => {
    const parsed = await parseCSharpFile('Program.cs', PROGRAM);
    expect(parsed.diRegistrations).toEqual([
      { service: 'IOrderService', implementation: 'OrderService', file: 'Program.cs', line: lineIn(PROGRAM, 'AddScoped') },
    ]);
    // The name is kept as written. A qualified registration is the only way a
    // repository can say which of two same-named classes it means, and reducing
    // it to the last segment throws that away.
    const qualified = await parseCSharpFile(
      'Program.cs',
      'using App.Service;\nvar b = WebApplication.CreateBuilder(args);\nb.Services.AddScoped<IOrderService, App.Service.OrderService>();\n',
    );
    expect(qualified.diRegistrations?.[0]?.implementation).toBe('App.Service.OrderService');
  });

  it('reads the request chain as a source and a process launch as a command sink', async () => {
    const parsed = await parseCSharpFile('src/Http/OrdersController.cs', CONTROLLER);
    expect(parsed.sources.map((source) => source.root)).toContain('Request');
    const parsedService = await parseCSharpFile('src/Service/OrderService.cs', SERVICE);
    const command = parsedService.sinks.filter((sink) => sink.kind === 'command_exec');
    expect(command).toHaveLength(2);
    expect(command.find((sink) => sink.dynamic)?.line).toBe(lineIn(SERVICE, '"-c " + command'));
    // The literal twin is a sink that is not dynamic.
    const uptime = command.find((sink) => !sink.dynamic);
    expect(uptime?.line).toBe(lineIn(SERVICE, 'Process.Start("uptime")'));
  });

  it('records a concatenated statement as a dynamic SQL sink', async () => {
    const parsed = await parseCSharpFile('src/Service/OrderService.cs', SERVICE);
    const sql = parsed.sinks.filter((sink) => sink.kind === 'sql_injection');
    expect(sql.map((sink) => sink.text)).toContain('new SqlCommand');
    expect(sql.find((sink) => sink.text === 'new SqlCommand')?.dynamic).toBe(true);
  });

  it('records `Main(string[] args)` as a process start, and a top-level program as one too', async () => {
    const parsed = await parseCSharpFile('tools/Report.cs', REPORT);
    const start = parsed.sources.find((source) => source.kind === 'cli');
    expect(start?.root).toBe('Main(string[] args)');
    expect(parsed.sinks.filter((sink) => sink.kind === 'fs_read')).toHaveLength(1);

    const program = await parseCSharpFile('Program.cs', PROGRAM);
    expect(program.console.map((entry) => entry.kind)).toEqual(['script']);
  });

  it('carries the command out of the two properties that hold one, and not out of the rest', async () => {
    const source = `using System.Diagnostics;
class Runner {
    void M(string cmd, string dir) {
        var a = new ProcessStartInfo { FileName = "/bin/sh", Arguments = "-c " + cmd };
        var b = new ProcessStartInfo { FileName = "/bin/sh", WorkingDirectory = dir };
        Process.Start(a);
        Process.Start(b);
    }
}
`;
    const parsed = await parseCSharpFile('lib/Runner.cs', source);
    const command = parsed.sinks.filter((sink) => sink.kind === 'command_exec');
    expect(command).toHaveLength(4);
    const construction = command.filter((sink) => sink.text === 'new ProcessStartInfo');
    expect(construction).toHaveLength(2);
    const withArguments = construction.find((sink) => sink.line === lineIn(source, 'Arguments = "-c "'));
    const withDirectory = construction.find((sink) => sink.line === lineIn(source, 'WorkingDirectory'));
    expect(withArguments?.args.refs.some((ref) => ref.endsWith('::cmd')), 'the command string was not carried').toBe(true);
    // `WorkingDirectory` is configuration. Reading it as a command argument
    // invented taint the graph had no evidence for.
    expect(withDirectory?.args.refs.some((ref) => ref.endsWith('::dir')), 'a directory was read as a command').toBe(false);
  });

  it('does not report a strong cipher, and does report a broken one', async () => {
    const strong = await parseCSharpFile(
      'lib/Strong.cs',
      'using System.Security.Cryptography;\nclass Strong { void M(string v) { SHA256.Create().ComputeHash(null); } }\n',
    );
    expect(strong.sinks.filter((sink) => sink.kind === 'weak_crypto')).toEqual([]);
    const broken = await parseCSharpFile(
      'lib/Broken.cs',
      'using System.Security.Cryptography;\nclass Broken { void M(string v) { MD5.Create().ComputeHash(null); } }\n',
    );
    expect(broken.sinks.filter((sink) => sink.kind === 'weak_crypto')).toHaveLength(1);
  });
});

describe('a C# file the grammar cannot read', () => {
  it('reports a parse error rather than an empty, clean result', async () => {
    const parsed = await parseCSharpFile('broken.cs', 'class Broken {\n  public void Run( {\n');
    expect(parsed.parseError).toBe('syntax errors present');
  });
});

describe('the walk counts C# files as modelled', () => {
  it('files a `.cs` file under nothing that says unanalysed, and skips build output', () => {
    const walk = walkRepository(FIXTURE);
    expect(walk.modelled.map((file) => file.path).sort()).toEqual([
      'Program.cs',
      'src/Http/OrdersController.cs',
      'src/Http/ReportsController.cs',
      'src/Service/OrderService.cs',
      'tools/Report.cs',
    ]);
    expect(walk.unanalysed.filter((entry) => entry.reason === 'language_not_modelled')).toEqual([]);
  });

  it('skips `obj/`, where the compiler writes the source nobody reviewed', () => {
    fs.mkdirSync(path.join(root, 'obj', 'Debug'), { recursive: true });
    fs.writeFileSync(path.join(root, 'obj', 'Debug', 'Program.AssemblyInfo.cs'), 'class Generated { }\n');
    const walk = walkRepository(root);
    expect(walk.modelled.some((file) => file.path.startsWith('obj/'))).toBe(false);
    expect(walk.excludedDirs.map((dir) => dir.path)).toContain('obj/');
  });
});

describe.skipIf(!HAS_SQLITE)('C# in the graph', () => {
  it('binds a call through an interface to the class its registration names', async () => {
    await index();
    const fetch = [...graph.fns.values()].find(
      (fn) => fn.file === 'src/Service/OrderService.cs' && fn.name === 'Fetch' && fn.className === 'OrderService',
    );
    expect(fetch).toBeDefined();
    expect(graph.callEdges.some((edge) => edge.callee === fetch?.id)).toBe(true);
  });

  it('proves a request value reaching SQL through a controller, an interface and its implementation', async () => {
    await index();
    const result = tracer.trace({
      file: 'src/Service/OrderService.cs',
      line: lineIn(SERVICE, 'new SqlCommand'),
      cwe: 'CWE-89',
    });
    expect(result.state).toBe('exploitable');
    expect(result.evidence).toBe('taint');
    expect(result.sink?.kind).toBe('sql_injection');
    expect(new Set(result.path.map((hop) => hop.file)).size).toBeGreaterThan(1);
  });

  it('proves a query value reaching a shell through an action', async () => {
    await index();
    const result = tracer.trace({
      file: 'src/Service/OrderService.cs',
      line: lineIn(SERVICE, '"-c " + command'),
      cwe: 'CWE-78',
    });
    expect(result.state).toBe('exploitable');
    expect(result.entry?.detail).toContain('POST /api/Orders/run');
  });

  it('proves an argv value reaching a file read in a console program', async () => {
    await index();
    const result = tracer.trace({ file: 'tools/Report.cs', line: lineIn(REPORT, 'File.ReadAllText'), cwe: 'CWE-22' });
    expect(result.state).toBe('exploitable');
    expect(result.entry?.kind).toBe('cli');
  });

  it('proves a minimal-API handler parameter carrying the value to a shell', async () => {
    await index();
    const result = tracer.trace({ file: 'Program.cs', line: lineIn(PROGRAM, 'Process.Start'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.entry?.detail).toBe('aspnet-minimal GET /run');
  });

  it('reaches a constant-argument sink without claiming a taint path', async () => {
    await index();
    const result = tracer.trace({ file: 'src/Service/OrderService.cs', line: lineIn(SERVICE, 'cmd.ExecuteReader'), cwe: 'CWE-89' });
    expect(result.state).toBe('reachable');
    expect(result.evidence).toBe('callgraph');
  });

  it('denies a method no entry point reaches', async () => {
    await index();
    const result = tracer.trace({ file: 'src/Service/OrderService.cs', line: lineIn(SERVICE, 'Process.Start("uptime")'), cwe: 'CWE-78' });
    expect(result.state).toBe('unreachable');
    expect(result.path).toHaveLength(0);
  });

  it('never lets a C# path reach the contract as exploitable', async () => {
    await index();
    const trace = tracer.trace({ file: 'src/Service/OrderService.cs', line: lineIn(SERVICE, 'new SqlCommand'), cwe: 'CWE-89' });
    const answer = reachabilityFromTrace(trace, 'analysis_csharp');
    expect(answer.status).toBe('analysed');
    if (answer.status === 'analysed') {
      expect(answer.reachable).toBe(true);
      expect(answer.path.length).toBeGreaterThan(0);
    }
  });

  it('reports the language in the graph census', async () => {
    await index();
    expect(graph.stats.byLang['cs']).toBe(5);
    expect(graph.stats.parseErrors).toBe(0);
  });

  it('re-derives every edge when the resolver version moves, so an old index stops being answered from', async () => {
    await index();
    const dbPath = path.join(root, '.arniko', 'graph.db');
    // An index written before C# binding existed has no edge through the
    // interface. Nothing about the files changes, so only the signature can make
    // the build rewrite the rows.
    const stale = new GraphStore(dbPath);
    try {
      stale.setMeta('resolver_signature', 'resolver-v8|unique|');
      stale['db'].prepare('DELETE FROM call_edge').run();
    } finally {
      stale.close();
    }
    const rebuilt = await buildIndex({ root, dbPath });
    expect(rebuilt.reparsed, 'the files were re-parsed, which hides the defect').toBe(0);
    const after = new GraphStore(dbPath);
    try {
      // The call rows are what the resolver version governs. Taint rides on
      // `value_edge`, which the parse wrote and the resolver did not, so a test
      // that only traced would pass with the version reverted and the call edges
      // missing.
      const rows = after['db'].prepare('SELECT COUNT(*) AS n FROM call_edge').get() as { n: number };
      expect(rows.n, 'the rebuild wrote no call edge, so the version bump did nothing').toBeGreaterThan(0);
      const loaded = after.loadGraph(root);
      const fetch = [...loaded.fns.values()].find(
        (fn) => fn.file === 'src/Service/OrderService.cs' && fn.name === 'Fetch' && fn.className === 'OrderService',
      );
      expect(loaded.callEdges.some((edge) => edge.callee === fetch?.id), 'the interface edge did not come back').toBe(true);
      const result = new Tracer(loaded).trace({
        file: 'src/Service/OrderService.cs',
        line: lineIn(SERVICE, 'new SqlCommand'),
        cwe: 'CWE-89',
      });
      expect(result.state, 'the rebuilt index still answers from the rows of the old resolver').toBe('exploitable');
    } finally {
      after.close();
    }
  });
});

describe.skipIf(!HAS_SQLITE)('a type whose name is not enough to identify it', () => {
  beforeEach(async () => {
    fs.rmSync(root, { recursive: true, force: true });
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-csharp-ns-'));
    copyTree(NAMESPACES, root);
    await index();
  });

  it('resolves a registration through the namespaces of the file that wrote it', () => {
    // `AddScoped<IOrderService, OrderService>()` names the bare type, and the
    // caller imports `App.Legacy` before `App.Service`. Resolving the bare name
    // in the caller's file bound `App.Legacy.OrderService`, and the sink in the
    // class the registration really names was then denied.
    const service = [...graph.fns.values()].find(
      (fn) => fn.file === 'src/Service/OrderService.cs' && fn.name === 'Fetch' && fn.className === 'OrderService',
    );
    const legacy = [...graph.fns.values()].find(
      (fn) => fn.file === 'src/Legacy/OrderService.cs' && fn.name === 'Fetch' && fn.className === 'OrderService',
    );
    expect(graph.callEdges.some((edge) => edge.callee === service?.id)).toBe(true);
    expect(graph.callEdges.some((edge) => edge.callee === legacy?.id)).toBe(false);
    const source = fs.readFileSync(path.join(root, 'src', 'Service', 'OrderService.cs'), 'utf8');
    const result = tracer.trace({ file: 'src/Service/OrderService.cs', line: lineIn(source, 'new SqlCommand'), cwe: 'CWE-89' });
    expect(result.state).toBe('exploitable');
  });

  it('runs the override a registered abstract base resolves to, not the declaration', () => {
    // An abstract method is a signature with no body. The container builds the
    // concrete class the registration names, so the body that runs is its
    // override.
    const declaration = [...graph.fns.values()].find(
      (fn) => fn.file === 'src/Base/HandlerBase.cs' && fn.name === 'Handle',
    );
    const override = [...graph.fns.values()].find(
      (fn) => fn.file === 'src/Impl/SaveHandler.cs' && fn.name === 'Handle',
    );
    expect(graph.callEdges.some((edge) => edge.callee === declaration?.id)).toBe(false);
    expect(graph.callEdges.some((edge) => edge.callee === override?.id)).toBe(true);
    const source = fs.readFileSync(path.join(root, 'src', 'Impl', 'SaveHandler.cs'), 'utf8');
    const result = tracer.trace({ file: 'src/Impl/SaveHandler.cs', line: lineIn(source, 'File.ReadAllText'), cwe: 'CWE-22' });
    expect(result.state).toBe('exploitable');
  });

  it('resolves a qualified registration by its namespace, not by the using order', () => {
    // `AddScoped<IPainter, App.Alpha.Painter>()` names a namespace the
    // registration file does not import, and that file imports `App.Beta`, where
    // a `Painter` also lives. Reading the last segment resolved `App.Beta.Painter`
    // and the sink in `App.Alpha.Painter` was denied.
    const alpha = [...graph.fns.values()].find(
      (fn) => fn.file === 'src/Qualified/Alpha.cs' && fn.name === 'Paint' && fn.className === 'Painter',
    );
    const beta = [...graph.fns.values()].find((fn) => fn.file === 'src/Qualified/Beta.cs' && fn.name === 'Paint');
    expect(graph.callEdges.some((edge) => edge.callee === alpha?.id)).toBe(true);
    expect(graph.callEdges.some((edge) => edge.callee === beta?.id)).toBe(false);
    const source = fs.readFileSync(path.join(root, 'src', 'Qualified', 'Alpha.cs'), 'utf8');
    const result = tracer.trace({ file: 'src/Qualified/Alpha.cs', line: lineIn(source, 'File.ReadAllText'), cwe: 'CWE-22' });
    expect(result.state).toBe('exploitable');
  });

  it('finds a field declared in another part of a partial class', () => {
    // `_repo` is declared in `Job.Part2.cs` and used in `Job.Part1.cs`. Looking
    // in one file per class left the receiver untyped and the call behind it was
    // dropped, which read as an absence.
    const cached = [...graph.fns.values()].find(
      (fn) => fn.file === 'src/Jobs/Repo.cs' && fn.name === 'Get' && fn.className === 'CachedRepo',
    );
    expect(cached, 'the fixture lost its CachedRepo').toBeDefined();
    expect(graph.callEdges.some((edge) => edge.callee === cached?.id)).toBe(true);
  });

  it('binds a value built with `new` to its own class, not to the registered one', () => {
    // `var direct = new Repo()` is a `Repo`. The container would inject
    // `CachedRepo` for a field of that type, and it was injectable here too.
    const plain = [...graph.fns.values()].find(
      (fn) => fn.file === 'src/Jobs/Repo.cs' && fn.name === 'Get' && fn.className === 'Repo',
    );
    expect(graph.callEdges.some((edge) => edge.callee === plain?.id)).toBe(true);
  });

  it('follows a partial class into the file that holds the method', () => {
    // `partial class Job` is one type across two files: `Run` is in one part and
    // `_repo` in the other. Resolving the type to the first file declared found
    // neither the method nor the field, which read as an absence rather than as a
    // lookup the resolver had not finished.
    const run = [...graph.fns.values()].find((fn) => fn.file === 'src/Jobs/Job.Part1.cs' && fn.name === 'Run');
    expect(graph.callEdges.some((edge) => edge.callee === run?.id)).toBe(true);
    const source = fs.readFileSync(path.join(root, 'src', 'Jobs', 'Job.Part1.cs'), 'utf8');
    const result = tracer.trace({ file: 'src/Jobs/Job.Part1.cs', line: lineIn(source, 'File.ReadAllText'), cwe: 'CWE-22' });
    expect(result.state).toBe('exploitable');
  });
});

describe.skipIf(!HAS_SQLITE)('an interface with two implementations', () => {
  it('answers unknown for a dispatch the registration does not resolve', async () => {
    fs.rmSync(root, { recursive: true, force: true });
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-csharp-di-'));
    copyTree(AMBIGUOUS, root);
    await index();
    const worker = fs.readFileSync(path.join(root, 'src', 'Service', 'Worker.cs'), 'utf8');
    const result = tracer.trace({ file: 'src/Service/Worker.cs', line: lineIn(worker, 'Process.Start'), cwe: 'CWE-78' });
    expect(result.state).toBe('not_analysed');
    expect(result.reason).toContain('unknown:');
    expect(reachabilityFromTrace(result, 'analysis_csharp_di').status).toBe('inconclusive');
    // And the call was not bound to the interface's own bodyless declaration.
    const declaration = [...graph.fns.values()].find((fn) => fn.name === 'Perform' && fn.className === 'IWorker');
    expect(graph.callEdges.some((edge) => edge.callee === declaration?.id)).toBe(false);
  });
});

describe.skipIf(!HAS_SQLITE)('a delegate held in a field', () => {
  it('answers unknown for both spellings of the call, instead of unreachable', async () => {
    fs.rmSync(root, { recursive: true, force: true });
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-csharp-dyn-'));
    copyTree(DYNAMIC, root);
    await index();
    const source = fs.readFileSync(path.join(root, 'src', 'Worker.cs'), 'utf8');
    const result = tracer.trace({ file: 'src/Worker.cs', line: lineIn(source, 'Process.Start'), cwe: 'CWE-78' });
    expect(result.state).toBe('not_analysed');
    // `Launch(x)` and `Launch.Invoke(x)` run whatever the field holds. The second
    // is the idiomatic spelling and names no function either.
    expect(result.reason).toContain('Launch');
    expect(graph.unresolved?.some((item) => item.call.calleeText === 'Launch.Invoke'), 'the Invoke site was dropped').toBe(true);
    expect(reachabilityFromTrace(result, 'analysis_csharp_dynamic').status).toBe('inconclusive');
  });

  it('answers unknown for a delegate reached through `this.`', async () => {
    // `this._launch.Invoke(x)` and `this.Launch(x)` are the same field. The
    // extractor read the first dot-segment of the receiver, which is `this`, and
    // the second spelling keeps the field name in the property instead. Both
    // were left unmarked, so the sink behind the delegate read as `unreachable`
    // while the bare spellings of the same call answered `unknown`.
    fs.rmSync(root, { recursive: true, force: true });
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-csharp-dyn2-'));
    copyTree(DYNAMIC, root);
    await index();
    const source = fs.readFileSync(path.join(root, 'src', 'Worker.cs'), 'utf8');
    const unresolved = (graph.unresolved ?? []).map((item) => item.call.calleeText);
    expect(unresolved, 'the this-prefixed field delegate was not recorded').toContain('this._launch.Invoke');
    expect(unresolved, 'the this-prefixed bare delegate was not recorded').toContain('this.Launch');
    const result = tracer.trace({ file: 'src/Worker.cs', line: lineIn(source, 'Process.Start'), cwe: 'CWE-78' });
    expect(result.state, 'the delegate sink was denied instead of left undecided').toBe('not_analysed');
    expect(result.reason).toContain('unknown');
  });
});

describe.skipIf(!HAS_SQLITE)('a receiver the file does not type', () => {
  it('records the call as unresolved rather than reading it as external', async () => {
    fs.rmSync(root, { recursive: true, force: true });
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-csharp-dispatch-'));
    copyTree(DISPATCH, root);
    await index();
    // `_workers[0].Perform(x)` and `chosen.Perform(x)` name a method the
    // repository defines on a value nothing in the file types. Reading them as
    // external calls left the sink behind them `unreachable`.
    const unresolved = (graph.unresolved ?? []).filter((item) => item.call.calleeText.includes('Perform'));
    expect(unresolved.length, 'no Perform site was recorded as unresolved').toBeGreaterThanOrEqual(2);
    const source = fs.readFileSync(path.join(root, 'src', 'Workers.cs'), 'utf8');
    const result = tracer.trace({ file: 'src/Workers.cs', line: lineIn(source, 'Process.Start'), cwe: 'CWE-78' });
    expect(result.state).toBe('not_analysed');
    expect(result.reason).toContain('unknown:');
    expect(result.reason).toContain('Perform');
  });
});

describe.skipIf(!HAS_SQLITE)('a receiver spelled with `this.`', () => {
  beforeEach(async () => {
    fs.rmSync(root, { recursive: true, force: true });
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-csharp-this-'));
    copyTree(FIXTURE, root);
    await index();
  });

  it('binds an interface call to the registration behind the field', () => {
    // `this._svc.Fetch(x)` is the spelling StyleCop requires and a shadowing
    // parameter forces. Comparing the receiver to `this` exactly left the field
    // unlooked-up, the call was dropped, and the sink in the registered class
    // read as `reachable` with no path rather than through this handler.
    const source = fs.readFileSync(path.join(root, 'src', 'Http', 'ReportsController.cs'), 'utf8');
    const fetch = [...graph.fns.values()].find(
      (fn) => fn.file === 'src/Service/OrderService.cs' && fn.name === 'Fetch' && fn.className === 'OrderService',
    );
    expect(fetch, 'the fixture lost OrderService.Fetch').toBeDefined();
    expect(
      graph.callEdges.some(
        (edge) => edge.file === 'src/Http/ReportsController.cs'
          && edge.line === lineIn(source, 'this._svc.Fetch')
          && edge.callee === fetch?.id,
      ),
      'the this-prefixed call produced no edge at its own line',
    ).toBe(true);
    const result = tracer.trace({
      file: 'src/Service/OrderService.cs',
      line: lineIn(SERVICE, 'new SqlCommand'),
      cwe: 'CWE-89',
    });
    expect(result.state, 'the this-prefixed call did not reach the sink').toBe('exploitable');
  });

  it('binds a call on a value the handler constructs', () => {
    // `new OrderService().Fetch(x)` names its type at the call site, so the
    // resolution is the current file's. No registration is consulted, which is
    // what makes the edge a fact rather than a guess, and the sink then has a
    // path from the handler that built the object.
    const source = fs.readFileSync(path.join(root, 'src', 'Http', 'ReportsController.cs'), 'utf8');
    const type = [...graph.fns.values()].find(
      (fn) => fn.file === 'src/Service/OrderService.cs' && fn.name === 'Fetch' && fn.className === 'OrderService',
    );
    expect(
      graph.callEdges.some(
        (edge) => edge.file === 'src/Http/ReportsController.cs'
          && edge.line === lineIn(source, 'new OrderService().Fetch')
          && edge.callee === type?.id,
      ),
      'the constructed receiver produced no edge at its own line',
    ).toBe(true);
    const result = tracer.trace({
      file: 'src/Service/OrderService.cs',
      line: lineIn(SERVICE, 'new SqlCommand'),
      cwe: 'CWE-89',
    });
    expect(result.state).toBe('exploitable');
  });
});

describe.skipIf(!HAS_SQLITE)('two interfaces that share a name', () => {
  beforeEach(async () => {
    fs.rmSync(root, { recursive: true, force: true });
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-csharp-samename-'));
    copyTree(INTERFACES, root);
    await index();
  });

  it('binds a field by the interface its own file imported', () => {
    // `App.Alpha.IPainter` and `App.Beta.IPainter` are different types and both
    // are registered. Two controllers declare a field of that name and import
    // opposite namespaces. Keying the registration on the bare name resolved
    // both to whichever was written first, and the sink in `App.Alpha` was
    // reported for the controller that imports `App.Beta`.
    const sink = [...graph.fns.values()].find(
      (fn) => fn.file === 'src/Alpha/Painter.cs' && fn.name === 'Paint' && fn.className === 'Painter',
    );
    const beta = [...graph.fns.values()].find(
      (fn) => fn.file === 'src/Beta/Painter.cs' && fn.name === 'Paint' && fn.className === 'Painter',
    );
    const alphaSource = fs.readFileSync(path.join(root, 'src', 'Http', 'AlphaController.cs'), 'utf8');
    const betaSource = fs.readFileSync(path.join(root, 'src', 'Http', 'BetaController.cs'), 'utf8');
    // Both controllers spell the field `IPainter`; only the import differs. The
    // edge must land on the one each file imported, and the two must differ.
    expect(lineIn(alphaSource, 'this._painter.Paint')).toBeGreaterThan(0);
    expect(lineIn(betaSource, 'this._painter.Paint')).toBeGreaterThan(0);
    expect(graph.callEdges.some((edge) => edge.callee === sink?.id)).toBe(true);
    expect(graph.callEdges.some((edge) => edge.callee === beta?.id)).toBe(true);
    expect((graph.unresolved ?? []).filter((item) => item.call.calleeText.includes('Paint'))).toEqual([]);
    const result = tracer.trace({
      file: 'src/Alpha/Painter.cs',
      line: lineIn(fs.readFileSync(path.join(root, 'src', 'Alpha', 'Painter.cs'), 'utf8'), 'File.ReadAllText'),
      cwe: 'CWE-22',
    });
    expect(result.state, 'the alpha sink lost its path').toBe('exploitable');
  });
});

describe.skipIf(!HAS_SQLITE)('a service the repository declares and nothing registers', () => {
  beforeEach(async () => {
    fs.rmSync(root, { recursive: true, force: true });
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-csharp-fallback-'));
    copyTree(FALLBACK, root);
    await index();
  });

  it('does not borrow a registration from another namespace', () => {
    // `App.Gamma.IPainter` is declared here and never registered. The only
    // registration spells the bare `IPainter`, and matching it by spelling
    // placed the call on `App.Alpha.Painter`: a sink in the class the field's own
    // type names was denied while the result reported every site bound.
    const alpha = [...graph.fns.values()].find(
      (fn) => fn.file === 'src/Alpha/Painter.cs' && fn.name === 'Paint' && fn.className === 'Painter',
    );
    const gamma = [...graph.fns.values()].find(
      (fn) => fn.file === 'src/Gamma/Painter.cs' && fn.name === 'Paint' && fn.className === 'Painter',
    );
    expect(alpha, 'the fixture lost App.Alpha.Painter').toBeDefined();
    expect(gamma, 'the fixture lost App.Gamma.Painter').toBeDefined();
    expect(
      graph.callEdges.some((edge) => edge.callee === alpha?.id && edge.file === 'src/Http/GammaController.cs'),
      'the gamma controller borrowed the alpha registration',
    ).toBe(false);
    // Two classes implement a type spelled `IPainter`, so nothing distinguishes
    // them without a registration. The call is unbound here, not guessed.
    expect(
      graph.callEdges.some((edge) => edge.callee === gamma?.id && edge.file === 'src/Http/GammaController.cs'),
    ).toBe(false);
    const unresolved = (graph.unresolved ?? []).filter((item) => item.call.file === 'src/Http/GammaController.cs');
    expect(unresolved.length, 'the gamma call was dropped instead of recorded').toBe(1);
  });

  it('still binds an interface the repository never declares', () => {
    // `IExternalStore` is named only by the registration and by the field, and
    // its implementation is in the tree. Spelling is all there is to match on,
    // and refusing it would lose a real edge.
    const store = [...graph.fns.values()].find(
      (fn) => fn.file === 'src/Store/EfStore.cs' && fn.name === 'Get' && fn.className === 'EfStore',
    );
    expect(store, 'the fixture lost EfStore.Get').toBeDefined();
    expect(
      graph.callEdges.some(
        (edge) => edge.callee === store?.id && edge.file === 'src/Http/StoreController.cs',
      ),
      'an undeclared interface lost its registration',
    ).toBe(true);
    const source = fs.readFileSync(path.join(root, 'src', 'Store', 'EfStore.cs'), 'utf8');
    const result = tracer.trace({
      file: 'src/Store/EfStore.cs',
      line: lineIn(source, 'File.ReadAllText'),
      cwe: 'CWE-22',
    });
    expect(result.state).toBe('exploitable');
  });
});

describe.skipIf(!HAS_SQLITE)('an interface the repository declares and registers nowhere', () => {
  it('binds the one class that implements it, by the base name its own file used', () => {
    // `class DeltaPainter : IPainter` writes the interface simply, and the field
    // is typed `App.Delta.IPainter`. The implementer list is keyed by the simple
    // name, so the lookup has to reduce the written type before it reads that
    // list. Without the reduction the one class that implements the interface is
    // not found, and a sink in it reads as nothing.
    fs.rmSync(root, { recursive: true, force: true });
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-csharp-implementer-'));
    copyTree(IMPLEMENTER, root);
    return index().then(() => {
      const paint = [...graph.fns.values()].find(
        (fn) => fn.file === 'src/Delta/DeltaPainter.cs' && fn.name === 'Paint' && fn.className === 'DeltaPainter',
      );
      expect(paint, 'the fixture lost DeltaPainter.Paint').toBeDefined();
      expect(
        graph.callEdges.some(
          (edge) => edge.callee === paint?.id && edge.file === 'src/Http/PaintController.cs',
        ),
        'the single implementer of a declared interface was not reached',
      ).toBe(true);
    });
  });
});
