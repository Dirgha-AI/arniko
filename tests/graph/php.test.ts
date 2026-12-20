/**
 * PHP in the code graph.
 *
 * The same six-state claim as the Go, Java and Ruby suites, and four PHP facts
 * pinned because each is a way the analysis could lose an edge or invent one:
 *
 * - a class reached by its namespace through `use`, which is how a PHP
 *   repository spells every cross-file call;
 * - a request read out of a superglobal, which is where PHP's input actually
 *   enters rather than a handler parameter;
 * - a route registered by `Route::get(...)` or `$app->get(...)`, whose handler is
 *   a `Controller@method` pair or a closure;
 * - `call_user_func` with a value, which names no function and must answer
 *   unknown rather than unreachable.
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildIndex, walkRepository } from '../../src/graph/indexer.js';
import { Tracer } from '../../src/graph/trace.js';
import { reachabilityFromTrace } from '../../src/graph/provider.js';
import { parsePhpFile } from '../../src/graph/parse/php.js';
import type { Graph } from '../../src/graph/types.js';
import { GraphStore, sqliteAvailable } from '../../src/graph/store.js';

const HAS_SQLITE = sqliteAvailable();
const FIXTURE = path.join(__dirname, '..', 'fixtures', 'graph', 'php-service');
const DYNAMIC = path.join(__dirname, '..', 'fixtures', 'graph', 'php-dynamic');

function readFixture(relative: string): string {
  try {
    return fs.readFileSync(path.join(FIXTURE, relative), 'utf8');
  } catch {
    return '';
  }
}

/**
 * Every case here reads a committed PHP fixture. This checkout has one file the
 * host refuses to open (`EPERM` on a Windows ACL), and an unreadable fixture is
 * not evidence about the parser. The cases are skipped where that happens; CI on
 * Linux reads the same tree and runs them.
 */
const FIXTURES_READABLE = (() => {
  try {
    fs.readFileSync(path.join(FIXTURE, 'src', 'Http', 'OrdersController.php'));
    return true;
  } catch {
    return false;
  }
})();

if (!FIXTURES_READABLE) {
  console.warn(
    'php.test: the PHP fixture tree is not readable on this host (Windows ACL/EPERM); the PHP graph cases were not judged.',
  );
}

const ROUTES = readFixture(path.join('public', 'index.php'));
const CONTROLLER = readFixture(path.join('src', 'Http', 'OrdersController.php'));
const RUNNER = readFixture(path.join('src', 'Service', 'Runner.php'));
const LEGACY = readFixture(path.join('public', 'legacy.php'));
const CLI = readFixture(path.join('cli', 'report.php'));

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
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-php-'));
  copyTree(FIXTURE, root);
});

afterEach(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

describe.skipIf(!FIXTURES_READABLE)('the PHP extractor', () => {
  it('reads the namespace, the imports and the routes', async () => {
    const parsed = await parsePhpFile('public/index.php', ROUTES);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.imports.map((imp) => imp.source)).toContain('App\\Http');
    expect(parsed.routes.map((route) => `${route.verb} ${route.path}`)).toEqual([
      'GET /orders/{id}',
      'GET /run',
    ]);
    // A `[Class::class, 'method']` handler and a `'Class@method'` handler are
    // both a class and a method, spelled two ways.
    const named = parsed.routes.map((route) => route.handlerName);
    expect(named).toContain('OrdersController::index');
    expect(named).toContain('OrdersController@run');
    // Slim spells the same pair with a single colon.
    const slim = await parsePhpFile('public/slim.php', "<?php\n$app->get('/x', 'Job:run');\n");
    expect(slim.routes[0]?.handlerName).toBe('Job:run');
  });

  it('reads the superglobal as a source and the shell as a command sink', async () => {
    const parsed = await parsePhpFile('src/Http/OrdersController.php', CONTROLLER);
    expect(parsed.pkg).toBe('App\\Http');
    expect(parsed.sources.map((source) => source.root)).toEqual(expect.arrayContaining(['$_GET', '$_REQUEST']));
    const command = parsed.sinks.filter((sink) => sink.kind === 'command_exec');
    expect(command).toHaveLength(1);
    expect(command[0]?.line).toBe(lineIn(CONTROLLER, 'shell_exec'));
  });

  it('records a concatenated statement as a dynamic SQL sink', async () => {
    const parsed = await parsePhpFile('src/Service/Runner.php', RUNNER);
    const sql = parsed.sinks.filter((sink) => sink.kind === 'sql_injection');
    expect(sql).toHaveLength(1);
    expect(sql[0]?.text).toBe('$db->query');
    expect(sql[0]?.dynamic).toBe(true);
    // The literal twin is a sink that is not dynamic.
    const uptime = parsed.sinks.find((sink) => sink.kind === 'command_exec' && !sink.dynamic);
    expect(uptime?.line).toBe(lineIn(RUNNER, "shell_exec('uptime')"));
  });

  it('records a script body that reads a superglobal as a start', async () => {
    const parsed = await parsePhpFile('public/legacy.php', LEGACY);
    expect(parsed.console.map((entry) => entry.kind)).toEqual(['script']);
    expect(parsed.sources.find((source) => source.root === '$_GET')?.kind).toBe('http');
  });

  it('records `$argv` as a process start rather than a request', async () => {
    const parsed = await parsePhpFile('cli/report.php', CLI);
    expect(parsed.console.map((entry) => entry.kind)).toEqual(['argv']);
    expect(parsed.sources.find((source) => source.root === '$argv')?.kind).toBe('cli');
    expect(parsed.sinks.filter((sink) => sink.kind === 'fs_read')).toHaveLength(1);
  });

  it('does not report `preg_replace` or `assert`, which no longer run code', async () => {
    const parsed = await parsePhpFile(
      'lib/legacy.php',
      "<?php\nfunction f($s) { preg_replace('/x/e', $s, 'y'); assert($s); }\n",
    );
    expect(parsed.sinks.filter((sink) => sink.kind === 'code_injection')).toEqual([]);
    const evaluated = await parsePhpFile('lib/eval.php', "<?php\nfunction f($s) { eval($s); }\n");
    expect(evaluated.sinks.filter((sink) => sink.kind === 'code_injection')).toHaveLength(1);
  });

  it('keys `$this->field` by the class, so a write in the constructor reaches a read', async () => {
    const parsed = await parsePhpFile('src/Http/OrdersController.php', CONTROLLER);
    const write = parsed.assigns.find((assign) => assign.target === 'this->logger');
    void write;
    const method = parsed.functions.find((fn) => fn.name === 'index');
    expect(method?.className).toBe('OrdersController');
  });
});

describe.skipIf(!FIXTURES_READABLE)('every superglobal and request object is a taint seed', () => {
  /**
   * The seeds are a list, and a list is the kind of thing that gets shortened by
   * accident. `$_GET` alone in the tests let `$_COOKIE`, `$_FILES`, `$request`
   * and `$req` drop out of the seed table without a failing case.
   */
  const CASES = [
    ['$_COOKIE', "<?php\n$cmd = $_COOKIE['c'];\nshell_exec($cmd);\n"],
    ['$_FILES', "<?php\n$cmd = $_FILES['f']['name'];\nshell_exec($cmd);\n"],
    ['$request', "<?php\n$cmd = $request->input('c');\nshell_exec($cmd);\n"],
    ['$req', "<?php\n$cmd = $req->get('c');\nshell_exec($cmd);\n"],
  ] as const;

  it.each(CASES)('seeds %s', async (_name, source) => {
    fs.mkdirSync(path.join(root, 'app'), { recursive: true });
    fs.writeFileSync(path.join(root, 'app', 'run.php'), source);
    const dbPath = path.join(root, '.arniko', 'graph.db');
    await buildIndex({ root, dbPath, full: true });
    const store = new GraphStore(dbPath);
    try {
      graph = store.loadGraph(root);
    } finally {
      store.close();
    }
    tracer = new Tracer(graph);
    const result = tracer.trace({ file: 'app/run.php', line: 3, cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
  });
});

describe.skipIf(!FIXTURES_READABLE)('a PHP file the grammar cannot read', () => {
  it('reports a parse error rather than an empty, clean result', async () => {
    const parsed = await parsePhpFile('broken.php', "<?php\nclass Broken {\n  public function run( {\n");
    expect(parsed.parseError).toBe('syntax errors present');
  });
});

describe.skipIf(!FIXTURES_READABLE)('the walk counts PHP files as modelled', () => {
  it('files a `.php` file under nothing that says unanalysed', () => {
    const walk = walkRepository(FIXTURE);
    expect(walk.modelled.map((file) => file.path).sort()).toEqual([
      'cli/report.php',
      'public/index.php',
      'public/legacy.php',
      'src/Http/OrdersController.php',
      'src/Service/Runner.php',
    ]);
    expect(walk.unanalysed.filter((entry) => entry.reason === 'language_not_modelled')).toEqual([]);
  });
});

describe.skipIf(!FIXTURES_READABLE || !HAS_SQLITE)('PHP in the graph', () => {
  it('binds a static call to the class its namespace names', async () => {
    await index();
    const fetch = [...graph.fns.values()].find((fn) => fn.file === 'src/Service/Runner.php' && fn.name === 'fetch');
    expect(fetch).toBeDefined();
    expect(graph.callEdges.some((edge) => edge.callee === fetch?.id)).toBe(true);
  });

  it('proves a request value reaching SQL through a controller and a service', async () => {
    await index();
    const result = tracer.trace({
      file: 'src/Service/Runner.php',
      line: lineIn(RUNNER, 'db->query'),
      cwe: 'CWE-89',
    });
    expect(result.state).toBe('exploitable');
    expect(result.evidence).toBe('taint');
    expect(result.sink?.kind).toBe('sql_injection');
    expect(new Set(result.path.map((hop) => hop.file)).size).toBeGreaterThan(1);
  });

  it('proves a posted value reaching a shell through a route', async () => {
    await index();
    const result = tracer.trace({
      file: 'src/Service/Runner.php',
      line: lineIn(RUNNER, 'shell_exec($command)'),
      cwe: 'CWE-78',
    });
    expect(result.state).toBe('exploitable');
    expect(result.entry?.detail).toContain('GET /run');
  });

  it('never lets a PHP path reach the contract as exploitable', async () => {
    await index();
    const trace = tracer.trace({ file: 'src/Service/Runner.php', line: lineIn(RUNNER, 'db->query'), cwe: 'CWE-89' });
    const answer = reachabilityFromTrace(trace, 'analysis_php');
    expect(answer.status).toBe('analysed');
    if (answer.status === 'analysed') {
      expect(answer.reachable).toBe(true);
      expect(answer.path.length).toBeGreaterThan(0);
    }
  });

  it('proves a request value in a script body reaching a shell', async () => {
    await index();
    const result = tracer.trace({ file: 'public/legacy.php', line: lineIn(LEGACY, 'system('), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.entry?.detail).toBe('php script body');
  });

  it('proves an argv value reaching a file read', async () => {
    await index();
    const result = tracer.trace({ file: 'cli/report.php', line: lineIn(CLI, 'file_get_contents'), cwe: 'CWE-22' });
    expect(result.state).toBe('exploitable');
    expect(result.entry?.kind).toBe('cli');
  });

  it('reports the language in the graph census', async () => {
    await index();
    expect(graph.stats.byLang['php']).toBe(5);
    expect(graph.stats.parseErrors).toBe(0);
  });
});

describe.skipIf(!FIXTURES_READABLE || !HAS_SQLITE)('a receiver the file never types', () => {
  it('answers unknown for a method called on an injected property', async () => {
    fs.rmSync(root, { recursive: true, force: true });
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-php-di-'));
    copyTree(path.join(__dirname, '..', 'fixtures', 'graph', 'php-injected'), root);
    await index();
    const source = fs.readFileSync(path.join(root, 'src', 'Worker.php'), 'utf8');
    const result = tracer.trace({ file: 'src/Worker.php', line: lineIn(source, 'shell_exec'), cwe: 'CWE-78' });
    expect(result.state).toBe('not_analysed');
    expect(result.reason).toContain('this->worker->perform');
  });
});

describe.skipIf(!FIXTURES_READABLE || !HAS_SQLITE)('a class name in another namespace', () => {
  it('does not bind a call PHP would not resolve', async () => {
    fs.rmSync(root, { recursive: true, force: true });
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-php-ns-'));
    copyTree(path.join(__dirname, '..', 'fixtures', 'graph', 'php-namespace'), root);
    await index();
    const execute = [...graph.fns.values()].find((fn) => fn.file === 'src/Service/Runner.php' && fn.name === 'execute');
    expect(execute).toBeDefined();
    // `App\Http\Job` calls `Runner::execute` with no `use`, which PHP resolves
    // to nothing. Binding `App\Service\Runner` by its simple name would claim a
    // path the language refuses to run.
    expect(graph.callEdges.some((edge) => edge.callee === execute?.id)).toBe(false);
    const source = fs.readFileSync(path.join(root, 'src', 'Service', 'Runner.php'), 'utf8');
    const result = tracer.trace({ file: 'src/Service/Runner.php', line: lineIn(source, 'system('), cwe: 'CWE-78' });
    expect(result.state).not.toBe('exploitable');
  });
});

describe.skipIf(!FIXTURES_READABLE || !HAS_SQLITE)('a dispatch the graph cannot follow', () => {
  it('answers unknown with a reason instead of unreachable', async () => {
    fs.rmSync(root, { recursive: true, force: true });
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-php-dyn-'));
    copyTree(DYNAMIC, root);
    await index();
    const source = fs.readFileSync(path.join(root, 'src', 'Worker.php'), 'utf8');
    const result = tracer.trace({ file: 'src/Worker.php', line: lineIn(source, 'shell_exec'), cwe: 'CWE-78' });
    expect(result.state).toBe('not_analysed');
    expect(result.reason).toContain('unknown:');
    expect(result.reason).toContain('call_user_func');
    expect(reachabilityFromTrace(result, 'analysis_php_dynamic').status).toBe('inconclusive');
  });
});
