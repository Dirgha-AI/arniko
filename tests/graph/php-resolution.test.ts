/**
 * PHP resolution beyond a literal `new X()` in the same function.
 *
 * Each case is a shape the 32-repository study met in real code and the graph
 * used to answer `unknown` on, or answered `unreachable` on when it should not:
 *
 * - a property the class declares a type for (`@var` or a typed property);
 * - a method whose return type names the class it returns;
 * - an interface field with one implementer, and one with two;
 * - a call through a local array, which is library code unless the same scope
 *   puts a function into it;
 * - a call through a parameter, narrowed by the call sites that pass it a
 *   closure or an array callable — and left open when a site passes something
 *   the graph cannot see;
 * - a method on a value the repository only receives from library code.
 */

import { afterEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildIndex } from '../../src/graph/indexer.js';
import { GraphStore, sqliteAvailable } from '../../src/graph/store.js';
import { Tracer } from '../../src/graph/trace.js';
import type { FuncRec, Graph } from '../../src/graph/types.js';

const HAS_SQLITE = sqliteAvailable();
const roots: string[] = [];

afterEach(() => {
  while (roots.length > 0) fs.rmSync(roots.pop() as string, { recursive: true, force: true });
});

function lineIn(source: string, needle: string): number {
  const index = source.split('\n').findIndex((entry) => entry.includes(needle));
  if (index === -1) throw new Error(`no line containing ${needle}`);
  return index + 1;
}

async function indexFiles(files: Record<string, string>): Promise<{ graph: Graph; tracer: Tracer; root: string }> {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-php-res-'));
  roots.push(root);
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(root, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content);
  }
  const dbPath = path.join(root, '.arniko', 'graph.db');
  fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  await buildIndex({ root, dbPath, full: true });
  const store = new GraphStore(dbPath);
  let graph: Graph;
  try {
    graph = store.loadGraph(root);
  } finally {
    store.close();
  }
  return { graph, tracer: new Tracer(graph), root };
}

function fnNamed(graph: Graph, file: string, name: string): FuncRec {
  const fn = [...graph.fns.values()].find((entry) => entry.file === file && entry.name === name);
  if (!fn) throw new Error(`no function ${name} in ${file}`);
  return fn;
}

function edgeTo(graph: Graph, callee: FuncRec): boolean {
  return graph.callEdges.some((edge) => edge.callee === callee.id);
}

const ROUTE = "<?php\nnamespace App;\nuse App\\Api;\nRoute::post('/dispatch', 'Api@dispatch');\n";

const WORKER = `<?php
namespace App\\Jobs;

class Worker
{
    public function __construct()
    {
    }

    public function perform($payload)
    {
        return shell_exec($payload);
    }
}
`;

describe.skipIf(!HAS_SQLITE)('a PHP receiver the class declares a type for', () => {
  it('binds `new Worker()` to the constructor and follows the variable to its method', async () => {
    const api = `<?php
namespace App;

use App\\Jobs\\Worker;

class Api
{
    public function dispatch()
    {
        $worker = new Worker();
        return $worker->perform($_POST['payload']);
    }
}
`;
    const { graph, tracer } = await indexFiles({ 'public/index.php': ROUTE, 'src/Api.php': api, 'src/Worker.php': WORKER });
    expect(edgeTo(graph, fnNamed(graph, 'src/Worker.php', '__construct'))).toBe(true);
    expect(edgeTo(graph, fnNamed(graph, 'src/Worker.php', 'perform'))).toBe(true);
    const result = tracer.trace({ file: 'src/Worker.php', line: lineIn(WORKER, 'shell_exec'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
  });

  it('keeps an untyped property chain open instead of reading it as library code', async () => {
    const api = `<?php
namespace App;

use App\\Jobs\\Worker;

class Api
{
    private $worker;

    public function dispatch()
    {
        return $this->worker->perform($_POST['payload']);
    }
}
`;
    const { graph, tracer } = await indexFiles({ 'public/index.php': ROUTE, 'src/Api.php': api, 'src/Worker.php': WORKER });
    expect(edgeTo(graph, fnNamed(graph, 'src/Worker.php', 'perform'))).toBe(false);
    const result = tracer.trace({ file: 'src/Worker.php', line: lineIn(WORKER, 'shell_exec'), cwe: 'CWE-78' });
    expect(result.state).toBe('not_analysed');
    expect(result.reason).toContain('unknown:');
  });

  it('follows a method on a promoted constructor property', async () => {
    const api = `<?php
namespace App;

use App\\Jobs\\Worker;

class Api
{
    public function __construct(private Worker $worker)
    {
    }

    public function dispatch()
    {
        return $this->worker->perform($_POST['payload']);
    }
}
`;
    const { graph, tracer } = await indexFiles({ 'public/index.php': ROUTE, 'src/Api.php': api, 'src/Worker.php': WORKER });
    expect(edgeTo(graph, fnNamed(graph, 'src/Worker.php', 'perform'))).toBe(true);
    const result = tracer.trace({ file: 'src/Worker.php', line: lineIn(WORKER, 'shell_exec'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
  });

  it('follows a method on a property typed by an `@var` docblock', async () => {
    const api = `<?php
namespace App;

use App\\Jobs\\Worker;

class Api
{
    /** @var Worker */
    private $worker;

    public function dispatch()
    {
        return $this->worker->perform($_POST['payload']);
    }
}
`;
    const { graph, tracer } = await indexFiles({ 'public/index.php': ROUTE, 'src/Api.php': api, 'src/Worker.php': WORKER });
    expect(edgeTo(graph, fnNamed(graph, 'src/Worker.php', 'perform'))).toBe(true);
    const result = tracer.trace({ file: 'src/Worker.php', line: lineIn(WORKER, 'shell_exec'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
  });

  it('follows a method on the result of a method with a declared return type', async () => {
    const api = `<?php
namespace App;

use App\\Jobs\\Worker;

class Api
{
    private function make(): Worker
    {
        return new Worker();
    }

    public function dispatch()
    {
        return $this->make()->perform($_POST['payload']);
    }
}
`;
    const { graph, tracer } = await indexFiles({ 'public/index.php': ROUTE, 'src/Api.php': api, 'src/Worker.php': WORKER });
    expect(edgeTo(graph, fnNamed(graph, 'src/Worker.php', 'perform'))).toBe(true);
    const result = tracer.trace({ file: 'src/Worker.php', line: lineIn(WORKER, 'shell_exec'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
  });

  it('follows a method on an interface field to its only implementer', async () => {
    const api = `<?php
namespace App;

interface IOInterface
{
    public function writeError($message);
}

class ConsoleIO implements IOInterface
{
    public function writeError($message)
    {
        return null;
    }

    public function writeProgramStatus($message)
    {
        return shell_exec($message);
    }
}

class Api
{
    /** @var IOInterface */
    private $io;

    public function dispatch()
    {
        return $this->io->writeProgramStatus($_POST['payload']);
    }
}
`;
    const { graph, tracer } = await indexFiles({ 'public/index.php': ROUTE, 'src/Api.php': api });
    expect(edgeTo(graph, fnNamed(graph, 'src/Api.php', 'writeProgramStatus'))).toBe(true);
    const result = tracer.trace({ file: 'src/Api.php', line: lineIn(api, 'shell_exec'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
  });

  it('gives an interface field with two implementers an edge to each', async () => {
    const api = `<?php
namespace App;

interface IOInterface
{
    public function writeError($message);
}

class ConsoleIO implements IOInterface
{
    public function writeError($message)
    {
        return null;
    }

    public function writeProgramStatus($message)
    {
        return shell_exec($message);
    }
}

class NullIO implements IOInterface
{
    public function writeError($message)
    {
        return null;
    }

    public function writeProgramStatus($message)
    {
        return null;
    }
}

class Api
{
    /** @var IOInterface */
    private $io;

    public function dispatch()
    {
        return $this->io->writeProgramStatus($_POST['payload']);
    }
}
`;
    const { graph, tracer } = await indexFiles({ 'public/index.php': ROUTE, 'src/Api.php': api });
    const writers = [...graph.fns.values()].filter((fn) => fn.file === 'src/Api.php' && fn.name === 'writeProgramStatus');
    expect(writers).toHaveLength(2);
    for (const writer of writers) expect(edgeTo(graph, writer)).toBe(true);
    const result = tracer.trace({ file: 'src/Api.php', line: lineIn(api, 'shell_exec'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
  });
});

describe.skipIf(!HAS_SQLITE)('a PHP call through a local value', () => {
  it('treats a local array of strings as library code, not an open dispatch', async () => {
    const source = `<?php
$cmd = $_POST['cmd'];

function makeHandlers()
{
    $handlers = ['run' => function ($x) { return $x; }];
    return $handlers;
}

function runJob()
{
    $handlers = ['run' => 'trim'];
    $handlers['run']($_POST['cmd']);
}

function sink()
{
    shell_exec($_POST['cmd']);
}

runJob();
`;
    const { tracer } = await indexFiles({ 'src/jobs.php': source });
    const result = tracer.trace({ file: 'src/jobs.php', line: lineIn(source, 'shell_exec'), cwe: 'CWE-78' });
    expect(result.state).toBe('unreachable');
  });

  it('keeps a call through a local array holding a closure open', async () => {
    const source = `<?php
$cmd = $_POST['cmd'];

function runJob()
{
    $handlers = ['run' => function ($x) { return $x; }];
    $handlers['run']($_POST['cmd']);
}

function sink()
{
    shell_exec($_POST['cmd']);
}

runJob();
`;
    const { tracer } = await indexFiles({ 'src/jobs.php': source });
    const result = tracer.trace({ file: 'src/jobs.php', line: lineIn(source, 'shell_exec'), cwe: 'CWE-78' });
    expect(result.state).toBe('not_analysed');
    expect(result.reason).toContain('unknown:');
  });

  it('treats a method on a value returned by library code as library code', async () => {
    const source = `<?php
$cmd = $_POST['cmd'];

class Body
{
    public function getBody()
    {
        return shell_exec($_POST['cmd']);
    }
}

function fetch()
{
    $client = HttpClient::create();
    $response = $client->send();
    return $response->getBody();
}
`;
    const { tracer } = await indexFiles({ 'src/http.php': source });
    const result = tracer.trace({ file: 'src/http.php', line: lineIn(source, 'shell_exec'), cwe: 'CWE-78' });
    expect(result.state).toBe('unreachable');
  });
});

describe.skipIf(!HAS_SQLITE)('a PHP call through a parameter', () => {
  const RUNNER = `<?php
$cmd = $_POST['cmd'];

function run($callback)
{
    return $callback($_POST['cmd']);
}
`;

  it('binds the call to the closure its call site passes', async () => {
    const source = `${RUNNER}
run(function ($x) {
    return shell_exec($x);
});
`;
    const { graph, tracer } = await indexFiles({ 'src/run.php': source });
    const closure = [...graph.fns.values()].find((fn) => fn.file === 'src/run.php' && fn.name.startsWith('<closure@'));
    expect(closure).toBeDefined();
    expect(edgeTo(graph, closure as FuncRec)).toBe(true);
    const result = tracer.trace({ file: 'src/run.php', line: lineIn(source, 'shell_exec'), cwe: 'CWE-78' });
    expect(result.state).toBe('reachable');
  });

  it('binds the call to the method an array callable names', async () => {
    const source = `<?php
$cmd = $_POST['cmd'];

class Worker
{
    public function perform($payload)
    {
        return shell_exec($payload);
    }
}

function run($callback)
{
    return $callback($_POST['cmd']);
}

$worker = new Worker();
run([$worker, 'perform']);
`;
    const { graph, tracer } = await indexFiles({ 'src/run.php': source });
    expect(edgeTo(graph, fnNamed(graph, 'src/run.php', 'perform'))).toBe(true);
    const result = tracer.trace({ file: 'src/run.php', line: lineIn(source, 'shell_exec'), cwe: 'CWE-78' });
    expect(result.state).toBe('reachable');
  });

  it('drops the call when every call site passes a library function name', async () => {
    const source = `<?php
$cmd = $_POST['cmd'];

function run($callback)
{
    return $callback($_POST['cmd']);
}

function perform($payload)
{
    return shell_exec($payload);
}

run('trim');
`;
    const { graph, tracer } = await indexFiles({ 'src/run.php': source });
    expect(edgeTo(graph, fnNamed(graph, 'src/run.php', 'perform'))).toBe(false);
    const result = tracer.trace({ file: 'src/run.php', line: lineIn(source, 'shell_exec'), cwe: 'CWE-78' });
    expect(result.state).toBe('unreachable');
  });

  it('binds the call to the repository function a string call site names', async () => {
    const source = `<?php
$cmd = $_POST['cmd'];

function run($callback)
{
    return $callback($_POST['cmd']);
}

function perform($payload)
{
    return shell_exec($payload);
}

run('perform');
`;
    const { graph, tracer } = await indexFiles({ 'src/run.php': source });
    expect(edgeTo(graph, fnNamed(graph, 'src/run.php', 'perform'))).toBe(true);
    const result = tracer.trace({ file: 'src/run.php', line: lineIn(source, 'shell_exec'), cwe: 'CWE-78' });
    expect(result.state).toBe('reachable');
  });

  it('binds the call to the method an array callable on $this names', async () => {
    const source = `<?php
$cmd = $_POST['cmd'];

class Api
{
    public function dispatch()
    {
        return run([$this, 'perform']);
    }

    public function perform($payload)
    {
        return shell_exec($payload);
    }
}

function run($callback)
{
    return $callback($_POST['cmd']);
}

$api = new Api();
$api->dispatch();
`;
    const { graph, tracer } = await indexFiles({ 'src/run.php': source });
    expect(edgeTo(graph, fnNamed(graph, 'src/run.php', 'perform'))).toBe(true);
    const result = tracer.trace({ file: 'src/run.php', line: lineIn(source, 'shell_exec'), cwe: 'CWE-78' });
    expect(result.state).toBe('reachable');
  });

  it('keeps the call open when a call site passes a call that returns a closure', async () => {
    const source = `<?php
$cmd = $_POST['cmd'];

function makeHandler($fn)
{
    return $fn;
}

function run($callback)
{
    return $callback($_POST['cmd']);
}

function perform($payload)
{
    return shell_exec($payload);
}

run(makeHandler(function ($x) {
    return $x;
}));
`;
    const { graph, tracer } = await indexFiles({ 'src/run.php': source });
    expect(edgeTo(graph, fnNamed(graph, 'src/run.php', 'perform'))).toBe(false);
    const result = tracer.trace({ file: 'src/run.php', line: lineIn(source, 'shell_exec'), cwe: 'CWE-78' });
    expect(result.state).toBe('not_analysed');
    expect(result.reason).toContain('unknown:');
  });

  it('binds the call to every repository function its call sites name', async () => {
    const source = `<?php
$cmd = $_POST['cmd'];

function run($callback)
{
    $callback($_POST['cmd']);
    return shell_exec($_POST['cmd']);
}

class WorkerA
{
    public function perform($payload)
    {
        return $payload;
    }
}

class WorkerB
{
    public function handle($payload)
    {
        return $payload;
    }
}

$a = new WorkerA();
$b = new WorkerB();
run([$a, 'perform']);
run([$b, 'handle']);
`;
    const { graph } = await indexFiles({ 'src/run.php': source });
    expect(edgeTo(graph, fnNamed(graph, 'src/run.php', 'perform'))).toBe(true);
    expect(edgeTo(graph, fnNamed(graph, 'src/run.php', 'handle'))).toBe(true);
  });

  it('ignores a test call site when narrowing the call', async () => {
    const source = `<?php
$cmd = $_POST['cmd'];

function run($callback)
{
    return $callback($_POST['cmd']);
}

function perform($payload)
{
    return shell_exec($payload);
}

run('trim');
`;
    const test = `<?php
require __DIR__ . '/../src/run.php';
run(function ($x) {
    return perform($x);
});
`;
    const { graph, tracer } = await indexFiles({ 'src/run.php': source, 'tests/run_test.php': test });
    expect(edgeTo(graph, fnNamed(graph, 'src/run.php', 'perform'))).toBe(false);
    const result = tracer.trace({ file: 'src/run.php', line: lineIn(source, 'shell_exec'), cwe: 'CWE-78' });
    expect(result.state).toBe('unreachable');
  });
});
