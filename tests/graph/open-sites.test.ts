/**
 * The ways an incomplete analysis still read as an absence.
 *
 * The reachability merge records a call the resolver could not bind, so a sink
 * behind such a call answers `not_analysed` instead of `unreachable`. Four
 * shapes escaped it, each found by an independent review of the merged range
 * and each reproduced here before it was fixed:
 *
 * 1. A parenthesised callee — `(handlers[kind] ?? fallback)(x)` — was read as
 *    an immediately-invoked function, so no row was written at all.
 * 2. An unresolved site with a candidate protected only the function it named,
 *    not the code below it, so a sink one call deeper read `unreachable`.
 * 3. A dynamic call in module-level code was recorded with the module function
 *    as its caller, and the module function was never in the reachable set, so
 *    the row was discarded at read time.
 * 4. A sink in module-level code of a file the program does reach read
 *    `unreachable`, because the module body runs on import and the graph did
 *    not model that.
 *
 * Each fixture fails on the tree before its fix: 1 with `expected 'unreachable'
 * to be 'not_analysed'`, 2 and 3 the same, and 4 with `unreachable`.
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import { buildIndex } from '../../src/graph/indexer.js';
import { GraphStore, sqliteAvailable } from '../../src/graph/store.js';
import { Tracer } from '../../src/graph/trace.js';
import type { Graph } from '../../src/graph/types.js';

const HAS_SQLITE = sqliteAvailable();

function writeRepo(root: string, files: Record<string, string>): void {
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(root, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content);
  }
}

let root: string;
let graph: Graph;
let tracer: Tracer;

async function index(): Promise<void> {
  await buildIndex({ root, dbPath: path.join(root, '.arniko', 'graph.db'), full: true });
  const store = new GraphStore(path.join(root, '.arniko', 'graph.db'));
  try {
    graph = store.loadGraph(root);
  } finally {
    store.close();
  }
  tracer = new Tracer(graph);
}

function lineOf(file: string, needle: string): number {
  const lines = fs.readFileSync(path.join(root, file), 'utf8').split('\n');
  const index = lines.findIndex((l) => l.includes(needle));
  if (index === -1) throw new Error(`no line containing ${needle}`);
  return index + 1;
}

beforeEach(() => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-open-sites-'));
});

afterEach(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

describe.skipIf(!HAS_SQLITE)('a call through a value keeps the absence claim open', () => {
  it('records a parenthesised callee as a call through a value', async () => {
    writeRepo(root, {
      'package.json': JSON.stringify({ name: 'fixture', dependencies: { express: '^4' } }),
      'src/app.ts': `import express from 'express';
import { execSync } from 'node:child_process';

const handlers: Record<string, (cmd: string) => void> = {
  install: (cmd) => execSync(cmd),
};

function fallback(cmd: string) {
  execSync('true');
}

const app = express();

app.post('/apply', (req, res) => {
  const kind = req.query.kind as string;
  (handlers[kind] ?? fallback)(req.query.cmd as string);
  res.end();
});
`,
    });
    await index();

    // The call names no function, so it is recorded with no candidate. Before
    // the fix the row was missing entirely and the sink answered `unreachable`.
    const open = (graph.unresolved ?? []).filter((item) => item.candidates.length === 0);
    expect(open.map((item) => item.call.calleeText)).toContain('(handlers[kind] ?? fallback)');
    const result = tracer.trace({ file: 'src/app.ts', line: lineOf('src/app.ts', 'install: (cmd)'), cwe: 'CWE-78' });
    expect(result.sink?.kind).toBe('command_exec');
    expect(result.state).not.toBe('unreachable');
  });

  it('leaves a sink reached only through a dispatch table undecided', async () => {
    writeRepo(root, {
      'package.json': JSON.stringify({ name: 'fixture', dependencies: { express: '^4' } }),
      'src/handlers.ts': `import { execSync } from 'node:child_process';

export function install(cmd: string) {
  execSync(cmd);
}

export function fallback(cmd: string) {
  execSync('true');
}
`,
      'src/app.ts': `import express from 'express';
import { install, fallback } from './handlers';

const table: Record<string, (cmd: string) => void> = { install, fallback };

const app = express();

app.post('/apply', (req, res) => {
  const kind = req.query.kind as string;
  (table[kind] ?? fallback)(req.query.cmd as string);
  res.end();
});
`,
    });
    await index();
    // Nothing resolved calls `install`; the only way in is the table, and the
    // graph cannot read it. `unreachable` here was the defect.
    const result = tracer.trace({ file: 'src/handlers.ts', line: lineOf('src/handlers.ts', 'execSync(cmd)'), cwe: 'CWE-78' });
    expect(result.sink?.kind).toBe('command_exec');
    expect(result.state).toBe('not_analysed');
    expect(result.reason).toMatch(/name no function the graph can follow|not established/i);
  });

  it('keeps an arrow function callee out of the dynamic set', async () => {
    writeRepo(root, {
      'package.json': JSON.stringify({ name: 'fixture', dependencies: { express: '^4' } }),
      'src/app.ts': `import express from 'express';
import { execSync } from 'node:child_process';

const app = express();

app.post('/run', (req, res) => {
  const cmd = req.query.cmd as string;
  const out = ((() => execSync(cmd))());
  res.end(out);
});
`,
    });
    await index();
    // An immediately-invoked arrow is a function literal, not a call through a
    // value: it has no body outside this file, so it adds no open site. Its
    // arguments still come from an anonymous parameter, so the value path is
    // not proven and the answer is `reachable`.
    const open = (graph.unresolved ?? []).filter((item) => item.candidates.length === 0);
    expect(open).toEqual([]);
    const result = tracer.trace({ file: 'src/app.ts', line: lineOf('src/app.ts', 'execSync(cmd)'), cwe: 'CWE-78' });
    expect(result.state).toBe('reachable');
  });
});

describe.skipIf(!HAS_SQLITE)('an unresolved candidate protects what it can reach', () => {
  it('keeps a sink one hop below an unresolved candidate undecided', async () => {
    writeRepo(root, {
      'package.json': JSON.stringify({ name: 'fixture', dependencies: { express: '^4' } }),
      'src/app.ts': `import express from 'express';
import { makeRunner } from './runner';

const app = express();

app.post('/run', (req, res) => {
  const inst = makeRunner();
  inst.run(req.query.cmd as string);
  res.end();
});
`,
      'src/runner.ts': `import { execSync } from 'node:child_process';

function execIt(cmd: string) {
  execSync(cmd);
}

export class Runner {
  run(cmd: string) {
    execIt(cmd);
  }
}

export function makeRunner(): Runner {
  return new Runner();
}
`,
    });
    await index();

    const unresolved = graph.unresolved ?? [];
    expect(unresolved.some((item) => item.call.calleeText === 'inst.run')).toBe(true);

    // `execIt` is only reached through the unresolved `inst.run`, so the graph
    // cannot establish that nothing reaches this sink.
    const result = tracer.trace({ file: 'src/runner.ts', line: lineOf('src/runner.ts', 'execSync(cmd)'), cwe: 'CWE-78' });
    expect(result.sink?.kind).toBe('command_exec');
    expect(result.state).toBe('not_analysed');
    expect(result.reason).toMatch(/could not be resolved|not established/i);
  });
});

describe.skipIf(!HAS_SQLITE)('an index with no resolver signature is stale', () => {
  it('re-derives the rows of an index written before the signature row existed', async () => {
    writeRepo(root, {
      'app.py': `import os
from flask import Flask

HANDLERS = {'install': lambda cmd: os.system(cmd)}

app = Flask(__name__)


@app.route('/run')
def run():
    HANDLERS[os.environ['KIND']](os.environ['CMD'])
    return 'ok'
`,
    });
    const dbPath = path.join(root, '.arniko', 'graph.db');
    await buildIndex({ root, dbPath, full: true });

    // The state of an index written by a resolver that did not record dynamic
    // sites, and before the signature row existed: the derived rows are missing
    // and nothing says so. Rebuilding has to re-derive them rather than reuse
    // them, which is what the parser-version rule already does for its own row.
    // `node:sqlite` is loaded the way the store loads it: a bare `import` would
    // fail before the skip guard on Node 20, which has no such module.
    const nodeRequire = createRequire(import.meta.url);
    const { DatabaseSync } = nodeRequire('node:sqlite') as {
      DatabaseSync: new (file: string) => { exec(sql: string): void; close(): void };
    };
    const raw = new DatabaseSync(dbPath);
    raw.exec("DELETE FROM unresolved_call WHERE file = 'app.py'");
    raw.exec("DELETE FROM meta WHERE key = 'resolver_signature'");
    raw.close();

    await buildIndex({ root, dbPath });
    const store = new GraphStore(dbPath);
    try {
      graph = store.loadGraph(root);
    } finally {
      store.close();
    }
    tracer = new Tracer(graph);
    const recorded = (graph.unresolved ?? []).filter((item) => item.call.file === 'app.py');
    expect(recorded, 'the rebuild reused derived rows from before the signature row').not.toEqual([]);
    const result = tracer.trace({ file: 'app.py', line: lineOf('app.py', 'os.system(cmd)'), cwe: 'CWE-78' });
    expect(result.state).toBe('not_analysed');
  });
});

describe.skipIf(!HAS_SQLITE)('module-level code runs when the file is imported', () => {
  it('does not discard a dynamic call site that sits at module level', async () => {
    writeRepo(root, {
      'app.py': `import os
from flask import Flask

HANDLERS = {'install': lambda cmd: os.system(cmd)}

HANDLERS['install'](os.environ['CMD'])

app = Flask(__name__)


@app.route('/run')
def run():
    return 'ok'
`,
    });
    await index();

    const unresolved = graph.unresolved ?? [];
    expect(unresolved.some((item) => item.call.calleeText.includes('HANDLERS'))).toBe(true);

    // The lambda's body runs if the module runs at all, and the module holds a
    // route, so the call through the table is live code.
    const result = tracer.trace({ file: 'app.py', line: lineOf('app.py', 'os.system(cmd)'), cwe: 'CWE-78' });
    expect(result.sink?.kind).toBe('command_exec');
    expect(result.state).toBe('not_analysed');
  });

  it('reports a sink in the module body of a reached file as reachable', async () => {
    writeRepo(root, {
      'app.py': `import os
from flask import Flask

app = Flask(__name__)


@app.route('/run')
def run():
    return 'ok'


os.system('ls ' + os.environ['TARGET'])
`,
    });
    await index();
    const result = tracer.trace({ file: 'app.py', line: lineOf('app.py', "os.system('ls '"), cwe: 'CWE-78' });
    expect(result.sink?.kind).toBe('command_exec');
    // The module body executes on import, so this is not an absence. The value
    // path is not proven, which is what `reachable` says.
    expect(result.state).toBe('reachable');
  });
});
