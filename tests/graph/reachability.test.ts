/**
 * Graph spike tests.
 *
 * Each case writes a small application to a temp directory, indexes it, and
 * asserts on the classification and the path the tracer produces. The point of
 * these fixtures is the four states: a path that exists, a call path without a
 * value path, a function nothing reaches, and a line the graph cannot answer.
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildIndex, walkRepository } from '../../src/graph/indexer.js';
import { GraphStore, sqliteAvailable } from '../../src/graph/store.js';
import { Tracer } from '../../src/graph/trace.js';
import { annotateFinding } from '../../src/graph/classify.js';
import { reachabilityFromTrace, repoRelative } from '../../src/graph/provider.js';
import type { Graph, TraceResult } from '../../src/graph/types.js';

function writeRepo(root: string, files: Record<string, string>): void {
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(root, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content);
  }
}

const EXPRESS_APP = `import express from 'express';
import { exec } from 'child_process';
import { runQuery } from './db';

const app = express();

app.post('/run', (req, res) => {
  const cmd = req.query.cmd as string;
  exec(cmd, (err, out) => res.send(out));
});

app.post('/search', async (req, res) => {
  const { term } = req.body;
  const rows = await runQuery(term);
  res.json(rows);
});

app.get('/safe', (req, res) => {
  exec('ls -la', (e, o) => res.send(o));
});
`;

const DB_TS = `import { db } from './client';

export async function runQuery(term: string) {
  const sql = \`SELECT * FROM items WHERE name = '\${term}'\`;
  return db.query(sql);
}
`;

const CLIENT_TS = `export const db = {
  query: async (sql: string): Promise<unknown[]> => {
    void sql;
    return [];
  },
};
`;

const ADMIN_TS = `import { execSync } from 'child_process';

export function wipe(input: string) {
  execSync(\`rm -rf \${input}\`);
}
`;

const FLASK_APP = `import os
from flask import Flask, request
from services import run_command, query_items

app = Flask(__name__)

@app.route('/run', methods=['POST'])
def run():
    cmd = request.args.get('cmd')
    run_command(cmd)
    return 'ok'

@app.route('/search')
def search():
    term = request.args.get('q')
    return query_items(term)

@app.route('/safe')
def safe():
    os.system('ls -la')
    return 'ok'
`;

const SERVICES_PY = `import os
import subprocess
import sqlite3


def run_command(cmd):
    subprocess.run(cmd, shell=True)


def query_items(term):
    conn = sqlite3.connect('x.db')
    cur = conn.cursor()
    sql = f"SELECT * FROM items WHERE name = '{term}'"
    cur.execute(sql)


def unused_wipe(path):
    os.system(f'rm -rf {path}')
`;

/**
 * The store needs `node:sqlite`, which Node 20 does not have. Arniko still
 * supports Node 20, so these cases skip there rather than failing the suite;
 * the Node 22 and 24 legs of CI run them.
 */
const HAS_SQLITE = sqliteAvailable();
/**
 * `node:sqlite` exists from 22.5 but needs `--experimental-sqlite` until 22.13,
 * so 22.13 is the first release where the store works unflagged.
 */
const NODE_HAS_SQLITE = (() => {
  const [major = 0, minor = 0] = process.versions.node.split('.').map((part) => Number(part));
  return major > 22 || (major === 22 && minor >= 13);
})();

// Gate on the runtime version, not on a successful load: a load failure on a
// supported Node must fail these cases rather than quietly skip them.
if (NODE_HAS_SQLITE && !HAS_SQLITE) {
  throw new Error('node:sqlite is missing on a Node version that should have it');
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
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-graph-'));
});

afterEach(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

describe.skipIf(!HAS_SQLITE)('TypeScript reachability', () => {
  beforeEach(async () => {
    writeRepo(root, {
      'package.json': JSON.stringify({ name: 'fixture', dependencies: { express: '^4' } }),
      'src/app.ts': EXPRESS_APP,
      'src/db.ts': DB_TS,
      'src/client.ts': CLIENT_TS,
      'src/admin.ts': ADMIN_TS,
    });
    await index();
  });

  it('discovers the express routes as entry points', () => {
    const details = tracer && graph.entries.map((e) => e.detail);
    expect(details).toContain('express POST /run');
    expect(details).toContain('express POST /search');
    expect(graph.entries.every((e) => e.kind === 'http')).toBe(true);
  });

  it('traces request input to exec in the same handler', () => {
    const result: TraceResult = tracer.trace({ file: 'src/app.ts', line: lineOf('src/app.ts', 'exec(cmd'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.evidence).toBe('taint');
    expect(result.sink?.kind).toBe('command_exec');
    expect(result.path[0]?.via).toBe('entry');
    expect(result.path.at(-1)?.via).toBe('sink');
  });

  it('traces a value across a file boundary into a SQL sink', () => {
    const result = tracer.trace({ file: 'src/db.ts', line: lineOf('src/db.ts', 'db.query'), cwe: 'CWE-89' });
    expect(result.state).toBe('exploitable');
    expect(result.path.map((h) => h.function)).toContain('runQuery');
    const param = result.path.find((h) => h.via === 'param');
    expect(param?.function).toBe('runQuery');
    expect(param?.callSite?.file).toBe('src/app.ts');
  });

  it('reaches a sink whose argument is a constant without claiming a taint path', () => {
    const result = tracer.trace({ file: 'src/app.ts', line: lineOf('src/app.ts', "exec('ls -la'"), cwe: 'CWE-78' });
    expect(result.state).toBe('reachable');
    expect(result.evidence).toBe('callgraph');
  });

  it('marks a sink in a function no entry point reaches as unreachable', () => {
    const result = tracer.trace({ file: 'src/admin.ts', line: lineOf('src/admin.ts', 'execSync(`rm'), cwe: 'CWE-78' });
    expect(result.state).toBe('unreachable');
    expect(result.path).toHaveLength(0);
  });

  it('says unknown for a line the graph does not cover', () => {
    const result = tracer.trace({ file: 'src/nowhere.ts', line: 4 });
    expect(result.state).toBe('not_analysed');
    expect(result.reason).toMatch(/unknown/);
  });

  it('annotates a finding without disturbing its original fields', () => {
    const finding = { tool: 'opengrep', severity: 'high', title: 'x', file: 'src/admin.ts', line: lineOf('src/admin.ts', 'execSync(`rm'), cwe: 'CWE-78' };
    const annotated = annotateFinding(tracer, finding);
    expect(annotated.tool).toBe('opengrep');
    expect(annotated.severity).toBe('high');
    expect(annotated.graph.state).toBe('unreachable');
    expect(annotated.graph.reason.length).toBeGreaterThan(0);
  });
});

describe.skipIf(!HAS_SQLITE)('Python reachability', () => {
  beforeEach(async () => {
    writeRepo(root, { 'app.py': FLASK_APP, 'services.py': SERVICES_PY });
    await index();
  });

  it('discovers flask decorators as entry points', () => {
    expect(graph.entries.length).toBe(3);
    expect(graph.entries.some((e) => e.detail.includes('/run'))).toBe(true);
  });

  it('traces request.args through a call into subprocess', () => {
    const result = tracer.trace({ file: 'services.py', line: lineOf('services.py', 'subprocess.run'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    const functions = result.path.map((h) => h.function);
    expect(functions[0]).toBe('run');
    expect(functions).toContain('run_command');
    expect(result.path.at(-1)?.via).toBe('sink');
  });

  it('traces an f-string into cursor.execute', () => {
    const result = tracer.trace({ file: 'services.py', line: lineOf('services.py', 'cur.execute'), cwe: 'CWE-89' });
    expect(result.state).toBe('exploitable');
    expect(result.sink?.kind).toBe('sql_injection');
  });

  it('keeps a constant sink reachable and an uncalled one unreachable', () => {
    const constant = tracer.trace({ file: 'app.py', line: lineOf('app.py', "os.system('ls"), cwe: 'CWE-78' });
    expect(constant.state).toBe('reachable');
    const dead = tracer.trace({ file: 'services.py', line: lineOf('services.py', 'unused_wipe') + 1, cwe: 'CWE-78' });
    expect(dead.state).toBe('unreachable');
  });
});

describe.skipIf(!HAS_SQLITE)('entry point discovery', () => {
  it('treats a function passed through a wrapper as the handler', async () => {
    writeRepo(root, {
      'server/routes.ts': `import { Router } from 'express';
import { handleRun } from './handlers';

const router = Router();

router.post('/run', handleRun);
`,
      'server/handlers.ts': `import { execSync } from 'child_process';

export async function handleRun(req: any, res: any) {
  execSync(req.body.cmd);
  res.end();
}
`,
    });
    await index();
    const result = tracer.trace({ file: 'server/handlers.ts', line: 4, cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.entry?.detail).toBe('express POST /run');
  });

  it('treats argv in a CLI script as an entry point', async () => {
    writeRepo(root, {
      'tool.py': `import subprocess
import sys


def main():
    target = sys.argv[1]
    subprocess.run(['ping', target])


if __name__ == '__main__':
    main()
`,
    });
    await index();
    const result = tracer.trace({ file: 'tool.py', line: 7, cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.entry?.kind).toBe('cli');
  });

  it('registers a NestJS controller method as an HTTP entry', async () => {
    writeRepo(root, {
      'src/users.controller.ts': `import { Controller, Get, Param } from '@nestjs/common';
import { execSync } from 'child_process';

@Controller('users')
export class UsersController {
  @Get(':id')
  find(@Param('id') id: string) {
    execSync('cat ' + id);
    return id;
  }
}
`,
    });
    await index();
    const result = tracer.trace({ file: 'src/users.controller.ts', line: 8, cwe: 'CWE-78' });
    expect(result.entry?.detail).toContain('nestjs');
    expect(result.state).toBe('exploitable');
  });

  it('registers Next.js route-handler exports as HTTP entries', async () => {
    writeRepo(root, {
      'app/api/run/route.ts': `import { execSync } from 'child_process';

export async function POST(request: Request) {
  const body = await request.json();
  execSync(body.cmd);
  return new Response('ok');
}
`,
    });
    await index();
    const result = tracer.trace({ file: 'app/api/run/route.ts', line: 5, cwe: 'CWE-78' });
    expect(result.entry?.detail).toBe('nextjs POST /api/run');
    expect(result.state).toBe('exploitable');
  });

  it('registers a pages-api default export as an HTTP entry', async () => {
    writeRepo(root, {
      'pages/api/run.ts': `import type { NextApiRequest, NextApiResponse } from 'next';
import { execSync } from 'child_process';

export default function handler(req: NextApiRequest, res: NextApiResponse) {
  execSync(String(req.body.cmd));
  res.status(200).end();
}
`,
    });
    await index();
    const result = tracer.trace({ file: 'pages/api/run.ts', line: 5, cwe: 'CWE-78' });
    expect(result.entry?.detail).toBe('nextjs handler /api/run');
    expect(result.state).toBe('exploitable');
  });

  it('keeps the write in an expression-bodied arrow setter', async () => {
    writeRepo(root, {
      'src/app.ts': `import express from 'express';
import { execSync } from 'child_process';

const app = express();

class Runner {
  private cmd = '';
  setCmd = (c: string) => (this.cmd = c);
  run() {
    execSync(this.cmd);
  }
}

const runner = new Runner();

app.post('/run', (req, res) => {
  runner.setCmd(req.body.cmd);
  runner.run();
  res.end();
});
`,
    });
    await index();
    const result = tracer.trace({ file: 'src/app.ts', line: 10, cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
  });

  it('does not let a same-named local class capture an imported module binding', async () => {
    writeRepo(root, {
      'src/cache.ts': `export class Cache {
  get(key: string) {
    return key;
  }
}
`,
      'src/app.ts': `import express from 'express';
import { execSync } from 'child_process';
import { Cache as ImportedCache } from './cache';

const app = express();

class Cache {
  get(key: string) {
    return 'constant';
  }
}

const cache = new Cache();

app.get('/run', (req, res) => {
  const local = new ImportedCache();
  execSync(local.get(req.query.cmd as string));
  res.end();
});
`,
    });
    await index();
    const result = tracer.trace({ file: 'src/app.ts', line: 18, cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.path.map((h) => h.function)).toContain('Cache.get');
  });

  it('registers a CLI whose only input is process.argv.slice', async () => {
    writeRepo(root, {
      'src/cli.ts': `import { execSync } from 'child_process';

function main() {
  const target = process.argv.slice(2)[0];
  execSync('ping ' + target);
}

main();
`,
    });
    await index();
    const result = tracer.trace({ file: 'src/cli.ts', line: 5, cwe: 'CWE-78' });
    expect(result.entry?.kind).toBe('cli');
    expect(result.state).toBe('exploitable');
  });

  it('does not mark a helper that reads argv as tainted, and still follows its value', async () => {
    writeRepo(root, {
      'src/cli.ts': `import { execSync } from 'child_process';

function loadTarget(): string {
  return process.argv.slice(2)[0] ?? 'localhost';
}

function main() {
  execSync('ping ' + loadTarget());
}

main();
`,
    });
    await index();
    // A helper that reads the command line is not the program's start: its
    // parameters, if it had any, would be its caller's. The rule lives in the
    // shared source loop, so it is asserted here and not only on the Swift
    // fixture. The value still reaches the sink through the return.
    const entry = graph.entries.find((candidate) => candidate.detail.includes('process read'));
    expect(entry, 'the argv read is an entry').toBeDefined();
    expect(entry?.paramsTainted).toBe(false);
    const result = tracer.trace({ file: 'src/cli.ts', line: 8, cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
  });

    it('follows an expression-bodied arrow as a passthrough', async () => {
    writeRepo(root, {
      'app.ts': EXPRESS_APP,
      'src/app.ts': `import express from 'express';
import { execSync } from 'child_process';

const app = express();
const passthrough = (x: string) => x;

app.get('/run', (req, res) => {
  execSync(passthrough(req.body.cmd));
  res.end();
});
`,
    });
    await index();
    const result = tracer.trace({ file: 'src/app.ts', line: 8, cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.path.map((h) => h.function)).toContain('passthrough');
  });

  it('says unknown instead of unreachable when no entry point exists', async () => {
    writeRepo(root, {
      'lib.py': `import os


def render(path):
    os.system('cat ' + path)
`,
    });
    await index();
    const result = tracer.trace({ file: 'lib.py', line: 5, cwe: 'CWE-78' });
    expect(result.state).toBe('not_analysed');
    // The reason names what was indexed and what the graph models, rather than
    // claiming the repository has no entry points — which was false for any tree
    // whose handlers register some other way.
    expect(result.reason).toMatch(/no entry point was found in the 1 file\(s\) the graph indexed \(py\)/);
    expect(result.reason).toMatch(/Flask and FastAPI/);
  });
});

describe.skipIf(!HAS_SQLITE)('binding files', () => {
  // `this.db.trace(...)` and `this.db.commit(...)` share a line: both are
  // plausible repo code (the file defines functions of both names) and neither
  // binds, which is exactly what a binding has to disambiguate.
  const SOURCE = {
    'src/app.ts': `import express from 'express';
import { execSync } from 'child_process';

export function sink(cmd: string) {
  execSync(cmd);
}

export function commit(c: string) {
  return c;
}

export function trace(c: string) {
  return c;
}

class Runner {
  db: any;
  handle(req: any, res: any) {
    this.db.trace(req.query.cmd as string); this.db.commit('x');
    res.end();
  }
}

const app = express();
const runner = new Runner();
app.get('/run', (req, res) => runner.handle(req, res));
`,
  };

  it('will not apply a file:line binding to a line with two calls', async () => {
    writeRepo(root, SOURCE);
    const dbPath = path.join(root, '.arniko', 'graph.db');
    await buildIndex({ root, dbPath, full: true });
    const ambiguous = new Map([['src/app.ts:19', 'src/app.ts:sink:4']]);
    const result = await buildIndex({ root, dbPath, uniqueNames: false, bindings: ambiguous });
    expect(result.stats.forcedCalls ?? 0).toBe(0);
  });

  it('does not let the file-wide fallback override a local constructor', async () => {
    writeRepo(root, {
      'src/app.ts': `import express from 'express';
import { EventEmitter } from 'events';
import { execSync } from 'child_process';

class Other {
  get(k: string) {
    execSync(k);
  }
}

const c = new Other();

// Cache says nothing about \`get\` inside the repo, so the local lookup finds
// nothing and only the file-wide fallback could bind \`c.get()\` to Other.get.
class Cache extends EventEmitter {}

const app = express();

app.get('/run', (req, res) => {
  const c = new Cache();
  c.get(req.query.cmd as string);
  res.end();
});
`,
    });
    await index();
    const result = tracer.trace({ file: 'src/app.ts', line: 6, cwe: 'CWE-78' });
    expect(result.state).not.toBe('exploitable');
  });

  it('applies a binding addressed by the exact call id', async () => {
    writeRepo(root, SOURCE);
    const dbPath = path.join(root, '.arniko', 'graph.db');
    await buildIndex({ root, dbPath, full: true });

    const probe = new GraphStore(dbPath);
    const target = (() => {
      try {
        const unresolved = probe.unresolvedCalls();
        const commit = unresolved.find((item) => item.callee === 'this.db.commit');
        expect(commit).toBeDefined();
        return commit?.callId ?? '';
      } finally {
        probe.close();
      }
    })();
    expect(target).not.toBe('');

    const result = await buildIndex({ root, dbPath, uniqueNames: false, bindings: new Map([[target, 'src/app.ts:commit:8']]) });
    expect(result.stats.forcedCalls ?? 0).toBe(1);
  });

  it('binds a target in a file that is iterated later', async () => {
    writeRepo(root, {
      'a-caller.ts': `import express from 'express';
import { execSync } from 'child_process';

const app = express();
const svc: any = {};

app.get('/run', (req, res) => {
  svc.run(req.query.cmd as string);
  execSync('true');
  res.end();
});
`,
      'z-target.ts': `export function run(cmd: string) {
  return cmd;
}
`,
    });
    const dbPath = path.join(root, '.arniko', 'graph.db');
    await buildIndex({ root, dbPath, full: true });
    const result = await buildIndex({ root, dbPath, bindings: new Map([['a-caller.ts:8', 'z-target.ts:run:1']]) });
    expect(result.stats.forcedCalls ?? 0).toBe(1);
  });
});

describe.skipIf(!HAS_SQLITE)('incremental indexing', () => {
  it('reparses nothing on an unchanged repo and only the changed file afterwards', async () => {
    writeRepo(root, { 'src/app.ts': EXPRESS_APP, 'src/db.ts': DB_TS, 'src/client.ts': CLIENT_TS, 'src/admin.ts': ADMIN_TS });
    const dbPath = path.join(root, '.arniko', 'graph.db');
    const first = await buildIndex({ root, dbPath });
    expect(first.reparsed).toBe(4);
    expect(first.incremental).toBe(false);

    const second = await buildIndex({ root, dbPath });
    expect(second.incremental).toBe(true);
    expect(second.reparsed).toBe(0);
    expect(second.reused).toBe(4);

    fs.writeFileSync(path.join(root, 'src/db.ts'), `${DB_TS}\nexport const extra = 1;\n`);
    const third = await buildIndex({ root, dbPath });
    expect(third.reparsed).toBe(1);
    expect(third.changed).toEqual(['src/db.ts']);
    expect(third.dependents).toContain('src/app.ts');

    const store = new GraphStore(dbPath);
    try {
      const loaded = store.loadGraph(root);
      expect(loaded.sinks.length).toBe(4);
      const tracer2 = new Tracer(loaded);
      expect(tracer2.trace({ file: 'src/db.ts', line: lineOf('src/db.ts', 'db.query'), cwe: 'CWE-89' }).state).toBe('exploitable');
    } finally {
      store.close();
    }
  });

  it('replaces an index written by a different resolver', async () => {
    writeRepo(root, { 'src/app.ts': EXPRESS_APP, 'src/db.ts': DB_TS });
    const dbPath = path.join(root, '.arniko', 'graph.db');
    await buildIndex({ root, dbPath });

    // `RESOLVER_VERSION` is not exported, and a bump is exactly an index whose
    // stored signature no longer matches. Writing an older signature reaches the
    // same branch. The branch itself is exercised by the binding tests above,
    // which change this signature the same way; what is asserted here is the
    // contract: the stale signature is replaced, every parse is reused (the
    // signature governs derived edges, not parse output), and the derived graph
    // is still complete afterwards.
    const store = new GraphStore(dbPath);
    try {
      store.setMeta('resolver_signature', 'resolver-v1|plain|');
    } finally {
      store.close();
    }

    const after = await buildIndex({ root, dbPath });
    expect(after.reparsed).toBe(0);

    const reopened = new GraphStore(dbPath);
    try {
      // `unique` is the default since #31 made name-uniqueness binding the default
      // for every caller, so the replacement signature is the current one, not the
      // `plain` this test was written against. What it asserts is unchanged: the
      // stale signature was replaced, and the derived graph is complete after.
      expect(reopened.getMeta('resolver_signature')).toMatch(/^resolver-v\d+\|unique\|/);
      const graph = reopened.loadGraph(root);
      expect(new Tracer(graph).trace({ file: 'src/db.ts', line: lineOf('src/db.ts', 'db.query'), cwe: 'CWE-89' }).state).toBe(
        'exploitable'
      );
    } finally {
      reopened.close();
    }
  });

  it('re-derives a caller when only an imported submodule changed', async () => {
    writeRepo(root, {
      'app.py': `from flask import Flask, request
from pkg import helper

app = Flask(__name__)


@app.route('/run')
def run():
    helper.run(request.args.get('cmd'))
    return 'ok'
`,
      'pkg/__init__.py': '',
      'pkg/helper.py': `import os


def run(cmd):
    os.system(cmd)
`,
    });
    const dbPath = path.join(root, '.arniko', 'graph.db');
    await buildIndex({ root, dbPath, full: true });
    const before = (() => {
      const store = new GraphStore(dbPath);
      try {
        const t = new Tracer(store.loadGraph(root));
        return t.trace({ file: 'pkg/helper.py', line: 5, cwe: 'CWE-78' });
      } finally {
        store.close();
      }
    })();
    expect(before.state).toBe('exploitable');

    // A blank line at the top moves every function id in helper.py.
    fs.writeFileSync(path.join(root, 'pkg/helper.py'), `\nimport os
\n\ndef run(cmd):\n    os.system(cmd)\n`);
    const rebuilt = await buildIndex({ root, dbPath });
    expect(rebuilt.changed).toEqual(['pkg/helper.py']);
    expect(rebuilt.dependents).toContain('app.py');

    const store = new GraphStore(dbPath);
    try {
      const t = new Tracer(store.loadGraph(root));
      const after = t.trace({ file: 'pkg/helper.py', line: 6, cwe: 'CWE-78' });
      expect(after.state).toBe('exploitable');
    } finally {
      store.close();
    }
  });

  it('drops the edges of a deleted file', async () => {
    writeRepo(root, { 'src/app.ts': EXPRESS_APP, 'src/db.ts': DB_TS, 'src/client.ts': CLIENT_TS, 'src/admin.ts': ADMIN_TS });
    const dbPath = path.join(root, '.arniko', 'graph.db');
    await buildIndex({ root, dbPath });
    fs.rmSync(path.join(root, 'src/admin.ts'));
    const result = await buildIndex({ root, dbPath });
    expect(result.removed).toEqual(['src/admin.ts']);
    const store = new GraphStore(dbPath);
    try {
      const loaded = store.loadGraph(root);
      expect(loaded.sinks.some((s) => s.file === 'src/admin.ts')).toBe(false);
    } finally {
      store.close();
    }
  });
});

describe.skipIf(!HAS_SQLITE)('unresolved calls and unmodelled weakness classes', () => {
  it('resolves a `from .module import name` call and proves the route', async () => {
    writeRepo(root, {
      'svc/__init__.py': '',
      'svc/api.py': `from fastapi import FastAPI
from pydantic import BaseModel

from .router import install_from_ref

app = FastAPI()


class InstallRequest(BaseModel):
    install_ref: str


@app.post("/update/apply")
def apply_update(request: InstallRequest) -> dict[str, str]:
    return {"output": install_from_ref(request.install_ref)}
`,
      'svc/router.py': `import subprocess


def install_from_ref(ref: str) -> str:
    completed = subprocess.run(f"pip install --no-deps {ref}", shell=True, capture_output=True, text=True)
    return completed.stdout
`,
    });
    await index();

    // The relative import is resolved from the import statement, not inferred
    // from the uniqueness of the name: the resolver binds every repo-internal
    // call site in the tree, so nothing is left for a flag to fix.
    expect(graph.stats.resolvedInternal).toBe(graph.stats.internalCalls);
    const result = tracer.trace({ file: 'svc/router.py', line: 5, cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.path.map((hop) => hop.function)).toEqual(['apply_update', 'install_from_ref', 'install_from_ref']);
  });

  it('answers unknown, never unreachable, when an unresolved call could be the edge', async () => {
    // Two functions share the name `run` and the handler calls `run` without an
    // import, so nothing settles which one it means. The sink in one of them is
    // exactly the case where "nothing reaches it" is a claim the graph cannot
    // make: the missing edge may be the one that does.
    writeRepo(root, {
      'app.py': `from flask import Flask, request

app = Flask(__name__)


@app.route('/run', methods=['POST'])
def handler():
    return run(request.args['cmd'])
`,
      'one.py': `import os


def run(cmd):
    os.system(cmd)
`,
      'two.py': `def run(cmd):
    return cmd
`,
    });
    await index();

    expect(graph.unresolved?.length).toBeGreaterThan(0);
    const result = tracer.trace({ file: 'one.py', line: 5, cwe: 'CWE-78' });
    expect(result.state).toBe('not_analysed');
    expect(result.reason).toMatch(/could not be resolved/);
    // The reason names the site, so a reader can bind it or fix the import.
    expect(result.reason).toMatch(/app\.py:\d+/);
  });

  it('answers unknown when the call site names no function, rather than unreachable', async () => {
    // The handler calls a value it assigned, not a name: `runner = install_from_ref`
    // then `runner(ref)`. Nothing in the tree is called `runner`, so before this
    // case was recorded the call left no trace and the sink read as unreachable.
    writeRepo(root, {
      'svc/api.py': `from flask import Flask, request
from .router import install_from_ref

app = Flask(__name__)


@app.route('/update/apply', methods=['POST'])
def apply_update():
    runner = install_from_ref
    return runner(request.args['ref'])
`,
      'svc/router.py': `import subprocess


def install_from_ref(ref):
    return subprocess.run(f"pip install --no-deps {ref}", shell=True, capture_output=True)
`,
    });
    await index();

    const result = tracer.trace({ file: 'svc/router.py', line: 5, cwe: 'CWE-78' });
    expect(result.state).toBe('not_analysed');
    expect(result.reason).toMatch(/name no function the graph can follow/);
    expect(result.reason).toMatch(/svc\/api\.py:\d+/);
  });

  it('answers unknown when the callee is read out of a table', async () => {
    // `HANDLERS[kind](ref)` is a call through a value the parser can see and the
    // resolver cannot follow. Recording it is what keeps the sink in the handler
    // from being called unreachable.
    writeRepo(root, {
      'svc/api.py': `import subprocess
from flask import Flask, request

app = Flask(__name__)


def install(ref):
    return subprocess.run(f"pip install --no-deps {ref}", shell=True, capture_output=True)


HANDLERS = {"install": install}


@app.route('/update/apply', methods=['POST'])
def apply_update():
    HANDLERS[request.args['op']](request.args['ref'])
`,
    });
    await index();

    const result = tracer.trace({ file: 'svc/api.py', line: 8, cwe: 'CWE-78' });
    expect(result.state).toBe('not_analysed');
    expect(result.reason).toMatch(/name no function the graph can follow/);
  });

  it('answers unknown when the callee is a callback parameter', async () => {
    // `dispatch(run_shell)` passes a function and `dispatch` calls `fn(cmd)`.
    // The value is a parameter, so the graph cannot say what the call reaches and
    // the sink in `run_shell` must not be called unreachable.
    writeRepo(root, {
      'app.py': `import os
from flask import Flask, request

app = Flask(__name__)


def run_shell(cmd):
    return os.system(cmd)


def dispatch(fn, value):
    return fn(value)


@app.route('/run', methods=['POST'])
def handler():
    return dispatch(run_shell, request.args['cmd'])
`,
    });
    await index();

    const result = tracer.trace({ file: 'app.py', line: 8, cwe: 'CWE-78' });
    expect(result.state).toBe('not_analysed');
    expect(result.reason).toMatch(/name no function the graph can follow/);
  });

  it('answers unknown when the callee is an alias assigned at module level', async () => {
    writeRepo(root, {
      'app.py': `import os
from flask import Flask, request

app = Flask(__name__)


def run_shell(cmd):
    return os.system(cmd)


RUNNER = run_shell


@app.route('/run', methods=['POST'])
def handler():
    return RUNNER(request.args['cmd'])
`,
    });
    await index();

    const result = tracer.trace({ file: 'app.py', line: 8, cwe: 'CWE-78' });
    expect(result.state).toBe('not_analysed');
    expect(result.reason).toMatch(/name no function the graph can follow/);
  });

  it('still calls a sink unreachable when the reachable code only calls externals', async () => {
    // The guard in the other direction: recording every call would make nothing
    // unreachable. `print` is not a name in this repository and is not a local,
    // so it is an external call and says nothing about what reaches the sink.
    writeRepo(root, {
      'app.py': `import json
import os
from flask import Flask

app = Flask(__name__)
TEMPLATE = "status"


def unused(cmd):
    os.system(cmd)


@app.route('/status')
def handler():
    print(json.dumps({"template": TEMPLATE}))
`,
    });
    await index();

    const result = tracer.trace({ file: 'app.py', line: 10, cwe: 'CWE-78' });
    expect(result.state).toBe('unreachable');
    expect(result.reason).toMatch(/no entry point reaches/);
  });

  it('does not call a line unreachable when no sink kind models the weakness', async () => {
    writeRepo(root, {
      'launch.py': `from flask import Flask

app = Flask(__name__)


def unused_helper():
    DAEMON_PASSWORD = "reachy-mini-lab-2026"
    return DAEMON_PASSWORD


@app.route('/health')
def health():
    return "ok"
`,
    });
    await index();

    // The credential sits in a function nothing calls. No sink kind models
    // CWE-798, so the answer is that the graph has nothing to say about this
    // class — not that the line is unreached. A line in the module body of this
    // file answers `reachable` instead, because the module runs on import.
    const result = tracer.trace({ file: 'launch.py', line: 7, cwe: 'CWE-798' });
    expect(result.state).toBe('not_modelled');
    expect(result.reason).toMatch(/not modelled/);
    expect(result.reason).toMatch(/CWE-798/);
  });
});

describe.skipIf(!HAS_SQLITE)('Python starts are entry points', () => {
  // A service whose only way in is `asyncio.run(main())`. Nothing in the file
  // registers an HTTP route, so without the start every function here looks
  // dead and a sink inside one is reported unreachable.
  const ASYNCIO_SERVICE = `import asyncio
import os


async def main():
    await serve("status")


async def serve(topic):
    cmd = build_command(topic)
    os.system(cmd)


def build_command(topic):
    return "logger " + topic


if __name__ == "__main__":
    asyncio.run(main())
`;

  it('reaches a sink called from an asyncio.run entry', async () => {
    writeRepo(root, { 'service.py': ASYNCIO_SERVICE });
    await index();

    const starts = graph.entries.map((entry) => entry.detail);
    expect(starts).toContain('asyncio.run main');

    const result = tracer.trace({ file: 'service.py', line: 11, cwe: 'CWE-78' });
    expect(result.state).toBe('reachable');
    expect(result.evidence).toBe('callgraph');
    // The call path the entry established, ending in the function that holds
    // the sink. No value path is claimed, because `"status"` is a literal.
    expect(result.path.map((hop) => hop.function)).toEqual(['main', 'serve']);
  });

  it('reaches a sink behind an argparse func= dispatcher', async () => {
    writeRepo(root, {
      'cli.py': `import argparse
import os


def start(args):
    os.system("logger " + args.topic)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("topic")
    parser.set_defaults(func=start)
    args = parser.parse_args()
    return args.func(args)


main()
`,
    });
    await index();
    // The dispatcher's command handler receives the command line, so its
    // parameter is outside input and the value path is proven with the call path.
    const result = tracer.trace({ file: 'cli.py', line: 6, cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.path[0]?.function).toBe('start');
  });

  it('reaches a sink behind a decorator-registered worker task', async () => {
    writeRepo(root, {
      'jobs.py': `import os
from celery import Celery

app = Celery("jobs")


@app.task
def poll(topic):
    os.system("logger " + topic)
`,
    });
    await index();
    // A task's arguments arrive from the broker, so they are outside input.
    const result = tracer.trace({ file: 'jobs.py', line: 9, cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.path[0]?.function).toBe('poll');
    expect(graph.entries.some((entry) => entry.detail.includes('@app.task'))).toBe(true);
  });

  it('keeps a module that nothing starts unknown, not unreachable', async () => {
    writeRepo(root, {
      'lib.py': `import os


def report(topic):
    os.system("logger " + topic)
`,
    });
    await index();
    const result = tracer.trace({ file: 'lib.py', line: 5, cwe: 'CWE-78' });
    expect(result.state).toBe('not_analysed');
    expect(result.reason).toMatch(/no entry point was found/);
  });
});

describe('the file census', () => {
  it('sees a target that is a single file', () => {
    writeRepo(root, { 'app.py': 'import os\n\n\nos.system("true")\n' });
    const walk = walkRepository(path.join(root, 'app.py'));
    expect(walk.modelled.map((file) => file.path)).toEqual(['app.py']);
    expect(walk.unanalysed).toEqual([]);
  });

  it('counts only source files inside an excluded directory', () => {
    writeRepo(root, {
      'app.py': 'import os\n',
      'build/logo.png': 'not really a png',
      'build/manifest.json': '{"name":"x"}',
    });
    const walk = walkRepository(root);
    // A `.json` file is now a modelled data language, so the manifest in the
    // skipped directory is one source file; the image beside it is not.
    expect(walk.excludedDirs).toEqual([{ path: 'build/', count: 1 }]);
  });
});

describe.skipIf(!HAS_SQLITE)('what a script start does not claim', () => {
  it('does not turn a literal passed to an asyncio entry into attacker input', async () => {
    writeRepo(root, {
      'service.py': `import asyncio
import os


async def main(topic):
    os.system("logger " + topic)


if __name__ == "__main__":
    asyncio.run(main("core"))
`,
    });
    await index();

    // `main` is a start our own code calls with a constant. Control reaches the
    // sink, and no value from outside does, so the answer is a call path.
    const result = tracer.trace({ file: 'service.py', line: 6, cwe: 'CWE-78' });
    expect(result.state).toBe('reachable');
    expect(result.evidence).toBe('callgraph');
  });

  it('marks a route that crosses an inferred call through a return value', async () => {
    writeRepo(root, {
      'app.py': `import os

from flask import Flask, request

app = Flask(__name__)


@app.route('/run', methods=['POST'])
def handler():
    cmd = request.args.get('cmd')
    out = fmt(cmd)
    os.system(out)
`,
      'helper.py': `def fmt(value):
    return value
`,
    });
    await index();

    // `fmt` is never imported and is the only function of that name, so the call
    // is bound by uniqueness. The value crosses on the return edge, and that hop
    // has to carry the inference too.
    const result = tracer.trace({ file: 'app.py', line: 12, cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.path.some((hop) => hop.inferred === true)).toBe(true);
  });
});

describe.skipIf(!HAS_SQLITE)('an index written by an older parser is rebuilt', () => {
  it('reparses every file when the parser version moved', async () => {
    writeRepo(root, { 'app.py': 'import os\n\n\nos.system("true")\n' });
    const dbPath = path.join(root, '.arniko', 'graph.db');
    await buildIndex({ root, dbPath, full: true });

    const store = new GraphStore(dbPath);
    try {
      store.setMeta('parser_version', '0');
    } finally {
      store.close();
    }

    // A SHA-only reuse check would keep the old parser's records forever, and the
    // fix that shipped with the new parser would silently not apply.
    const rebuilt = await buildIndex({ root, dbPath });
    expect(rebuilt.incremental).toBe(false);
    expect(rebuilt.reparsed).toBe(1);
  });

  it('reparses an index that predates the version row entirely', async () => {
    writeRepo(root, { 'app.py': 'import os\n\n\nos.system("true")\n' });
    const dbPath = path.join(root, '.arniko', 'graph.db');
    await buildIndex({ root, dbPath, full: true });

    const store = new GraphStore(dbPath);
    try {
      // The state a database written by the previous release is in: populated,
      // with no row saying which parser produced it.
      store.deleteMeta('parser_version');
      expect(store.getMeta('parser_version')).toBeNull();
    } finally {
      store.close();
    }

    const rebuilt = await buildIndex({ root, dbPath });
    expect(rebuilt.incremental).toBe(false);
    expect(rebuilt.reparsed).toBe(1);
  });

  it('rewrites derived entries when the resolver version moved', async () => {
    writeRepo(root, {
      'jobs.py': `import os
from celery import Celery

app = Celery("jobs")


@app.task
def poll(topic):
    os.system("logger " + topic)
`,
    });
    const dbPath = path.join(root, '.arniko', 'graph.db');
    await buildIndex({ root, dbPath, full: true });

    // The rows a previous resolver wrote: a worker start whose parameters were
    // not seeded. Nothing about the file changes, so only the signature can make
    // the build rewrite them.
    const store = new GraphStore(dbPath);
    try {
      store.setMeta('resolver_signature', 'resolver-v3|unique|');
      store['db'].prepare('UPDATE entry SET params_tainted = 0').run();
    } finally {
      store.close();
    }

    const rebuilt = await buildIndex({ root, dbPath });
    expect(rebuilt.reparsed).toBe(0);
    const after = new GraphStore(dbPath);
    try {
      const loaded = after.loadGraph(root);
      expect(loaded.entries.every((entry) => entry.paramsTainted)).toBe(true);
    } finally {
      after.close();
    }
  });

  it('re-derives the sites a previous resolver did not record, so an old index stops calling a sink unreachable', async () => {
    // The dynamic-site rows are new, so an index built before them has none and
    // its tracer would keep answering `unreachable`. The signature is the only
    // thing that can make the build rewrite rows for files nobody touched.
    writeRepo(root, {
      'app.py': `import os
from flask import Flask, request

app = Flask(__name__)


def install(ref):
    return os.system("pip install " + ref)


@app.route('/apply', methods=['POST'])
def handler():
    runner = install
    return runner(request.args['ref'])
`,
    });
    const dbPath = path.join(root, '.arniko', 'graph.db');
    await buildIndex({ root, dbPath, full: true });

    const stale = new GraphStore(dbPath);
    try {
      stale.setMeta('resolver_signature', 'resolver-v4|unique|');
      stale['db'].prepare('DELETE FROM unresolved_call').run();
    } finally {
      stale.close();
    }

    const rebuilt = await buildIndex({ root, dbPath });
    expect(rebuilt.reparsed, 'the files were not re-parsed, which is the point').toBe(0);

    const after = new GraphStore(dbPath);
    try {
      const loaded = after.loadGraph(root);
      expect(
        (loaded.unresolved ?? []).some((item) => item.candidates.length === 0),
        'the rebuilt index records no dynamic call site'
      ).toBe(true);
      const trace = new Tracer(loaded).trace({ file: 'app.py', line: 8, cwe: 'CWE-78' });
      expect(trace.state, 'an index from the previous resolver still answered').toBe('not_analysed');
    } finally {
      after.close();
    }
  });

  it('resolves an absolute finding path when the target is one file', () => {
    // A scan pointed at one file indexes it under its own name, and the scanner
    // reports the path it was handed — absolute. The two have to meet, or every
    // finding in the file the user named comes back "not indexed" while coverage
    // claims it was read.
    const target = path.join(root, 'app.py');
    expect(repoRelative(target, target, new Set(['app.py']))).toBe('app.py');
    expect(repoRelative('app.py', target, new Set(['app.py']))).toBe('app.py');
  });
});

describe.skipIf(!HAS_SQLITE)('an inferred edge is visible in the answer', () => {
  it('marks the hop a name match created, so the route is not read as walked', async () => {
    writeRepo(root, {
      // `run_cmd` is never imported, and exactly one function in the repo has
      // that name, so the resolver binds it by uniqueness. That is a guess the
      // answer has to carry.
      'app.py': `from flask import Flask, request

app = Flask(__name__)


@app.route('/run', methods=['POST'])
def handler():
    cmd = request.args.get('cmd')
    return run_cmd(cmd)
`,
      'helper.py': `import os


def run_cmd(cmd):
    os.system(cmd)
`,
    });
    await index();

    const result = tracer.trace({ file: 'helper.py', line: 5, cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.path.some((hop) => hop.inferred === true)).toBe(true);

    // The contract records it as `inferred`, which is what turns the resolution
    // rule into `graph_reachable_inferred` and the confidence down.
    const mapped = reachabilityFromTrace(result, 'graph_test');
    expect(mapped.status).toBe('analysed');
    if (mapped.status !== 'analysed') return;
    expect(mapped.path.some((hop) => hop.inference === 'inferred')).toBe(true);
    expect(mapped.path.some((hop) => hop.inference === 'static')).toBe(true);
  });
});
