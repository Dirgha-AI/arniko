/**
 * Two shapes Express code uses everywhere, which the TypeScript parser missed.
 *
 * 1. A call chained onto a sink: `db.query(sql).then(...)`. The parser recorded
 *    the outer `.then` call and never walked into the expression it is called
 *    on, so the SQL call was not recorded and no sink existed at that line.
 * 2. A route registered with a handler factory: `app.post('/login', login())`,
 *    where `login` returns the real handler. Only a function literal or a bare
 *    name counted as a handler, so the route was dropped and nothing a request
 *    reaches led into the returned closure.
 *
 * Both were found scanning OWASP Juice Shop, where every injection in
 * `routes/` answered `not_modelled` or `unknown` and none answered `reachable`.
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildIndex } from '../../src/graph/indexer.js';
import { GraphStore, sqliteAvailable } from '../../src/graph/store.js';
import { Tracer } from '../../src/graph/trace.js';
import type { Graph } from '../../src/graph/types.js';

const HAS_SQLITE = sqliteAvailable();

let root: string;
let graph: Graph;
let tracer: Tracer;

function writeRepo(files: Record<string, string>): void {
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(root, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content);
  }
}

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
  const found = lines.findIndex((l) => l.includes(needle));
  if (found === -1) throw new Error(`no line containing ${needle}`);
  return found + 1;
}

const PACKAGE = JSON.stringify({ name: 'fixture', dependencies: { express: '^4', sequelize: '^6' } });

beforeEach(() => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-graph-factory-'));
});

afterEach(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

describe.skipIf(!HAS_SQLITE)('a call chained onto a sink', () => {
  it('records the SQL sink under a chained .then()', async () => {
    writeRepo({
      'package.json': PACKAGE,
      'app.ts': `import express from 'express';
import { sequelize } from './models';

const app = express();

app.get('/search', (req: any, res: any) => {
  sequelize.query(\`SELECT * FROM p WHERE name = '\${req.query.q}'\`).then((rows: any) => res.json(rows));
});
`,
    });
    await index();
    const line = lineOf('app.ts', 'sequelize.query(');
    expect(graph.sinks.some((s) => s.file === 'app.ts' && s.line === line && s.kind === 'sql_injection')).toBe(true);
    const result = tracer.trace({ file: 'app.ts', line, cwe: 'CWE-89' });
    expect(result.sink?.kind).toBe('sql_injection');
    expect(['reachable', 'exploitable']).toContain(result.state);
  });

  it('records the sink at the head of a .then().catch() chain', async () => {
    writeRepo({
      'package.json': PACKAGE,
      'app.ts': `import express from 'express';
import { sequelize } from './models';

const app = express();

app.get('/search', (req: any, res: any, next: any) => {
  sequelize.query(\`SELECT * FROM p WHERE name = '\${req.query.q}'\`).then((rows: any) => res.json(rows)).catch((e: any) => next(e));
});
`,
    });
    await index();
    const line = lineOf('app.ts', 'sequelize.query(');
    expect(graph.sinks.some((s) => s.file === 'app.ts' && s.line === line && s.kind === 'sql_injection')).toBe(true);
  });

  it('adds the call edge to a repo function whose result is chained', async () => {
    writeRepo({
      'package.json': PACKAGE,
      'app.ts': `import express from 'express';
import { lookup } from './store';

const app = express();

app.get('/item', (req: any, res: any) => {
  lookup(req.query.id).then((row: any) => res.json(row));
});
`,
      'store.ts': `import { sequelize } from './models';

export function lookup(id: string) {
  return sequelize.query(\`SELECT * FROM items WHERE id = \${id}\`);
}
`,
    });
    await index();
    const result = tracer.trace({ file: 'store.ts', line: lineOf('store.ts', 'sequelize.query('), cwe: 'CWE-89' });
    expect(['reachable', 'exploitable']).toContain(result.state);
    expect(result.entry?.detail).toBe('express GET /item');
  });
});

describe.skipIf(!HAS_SQLITE)('a route registered with a handler factory', () => {
  const LOGIN = `import { sequelize } from '../models';

export function login () {
  return (req: any, res: any) => {
    sequelize.query(\`SELECT * FROM Users WHERE email = '\${req.body.email}'\`, { plain: true })
    res.end();
  };
}
`;

  it('makes the returned closure an entry point', async () => {
    writeRepo({
      'package.json': PACKAGE,
      'routes/login.ts': LOGIN,
      'server.ts': `import express from 'express';
import { login } from './routes/login';

const app = express();
app.post('/rest/user/login', login());
`,
    });
    await index();
    expect(graph.entries.map((e) => e.detail)).toContain('express POST /rest/user/login');
    const result = tracer.trace({ file: 'routes/login.ts', line: lineOf('routes/login.ts', 'sequelize.query('), cwe: 'CWE-89' });
    expect(['reachable', 'exploitable']).toContain(result.state);
    expect(result.entry?.detail).toBe('express POST /rest/user/login');
  });

  it('sees through a wrapper and a middleware factory in front of it', async () => {
    writeRepo({
      'package.json': PACKAGE,
      'routes/login.ts': LOGIN,
      'lib/utils.ts': `export function asyncHandler(fn: any) {
  return (req: any, res: any, next: any) => Promise.resolve(fn(req, res, next)).catch(next);
}
`,
      'server.ts': `import express from 'express';
import multer from 'multer';
import * as utils from './lib/utils';
import { login } from './routes/login';

const app = express();
const upload = multer();
app.post('/rest/user/login', upload.single('file'), utils.asyncHandler(login()));
`,
    });
    await index();
    expect(graph.entries.map((e) => e.detail)).toContain('express POST /rest/user/login');
    const result = tracer.trace({ file: 'routes/login.ts', line: lineOf('routes/login.ts', 'sequelize.query('), cwe: 'CWE-89' });
    expect(['reachable', 'exploitable']).toContain(result.state);
  });

  it('does not make a function the factory defines but never returns an entry', async () => {
    writeRepo({
      'package.json': PACKAGE,
      'routes/report.ts': `import { sequelize } from '../models';

export function report () {
  function unused (q: string) {
    sequelize.query(\`DELETE FROM t WHERE x = '\${q}'\`)
  }
  return (req: any, res: any) => {
    res.end();
  };
}
`,
      'server.ts': `import express from 'express';
import { report } from './routes/report';

const app = express();
app.get('/report', report());
`,
    });
    await index();
    expect(graph.entries.map((e) => e.detail)).toContain('express GET /report');
    const result = tracer.trace({ file: 'routes/report.ts', line: lineOf('routes/report.ts', 'sequelize.query('), cwe: 'CWE-89' });
    expect(['reachable', 'exploitable']).not.toContain(result.state);
  });

  it('does not invent an entry when the factory cannot be resolved', async () => {
    writeRepo({
      'package.json': PACKAGE,
      'server.ts': `import express from 'express';
import { fromElsewhere } from 'some-package';

const app = express();
app.get('/x', fromElsewhere());
`,
    });
    await index();
    expect(graph.entries.map((e) => e.detail)).not.toContain('express GET /x');
  });
});

describe.skipIf(!HAS_SQLITE)('an index built before the factory records existed', () => {
  it('reparses rows the previous parser wrote instead of reusing them', async () => {
    writeRepo({
      'package.json': PACKAGE,
      'routes/login.ts': `import { sequelize } from '../models';

export function login () {
  return (req: any, res: any) => {
    sequelize.query(\`SELECT * FROM Users WHERE email = '\${req.body.email}'\`)
    res.end();
  };
}
`,
      'server.ts': `import express from 'express';
import { login } from './routes/login';

const app = express();
app.post('/rest/user/login', login());
`,
    });
    const dbPath = path.join(root, '.arniko', 'graph.db');
    await buildIndex({ root, dbPath });

    // Make the stored rows what parser 10 and record shape 6 wrote: the same
    // bytes, the same SHA, and neither `returnedBy` nor a factory route. An
    // incremental build must not reuse them, or an upgraded install keeps
    // answering as if the fix had never shipped.
    const store = new GraphStore(dbPath);
    try {
      const files = store.files();
      for (const [rel, parsed] of store.loadParsed()) {
        for (const fn of parsed.functions) delete fn.returnedBy;
        parsed.routes = parsed.routes.filter((r) => !r.handlerFactory);
        const prior = files.get(rel);
        if (!prior) throw new Error(`no file row for ${rel}`);
        store.writeFile(parsed, prior.sha, prior.bytes);
      }
      store.setMeta('parser_version', '10');
      store.setMeta('record_version', '6');
      // An upgrade also moves the resolver signature, which is what makes the
      // build re-derive every entry from the stored rows. Without it the stored
      // entries from the build above would answer and the rows would never be read.
      store.setMeta('resolver_signature', 'resolver-v13|unique|');
    } finally {
      store.close();
    }

    await buildIndex({ root, dbPath });
    const reopened = new GraphStore(dbPath);
    try {
      graph = reopened.loadGraph(root);
    } finally {
      reopened.close();
    }
    expect(graph.entries.map((e) => e.detail)).toContain('express POST /rest/user/login');
  });
});

describe.skipIf(!HAS_SQLITE)('a factory call beside the handler in a wrapper', () => {
  it('keeps the named handler as the entry', async () => {
    writeRepo({
      'package.json': PACKAGE,
      'server/routes.ts': `import { Router } from 'express';
import { validate, rules } from './validation';
import { handleRun } from './handlers';

const router = Router();

router.post('/run', validate(rules(), handleRun));
`,
      'server/validation.ts': `export function rules() {
  return { cmd: 'string' };
}

export function validate(schema: any, handler: any) {
  return handler;
}
`,
      'server/handlers.ts': `import { execSync } from 'child_process';

export async function handleRun(req: any, res: any) {
  execSync(req.body.cmd);
  res.end();
}
`,
    });
    await index();
    const result = tracer.trace({ file: 'server/handlers.ts', line: lineOf('server/handlers.ts', 'execSync('), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.entry?.detail).toBe('express POST /run');
  });
});
