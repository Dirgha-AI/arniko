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

describe.skipIf(!HAS_SQLITE)('a method called on the result of a call', () => {
  // `readFile(p).then(cb)` was recorded with its source text as the callee,
  // which is not a dotted name, so the site counted as a call through a value
  // and one promise chain in reachable code made every absence claim in the
  // repository `not_analysed`. Juice Shop had 246 of them.
  const DEAD = `import { execSync } from 'child_process';

export function legacy(cmd: string) {
  execSync(cmd);
}
`;

  it('reads a chained method the repository does not define as an external call', async () => {
    writeRepo({
      'package.json': PACKAGE,
      'app.ts': `import express from 'express';
import { lookup } from './store';

const app = express();

app.get('/item', (req: any, res: any, next: any) => {
  lookup(req.query.id).then((row: any) => res.json(row)).catch((e: any) => next(e));
});
`,
      'store.ts': `export function lookup(id: string) {
  return Promise.resolve({ id });
}
`,
      'legacy.ts': DEAD,
    });
    await index();
    const result = tracer.trace({ file: 'legacy.ts', line: lineOf('legacy.ts', 'execSync('), cwe: 'CWE-78' });
    expect(result.state).toBe('unreachable');
  });

  it('reads a method on a library call\'s result as external even when the name is the repository\'s', async () => {
    writeRepo({
      'package.json': PACKAGE,
      'app.ts': `import express from 'express';
import { send } from './mailer';

const app = express();

app.get('/x', (req: any, res: any) => {
  res.status(400).send(req.query.msg);
});

app.get('/mail', (req: any, res: any) => {
  send(req.query.to);
  res.end();
});
`,
      'mailer.ts': `export function send(to: string) {
  return to;
}
`,
      'legacy.ts': DEAD,
    });
    await index();
    const result = tracer.trace({ file: 'legacy.ts', line: lineOf('legacy.ts', 'execSync('), cwe: 'CWE-78' });
    expect(result.state).toBe('unreachable');
  });

  it('keeps a chained method the repository defines as a call it cannot place', async () => {
    writeRepo({
      'package.json': PACKAGE,
      'app.ts': `import express from 'express';
import { getRunner } from './runner';

const app = express();

app.get('/run', (req: any, res: any) => {
  getRunner().run(req.query.x);
  res.end();
});
`,
      'runner.ts': `export class Runner {
  run(x: string) {
    return x;
  }
}

export function getRunner(): any {
  return new Runner();
}
`,
      'legacy.ts': DEAD,
    });
    await index();
    const result = tracer.trace({ file: 'legacy.ts', line: lineOf('legacy.ts', 'execSync('), cwe: 'CWE-78' });
    expect(result.state).toBe('not_analysed');
  });

  it('keeps .call() on a returned function as a call through a value', async () => {
    writeRepo({
      'package.json': PACKAGE,
      'app.ts': `import express from 'express';
import { pick } from './table';

const app = express();

app.get('/do', (req: any, res: any) => {
  pick(req.query.kind).call(null, req.query.x);
  res.end();
});
`,
      'table.ts': `const TABLE: Record<string, (x: string) => void> = {};

export function pick(kind: string) {
  return TABLE[kind];
}
`,
      'legacy.ts': DEAD,
    });
    await index();
    const result = tracer.trace({ file: 'legacy.ts', line: lineOf('legacy.ts', 'execSync('), cwe: 'CWE-78' });
    expect(result.state).toBe('not_analysed');
  });

  it('reaches a named function handed to the chained method', async () => {
    writeRepo({
      'package.json': PACKAGE,
      'app.ts': `import express from 'express';
import { lookup, processRow } from './store';

const app = express();

app.get('/item', (req: any, res: any) => {
  lookup(req.query.id).then(processRow);
  res.end();
});
`,
      'store.ts': `import { execSync } from 'child_process';

export function lookup(id: string) {
  return Promise.resolve(id);
}

export function processRow(row: string) {
  execSync(row);
}
`,
    });
    await index();
    const result = tracer.trace({ file: 'store.ts', line: lineOf('store.ts', 'execSync('), cwe: 'CWE-78' });
    expect(['reachable', 'exploitable']).toContain(result.state);
  });

  it('reaches a named function handed to a library call', async () => {
    writeRepo({
      'package.json': PACKAGE,
      'app.ts': `import express from 'express';
import { processRow } from './store';

const app = express();

app.get('/items', (req: any, res: any) => {
  req.query.ids.forEach(processRow);
  res.end();
});
`,
      'store.ts': `import { execSync } from 'child_process';

export function processRow(row: string) {
  execSync(row);
}
`,
    });
    await index();
    const result = tracer.trace({ file: 'store.ts', line: lineOf('store.ts', 'execSync('), cwe: 'CWE-78' });
    expect(['reachable', 'exploitable']).toContain(result.state);
  });

  it('reaches the caller\'s own method handed over as this.method', async () => {
    writeRepo({
      'package.json': PACKAGE,
      'app.ts': `import express from 'express';
import { Items } from './items';

const app = express();
const items = new Items();

app.get('/item', (req: any, res: any) => {
  items.show(req.query.id);
  res.end();
});
`,
      'items.ts': `import { execSync } from 'child_process';

export class Items {
  show(id: string) {
    Promise.resolve(id).then(this.onRow);
  }

  onRow(row: string) {
    execSync(row);
  }
}
`,
    });
    await index();
    const result = tracer.trace({ file: 'items.ts', line: lineOf('items.ts', 'execSync('), cwe: 'CWE-78' });
    expect(['reachable', 'exploitable']).toContain(result.state);
  });

  it('keeps the site open when the handed-over member cannot be bound', async () => {
    writeRepo({
      'package.json': PACKAGE,
      'app.ts': `import express from 'express';
import { lookup } from './store';

const app = express();

app.get('/item', (req: any, res: any) => {
  const svc: any = req.app.locals.svc;
  lookup(req.query.id).then(svc.onRow);
  res.end();
});
`,
      'store.ts': `import { execSync } from 'child_process';

export function lookup(id: string) {
  return Promise.resolve(id);
}

export class Service {
  onRow(row: string) {
    execSync(row);
  }
}
`,
    });
    await index();
    const result = tracer.trace({ file: 'store.ts', line: lineOf('store.ts', 'execSync('), cwe: 'CWE-78' });
    expect(result.state).toBe('not_analysed');
  });
});

describe.skipIf(!HAS_SQLITE)('a method called on an array literal or a subscript', () => {
  // `[...values].sort()` and `table[k].indexOf(x)` were recorded with their
  // source text as the callee, so each counted as a call through a value and
  // blocked every absence claim in the repository, as `.then` did (D-036).
  const DEAD = `import { execSync } from 'child_process';

export function legacy(cmd: string) {
  execSync(cmd);
}
`;

  it('reads a method on an array literal as Array code', async () => {
    writeRepo({
      'package.json': PACKAGE,
      'app.ts': `import express from 'express';
import { sort } from './util';

const app = express();

app.get('/tags', (req: any, res: any) => {
  const tags = [...req.query.tags].sort();
  const header = [
    'name',
    'value',
  ].join(',');
  res.json({ tags, header, order: sort(tags) });
});
`,
      'util.ts': `export function sort(items: string[]) {
  return items;
}
`,
      'legacy.ts': DEAD,
    });
    await index();
    const result = tracer.trace({ file: 'legacy.ts', line: lineOf('legacy.ts', 'execSync('), cwe: 'CWE-78' });
    expect(result.state).toBe('unreachable');
  });

  it('reads a method the repository does not define on an element as external', async () => {
    writeRepo({
      'package.json': PACKAGE,
      'app.ts': `import express from 'express';
import { rows } from './store';

const TABLE: Record<string, string[]> = { a: ['x'] };
const app = express();

app.get('/find', (req: any, res: any) => {
  const at = TABLE[req.query.k].indexOf(req.query.x);
  const first = rows()[0].toUpperCase();
  res.json({ at, first });
});
`,
      'store.ts': `export function rows() {
  return ['a'];
}
`,
      'legacy.ts': DEAD,
    });
    await index();
    const result = tracer.trace({ file: 'legacy.ts', line: lineOf('legacy.ts', 'execSync('), cwe: 'CWE-78' });
    expect(result.state).toBe('unreachable');
  });

  it('keeps a method the repository defines on an element as a call it cannot place', async () => {
    writeRepo({
      'package.json': PACKAGE,
      'app.ts': `import express from 'express';
import { WORKERS } from './workers';

const app = express();

app.get('/work', (req: any, res: any) => {
  WORKERS[req.query.kind].perform(req.query.x);
  res.end();
});
`,
      'workers.ts': `export class Mailer {
  perform(x: string) {
    return x;
  }
}

export const WORKERS: Record<string, Mailer> = { mail: new Mailer() };
`,
      'legacy.ts': DEAD,
    });
    await index();
    const result = tracer.trace({ file: 'legacy.ts', line: lineOf('legacy.ts', 'execSync('), cwe: 'CWE-78' });
    expect(result.state).toBe('not_analysed');
  });

  it('keeps a function handed to an array method reached', async () => {
    writeRepo({
      'package.json': PACKAGE,
      'app.ts': `import express from 'express';
import { processRow } from './store';

const app = express();

app.get('/items', (req: any, res: any) => {
  [req.query.a, req.query.b].forEach(processRow);
  res.end();
});
`,
      'store.ts': `import { execSync } from 'child_process';

export function processRow(row: string) {
  execSync(row);
}
`,
    });
    await index();
    const result = tracer.trace({ file: 'store.ts', line: lineOf('store.ts', 'execSync('), cwe: 'CWE-78' });
    expect(['reachable', 'exploitable']).toContain(result.state);
  });
});

describe.skipIf(!HAS_SQLITE)('a new expression or a typed call after an operator', () => {
  // `new Date().getTime()` was recorded with its source text as the callee,
  // and its constructor arguments were never walked. `'admin@' +
  // config.get<string>('d')` is parsed by tree-sitter with the whole
  // concatenation as the called function, because of the type arguments, so
  // the real callee was lost and the left operand was never read.
  const DEAD = `import { execSync } from 'child_process';

export function legacy(cmd: string) {
  execSync(cmd);
}
`;

  it('reads a method on a library object built on the spot as external', async () => {
    writeRepo({
      'package.json': PACKAGE,
      'app.ts': `import express from 'express';

const app = express();

app.get('/t', (req: any, res: any) => {
  const at = new Date().getTime();
  const url = new URL(req.url, 'http://local').toString();
  res.json({ at, url });
});
`,
      'legacy.ts': DEAD,
    });
    await index();
    const result = tracer.trace({ file: 'legacy.ts', line: lineOf('legacy.ts', 'execSync('), cwe: 'CWE-78' });
    expect(result.state).toBe('unreachable');
  });

  it('binds a method on a repository class built on the spot', async () => {
    writeRepo({
      'package.json': PACKAGE,
      'app.ts': `import express from 'express';
import { Runner } from './runner';

const app = express();

app.get('/run', (req: any, res: any) => {
  new Runner().perform(req.query.cmd);
  res.end();
});
`,
      'runner.ts': `import { execSync } from 'child_process';

export class Runner {
  perform(cmd: string) {
    execSync(cmd);
  }
}
`,
    });
    await index();
    const result = tracer.trace({ file: 'runner.ts', line: lineOf('runner.ts', 'execSync('), cwe: 'CWE-78' });
    expect(['reachable', 'exploitable']).toContain(result.state);
  });

  it('walks the arguments of a constructor a method is chained onto', async () => {
    writeRepo({
      'package.json': PACKAGE,
      'app.ts': `import express from 'express';
import { size } from './store';

const app = express();

app.get('/fill', (req: any, res: any) => {
  res.json(new Array(size(req.query.n)).fill(0));
});
`,
      'store.ts': `import { execSync } from 'child_process';

export function size(n: string) {
  return Number(execSync(n));
}
`,
    });
    await index();
    const result = tracer.trace({ file: 'store.ts', line: lineOf('store.ts', 'execSync('), cwe: 'CWE-78' });
    expect(['reachable', 'exploitable']).toContain(result.state);
  });

  it('reads the callee of a typed call after an operator', async () => {
    writeRepo({
      'package.json': PACKAGE,
      'app.ts': `import express from 'express';
import config from 'config';

const app = express();

app.get('/admin', (req: any, res: any) => {
  res.json({ ok: req.query.email === 'admin@' + config.get<string>('application.domain') });
});
`,
      'legacy.ts': DEAD,
    });
    await index();
    const result = tracer.trace({ file: 'legacy.ts', line: lineOf('legacy.ts', 'execSync('), cwe: 'CWE-78' });
    expect(result.state).toBe('unreachable');
  });

  it('records a sink and the left operand of a typed call after an operator', async () => {
    writeRepo({
      'package.json': PACKAGE,
      'app.ts': `import express from 'express';
import { sequelize } from './models';
import { label } from './store';

const app = express();

app.get('/search', (req: any, res: any) => {
  const out = label(req.query.tag) + sequelize.query<any>(\`SELECT * FROM p WHERE name = '\${req.query.q}'\`);
  res.send(out);
});
`,
      'store.ts': `import { execSync } from 'child_process';

export function label(tag: string) {
  return String(execSync(tag));
}
`,
    });
    await index();
    const line = lineOf('app.ts', 'sequelize.query<any>(');
    expect(graph.sinks.some((s) => s.file === 'app.ts' && s.line === line && s.kind === 'sql_injection')).toBe(true);
    const result = tracer.trace({ file: 'store.ts', line: lineOf('store.ts', 'execSync('), cwe: 'CWE-78' });
    expect(['reachable', 'exploitable']).toContain(result.state);
  });
});

describe.skipIf(!HAS_SQLITE)("Express's next and the middleware it hands on to", () => {
  // `next()` is a call to a parameter, so it counted as a call through a
  // value, and one in any handler blocked every absence claim. It is Express's
  // router, which only runs registered handlers, so it is external once every
  // registered handler is an entry (decision 0028).
  const DEAD = `import { execSync } from 'child_process';

export function legacy(cmd: string) {
  execSync(cmd);
}
`;

  it('reads next() in a route handler as a call into the router', async () => {
    writeRepo({
      'package.json': PACKAGE,
      'app.ts': `import express from 'express';

const app = express();

app.get('/x', (req: any, res: any, next: any) => {
  if (!req.query.ok) return next();
  res.end();
});

app.use((err: any, req: any, res: any, next: any) => {
  next(err);
});
`,
      'legacy.ts': DEAD,
    });
    await index();
    const result = tracer.trace({ file: 'legacy.ts', line: lineOf('legacy.ts', 'execSync('), cwe: 'CWE-78' });
    expect(result.state).toBe('unreachable');
  });

  it('keeps a next parameter of a function Express does not call as a value', async () => {
    writeRepo({
      'package.json': PACKAGE,
      'app.ts': `import express from 'express';
import { step } from './pipeline';

const app = express();

app.get('/x', (req: any, res: any) => {
  step(req, res, req.app.locals.after);
  res.end();
});
`,
      'pipeline.ts': `export function step(req: any, res: any, next: any) {
  next();
}
`,
      'legacy.ts': DEAD,
    });
    await index();
    const result = tracer.trace({ file: 'legacy.ts', line: lineOf('legacy.ts', 'execSync('), cwe: 'CWE-78' });
    expect(result.state).toBe('not_analysed');
  });

  it('makes middleware a factory returns an entry when no path is given', async () => {
    writeRepo({
      'package.json': PACKAGE,
      'app.ts': `import express from 'express';
import { audit } from './audit';

const app = express();

app.use(audit());
`,
      'audit.ts': `import { execSync } from 'child_process';

export function audit() {
  return (req: any, res: any, next: any) => {
    execSync(req.query.cmd);
    next();
  };
}
`,
    });
    await index();
    const result = tracer.trace({ file: 'audit.ts', line: lineOf('audit.ts', 'execSync('), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
  });

  it('makes middleware a factory method returns an entry', async () => {
    writeRepo({
      'package.json': PACKAGE,
      'app.ts': `import express from 'express';
import * as security from './security';

const app = express();

app.get('/admin', security.isAuthorized(), (req: any, res: any) => {
  res.end();
});
`,
      'security.ts': `import { execSync } from 'child_process';

export function isAuthorized() {
  return (req: any, res: any, next: any) => {
    execSync(req.headers.token);
    next();
  };
}
`,
    });
    await index();
    const result = tracer.trace({ file: 'security.ts', line: lineOf('security.ts', 'execSync('), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
  });

  it('makes every handler of one registration an entry', async () => {
    writeRepo({
      'package.json': PACKAGE,
      'app.ts': `import express from 'express';
import { check, respond } from './handlers';

const app = express();

app.get('/x', check, respond);
`,
      'handlers.ts': `import { execSync } from 'child_process';

export function check(req: any, res: any, next: any) {
  next();
}

export function respond(req: any, res: any) {
  execSync(req.query.cmd);
  res.end();
}
`,
    });
    await index();
    const result = tracer.trace({ file: 'handlers.ts', line: lineOf('handlers.ts', 'execSync('), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
  });

  it('reads handlers registered through app.route(path)', async () => {
    writeRepo({
      'package.json': PACKAGE,
      'app.ts': `import express from 'express';
import { show, update } from './handlers';

const app = express();

app.route('/item').get(show).put(update);
`,
      'handlers.ts': `import { execSync } from 'child_process';

export function show(req: any, res: any) {
  res.end();
}

export function update(req: any, res: any) {
  execSync(req.body.cmd);
  res.end();
}
`,
    });
    await index();
    const result = tracer.trace({ file: 'handlers.ts', line: lineOf('handlers.ts', 'execSync('), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.entry?.detail).toBe('express PUT /item');
  });

  it('reads next() in a handler whose first parameter is destructured', async () => {
    writeRepo({
      'package.json': PACKAGE,
      'app.ts': `import express from 'express';

const app = express();

app.post('/x', ({ body }: any, res: any, next: any) => {
  if (!body.ok) return next();
  res.end();
});
`,
      'legacy.ts': DEAD,
    });
    await index();
    const result = tracer.trace({ file: 'legacy.ts', line: lineOf('legacy.ts', 'execSync('), cwe: 'CWE-78' });
    expect(result.state).toBe('unreachable');
  });

  it('makes the arrow an arrow factory returns an entry', async () => {
    writeRepo({
      'package.json': PACKAGE,
      'app.ts': `import express from 'express';
import { verifyCaptcha } from './captcha';

const app = express();

app.post('/feedback', verifyCaptcha());
`,
      'captcha.ts': `import { execSync } from 'child_process';

export const verifyCaptcha = () => async (req: any, res: any, next: any) => {
  execSync(req.body.captcha);
  next();
};
`,
    });
    await index();
    const result = tracer.trace({ file: 'captcha.ts', line: lineOf('captcha.ts', 'execSync('), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
  });
});

describe.skipIf(!HAS_SQLITE)('a destructured parameter keeps its position', () => {
  it('does not hand the first argument to the parameter after a destructured one', async () => {
    writeRepo({
      'package.json': PACKAGE,
      'app.ts': `import express from 'express';
import { run } from './runner';

const app = express();

app.get('/x', (req: any, res: any) => {
  run(req.query, 'ls');
  res.end();
});
`,
      'runner.ts': `import { execSync } from 'child_process';

export function run({ verbose }: any, cmd: string) {
  execSync(cmd);
}
`,
    });
    await index();
    const result = tracer.trace({ file: 'runner.ts', line: lineOf('runner.ts', 'execSync('), cwe: 'CWE-78' });
    expect(result.state).toBe('reachable');
  });
});
