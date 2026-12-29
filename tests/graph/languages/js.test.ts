/**
 * JavaScript language boundary (SEM-LANG-012).
 *
 * The claim this file checks is the declared JavaScript boundary: the identity
 * maps `.js`, `.mjs` and `.cjs` to the JavaScript grammar and extractor, the
 * maturity record names what the corpus proves and what it does not claim, and
 * the corpus holds exact spans, a taint path from an Express route and from
 * `process.argv`, a cross-file ESM import, an unresolved CommonJS call, an
 * unreachable method and a parse failure.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { buildIndex, walkRepository } from '../../../src/graph/indexer.js';
import { identityForFile, languageIdentity } from '../../../src/graph/language-identity.js';
import { languageReport, languageStatus } from '../../../src/graph/language-maturity.js';
import { parseTsFile } from '../../../src/graph/parse/typescript.js';
import { GraphStore, sqliteAvailable } from '../../../src/graph/store.js';
import { Tracer } from '../../../src/graph/trace.js';
import type { Graph } from '../../../src/graph/types.js';

const HAS_SQLITE = sqliteAvailable();
const dirs: string[] = [];

function workspace(files: Record<string, string>): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-js-'));
  dirs.push(root);
  for (const [name, content] of Object.entries(files)) {
    const file = path.join(root, name);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, content);
  }
  return root;
}

function lineIn(source: string, needle: string, occurrence = 1): number {
  const lines = source.split('\n');
  let seen = 0;
  for (let i = 0; i < lines.length; i += 1) {
    if (lines[i]!.includes(needle)) {
      seen += 1;
      if (seen === occurrence) return i + 1;
    }
  }
  return 0;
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

const APP = `const { exec } = require('child_process');
const express = require('express');
const app = express();

function run(cmd) {
  exec(cmd);
}

app.post('/run', (req, res) => {
  run(req.body.cmd);
  res.send('ok');
});
`;

const WORKER = `const { exec } = require('child_process');
class Worker {
  run(cmd) {
    exec(cmd);
  }
}
const cmd = process.argv[2];
exec(cmd);
`;

const LIB = `import { exec } from 'node:child_process';

export function run(cmd) {
  exec(cmd);
}
`;

const APP_ESM = `import express from 'express';
import { run } from './lib.js';
const app = express();

app.post('/run', (req, res) => {
  run(req.body.cmd);
  res.send('ok');
});
`;

const LIB_CJS = `const { exec } = require('child_process');

function run(cmd) {
  exec(cmd);
}

module.exports = { run };
`;

const APP_CJS = `const express = require('express');
const { run } = require('./lib');
const app = express();

app.post('/run', (req, res) => {
  run(req.body.cmd);
  res.send('ok');
});
`;

const COMPUTED = `const { exec } = require('child_process');
const express = require('express');
const app = express();
const handlers = {
  run(cmd) {
    exec(cmd);
  },
};

app.post('/run', (req, res) => {
  handlers[req.body.kind](req.body.cmd);
  res.send('ok');
});
`;

const LIB_CLASS = `const { exec } = require('child_process');
class Runner {
  run(cmd) {
    exec(cmd);
  }
}
module.exports = { Runner };
`;

const APP_CLASS = `const express = require('express');
const { Runner } = require('./lib');
const app = express();

app.post('/run', (req, res) => {
  const r = new Runner();
  r.run(req.body.cmd);
  res.send('ok');
});
`;

describe('the JavaScript identity and maturity declaration', () => {
  it('maps .js, .mjs and .cjs to the JavaScript grammar and extractor', () => {
    const identity = languageIdentity('javascript');
    expect(identity?.id).toBe('javascript');
    expect(identity?.lang).toBe('js');
    expect(identity?.reader).toBe('extractor');
    expect(identity?.grammar).toBe('tree-sitter-javascript');
    expect(identity?.extensions).toEqual(['.js', '.mjs', '.cjs']);
    expect(languageIdentity('js')?.id).toBe('javascript');
    expect(identityForFile('src/app.js')?.id).toBe('javascript');
    expect(identityForFile('src/app.mjs')?.id).toBe('javascript');
    expect(identityForFile('src/App.jsx')?.id).toBe('jsx');
  });

  it('declares the proven capabilities and the limits named in the boundary', () => {
    const status = languageStatus('javascript');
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
    expect(limits).toContain('CommonJS');
    expect(limits).toContain('computed key');
    expect(limits).toContain('unreachable');
    expect(limits).toContain('JSX');
    expect(status?.maturity?.conformance).toContain('tests/graph/languages/js.test.ts');
    expect(languageReport().languages.find((language) => language.id === 'javascript')?.maturity).toBe('declared');
  });
});

describe('the JavaScript extractor corpus', () => {
  it('reads an Express route, the function it calls and the exec sink with exact spans', async () => {
    const parsed = await parseTsFile('app.js', APP, 'js');
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.classes).toEqual([]);
    const run = parsed.functions.find((fn) => fn.qname === 'run');
    expect(run?.kind).toBe('function');
    expect(run?.exported).toBe(false);
    expect(run?.startLine).toBe(lineIn(APP, 'function run'));
    expect(run?.endLine).toBe(APP.split('\n').indexOf('}') + 1);
    const handler = parsed.functions.find((fn) => fn.routeLabel === 'POST /run');
    expect(handler?.startLine).toBe(lineIn(APP, "app.post('/run'"));
    expect(handler?.endLine).toBe(lineIn(APP, '});'));
    expect(parsed.routes.map((route) => `${route.verb} ${route.path}`)).toEqual(['POST /run']);
    expect(parsed.calls.map((call) => call.calleeText)).toEqual(
      expect.arrayContaining(['require', 'express', 'exec', 'run', 'app.post']),
    );
    const sink = parsed.sinks.find((entry) => entry.kind === 'command_exec');
    expect(sink?.cwe).toBe('CWE-78');
    expect(sink?.line).toBe(lineIn(APP, 'exec(cmd)'));
    expect(parsed.imports.map((entry) => entry.source)).toEqual(['child_process', 'express']);
  });

  it('reads a class, its method and a process.argv source', async () => {
    const parsed = await parseTsFile('w.js', WORKER, 'js');
    expect(parsed.parseError).toBeUndefined();
    const worker = parsed.classes.find((decl) => decl.name === 'Worker');
    expect(worker?.startLine).toBe(lineIn(WORKER, 'class Worker'));
    expect(worker?.endLine).toBe(WORKER.split('\n').indexOf('}') + 1);
    const run = parsed.functions.find((fn) => fn.qname === 'Worker.run');
    expect(run?.kind).toBe('method');
    expect(run?.className).toBe('Worker');
    expect(run?.startLine).toBe(lineIn(WORKER, 'run(cmd)'));
    expect(run?.endLine).toBe(WORKER.split('\n').indexOf('  }') + 1);
    expect(parsed.sources.map((source) => source.root)).toEqual(['process.argv']);
    expect(parsed.sources[0]?.line).toBe(lineIn(WORKER, 'process.argv'));
    expect(parsed.sinks.map((sink) => sink.line)).toEqual([lineIn(WORKER, 'exec(cmd)'), lineIn(WORKER, 'exec(cmd)', 2)]);
  });

  it('reports malformed JavaScript as a parse error, never as an empty parse', async () => {
    const parsed = await parseTsFile('bad.js', 'function broken( {\n  return 1;\n}\n', 'js');
    expect(parsed.parseError).toBeDefined();
  });
});

describe.skipIf(!HAS_SQLITE)('JavaScript in the graph', () => {
  it('counts a .js file as modelled and proves a taint path from an Express route to exec', async () => {
    const root = workspace({ 'app.js': APP });
    const walk = walkRepository(root);
    expect(walk.modelled.map((file) => `${file.path}:${file.lang}`)).toEqual(['app.js:js']);
    const { graph, tracer } = await index(root);
    const entry = graph.entries.find((item) => item.file === 'app.js');
    expect(entry?.kind).toBe('http');
    expect(entry?.paramsTainted).toBe(true);
    const result = tracer.trace({ file: 'app.js', line: lineIn(APP, 'exec(cmd)'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.evidence).toBe('taint');
    expect(result.path.map((hop) => `${hop.file}:${hop.function}`)).toEqual([
      'app.js:POST /run',
      'app.js:run',
      'app.js:run',
    ]);
  });

  it('proves a process.argv path and reports an uncalled method unreachable', async () => {
    const root = workspace({ 'w.js': WORKER });
    const { graph, tracer } = await index(root);
    const entry = graph.entries.find((item) => item.file === 'w.js');
    expect(entry?.kind).toBe('cli');
    expect(entry?.paramsTainted).toBe(true);
    const line = lineIn(WORKER, 'exec(cmd)');
    const argv = tracer.trace({ file: 'w.js', line: line + 4, cwe: 'CWE-78' });
    expect(argv.state).toBe('exploitable');
    expect(argv.reason).toContain('process.argv');
    const method = tracer.trace({ file: 'w.js', line, cwe: 'CWE-78' });
    expect(method.state).toBe('unreachable');
    expect(method.reason).toContain('Worker.run');
  });

  it('binds an ESM import across files and proves the path', async () => {
    const root = workspace({ 'lib.js': LIB, 'app.js': APP_ESM });
    const { graph, tracer } = await index(root);
    expect(graph.stats.byLang['js']).toBe(2);
    const result = tracer.trace({ file: 'lib.js', line: lineIn(LIB, 'exec(cmd)'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.path.map((hop) => `${hop.file}:${hop.function}`)).toEqual([
      'app.js:POST /run',
      'lib.js:run',
      'lib.js:run',
    ]);
  });

  it('binds a named CommonJS export across files and proves the path', async () => {
    const root = workspace({ 'lib.js': LIB_CJS, 'app.js': APP_CJS });
    const { tracer } = await index(root);
    const result = tracer.trace({ file: 'lib.js', line: lineIn(LIB_CJS, 'exec(cmd)'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.path.map((hop) => `${hop.file}:${hop.function}`)).toEqual([
      'app.js:POST /run',
      'lib.js:run',
      'lib.js:run',
    ]);
  });

  it('answers reachable, never exploitable, when a handler is chosen by a computed key', async () => {
    const root = workspace({ 'app.js': COMPUTED });
    const { tracer } = await index(root);
    const result = tracer.trace({ file: 'app.js', line: lineIn(COMPUTED, 'exec(cmd)'), cwe: 'CWE-78' });
    expect(result.state).toBe('reachable');
    expect(result.reason).toContain('no value path');
  });

  it('answers not_analysed with an unknown reason when a class method is reached from another module', async () => {
    const root = workspace({ 'lib.js': LIB_CLASS, 'app.js': APP_CLASS });
    const { tracer } = await index(root);
    const result = tracer.trace({ file: 'lib.js', line: lineIn(LIB_CLASS, 'exec(cmd)'), cwe: 'CWE-78' });
    expect(result.state).toBe('not_analysed');
    expect(result.reason.startsWith('unknown:')).toBe(true);
    expect(result.reason).toContain('Runner.run');
  });
});
