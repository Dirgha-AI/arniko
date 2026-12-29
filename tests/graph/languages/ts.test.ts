/**
 * TypeScript language boundary (SEM-LANG-028).
 *
 * The claim this file checks is the declared TypeScript boundary: the identity
 * maps TypeScript sources to the TypeScript grammar and extractor, the
 * maturity record names what the corpus proves and what it does not claim, and
 * the corpus holds class, method and function spans, an Express route taint
 * path through a method call, a `process.argv` path, a cross-file import, an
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
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-ts-'));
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

const APP = `import { exec } from 'node:child_process';
import express from 'express';

export class Runner {
  run(cmd: string): void {
    exec(cmd);
  }
}

export function handle(req: express.Request): void {
  const r = new Runner();
  r.run(req.query.cmd as string);
}

const app = express();
app.get('/run', handle);
`;

const TOOL = `import { exec } from 'node:child_process';
class Tool {
  run(cmd: string): void {
    exec(cmd);
  }
}
const cmd = process.argv[2];
exec(cmd);
`;

const LIB = `import { exec } from 'node:child_process';

export function run(cmd: string): void {
  exec(cmd);
}
`;

const APP_IMPORT = `import express from 'express';
import { run } from './lib';

const app = express();
app.post('/run', (req, res) => {
  run(req.body.cmd as string);
  res.send('ok');
});
`;

const COMPUTED = `import { exec } from 'node:child_process';
import express from 'express';
const app = express();
const handlers: Record<string, (cmd: string) => void> = {
  run(cmd: string) {
    exec(cmd);
  },
};

app.post('/run', (req, res) => {
  handlers[req.body.kind](req.body.cmd);
  res.send('ok');
});
`;

describe('the TypeScript identity and maturity declaration', () => {
  it('maps TypeScript sources to the TypeScript grammar and extractor', () => {
    const identity = languageIdentity('typescript');
    expect(identity?.id).toBe('typescript');
    expect(identity?.lang).toBe('ts');
    expect(identity?.reader).toBe('extractor');
    expect(identity?.grammar).toBe('tree-sitter-typescript');
    expect(identity?.extensions).toEqual(['.ts', '.tsx', '.mts', '.cts']);
    expect(languageIdentity('ts')?.id).toBe('typescript');
    expect(identityForFile('src/app.ts')?.id).toBe('typescript');
    expect(identityForFile('src/app.tsx')?.id).toBe('typescript');
    expect(identityForFile('src/app.js')?.id).toBe('javascript');
  });

  it('declares the proven capabilities and the limits named in the boundary', () => {
    const status = languageStatus('typescript');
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
    expect(limits).toContain('.tsx');
    expect(limits).toContain('computed key');
    expect(limits).toContain('open call site');
    expect(limits).toContain('unreachable');
    expect(status?.maturity?.conformance).toContain('tests/graph/languages/ts.test.ts');
    expect(languageReport().languages.find((language) => language.id === 'typescript')?.maturity).toBe('declared');
  });
});

describe('the TypeScript extractor corpus', () => {
  it('reads a class, its method, an exported function and a route with exact spans', async () => {
    const parsed = await parseTsFile('app.ts', APP, 'ts');
    expect(parsed.parseError).toBeUndefined();
    const runner = parsed.classes.find((decl) => decl.name === 'Runner');
    expect(runner?.startLine).toBe(lineIn(APP, 'export class Runner'));
    expect(runner?.endLine).toBe(APP.split('\n').indexOf('}') + 1);
    const method = parsed.functions.find((fn) => fn.qname === 'Runner.run');
    expect(method?.kind).toBe('method');
    expect(method?.className).toBe('Runner');
    expect(method?.startLine).toBe(lineIn(APP, 'run(cmd: string)'));
    expect(method?.endLine).toBe(APP.split('\n').indexOf('  }') + 1);
    const handle = parsed.functions.find((fn) => fn.qname === 'handle');
    expect(handle?.exported).toBe(true);
    expect(handle?.startLine).toBe(lineIn(APP, 'export function handle'));
    expect(handle?.endLine).toBe(APP.split('\n').lastIndexOf('}') + 1);
    expect(parsed.routes.map((route) => `${route.verb} ${route.path}`)).toEqual(['GET /run']);
    expect(parsed.routes[0]?.handlerName).toBe('handle');
    expect(parsed.routes[0]?.line).toBe(lineIn(APP, "app.get('/run'"));
    expect(parsed.calls.map((call) => call.calleeText)).toEqual(
      expect.arrayContaining(['exec', 'r.run', 'express', 'app.get']),
    );
    const sink = parsed.sinks.find((entry) => entry.kind === 'command_exec');
    expect(sink?.cwe).toBe('CWE-78');
    expect(sink?.line).toBe(lineIn(APP, 'exec(cmd)'));
    expect(parsed.imports.map((entry) => entry.source)).toEqual(['node:child_process', 'express']);
  });

  it('reads a class, a method and a process.argv source', async () => {
    const parsed = await parseTsFile('tool.ts', TOOL, 'ts');
    expect(parsed.parseError).toBeUndefined();
    const tool = parsed.classes.find((decl) => decl.name === 'Tool');
    expect(tool?.startLine).toBe(lineIn(TOOL, 'class Tool'));
    expect(tool?.endLine).toBe(TOOL.split('\n').indexOf('}') + 1);
    const run = parsed.functions.find((fn) => fn.qname === 'Tool.run');
    expect(run?.kind).toBe('method');
    expect(run?.className).toBe('Tool');
    expect(run?.startLine).toBe(lineIn(TOOL, 'run(cmd: string)'));
    expect(run?.endLine).toBe(TOOL.split('\n').indexOf('  }') + 1);
    expect(parsed.sources.map((source) => source.root)).toEqual(['process.argv']);
    expect(parsed.sources[0]?.line).toBe(lineIn(TOOL, 'process.argv'));
    expect(parsed.sinks.map((sink) => sink.line)).toEqual([lineIn(TOOL, 'exec(cmd)'), lineIn(TOOL, 'exec(cmd)', 2)]);
  });

  it('reports malformed TypeScript as a parse error, never as an empty parse', async () => {
    const parsed = await parseTsFile('bad.ts', 'export class Broken {\n  run(: void {\n}\n', 'ts');
    expect(parsed.parseError).toBeDefined();
  });
});

describe.skipIf(!HAS_SQLITE)('TypeScript in the graph', () => {
  it('counts a .ts file as modelled and proves a taint path from an Express route through a method', async () => {
    const root = workspace({ 'app.ts': APP });
    const walk = walkRepository(root);
    expect(walk.modelled.map((file) => `${file.path}:${file.lang}`)).toEqual(['app.ts:ts']);
    const { graph, tracer } = await index(root);
    const entry = graph.entries.find((item) => item.file === 'app.ts');
    expect(entry?.kind).toBe('http');
    expect(entry?.paramsTainted).toBe(true);
    const result = tracer.trace({ file: 'app.ts', line: lineIn(APP, 'exec(cmd)'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.evidence).toBe('taint');
    expect(result.reason).toContain('express GET /run');
    expect(result.path.map((hop) => `${hop.file}:${hop.function}`)).toEqual([
      'app.ts:handle',
      'app.ts:Runner.run',
      'app.ts:Runner.run',
    ]);
  });

  it('proves a process.argv path and reports an uncalled method unreachable', async () => {
    const root = workspace({ 'tool.ts': TOOL });
    const { graph, tracer } = await index(root);
    const entry = graph.entries.find((item) => item.file === 'tool.ts');
    expect(entry?.kind).toBe('cli');
    expect(entry?.paramsTainted).toBe(true);
    const line = lineIn(TOOL, 'exec(cmd)');
    const argv = tracer.trace({ file: 'tool.ts', line: line + 4, cwe: 'CWE-78' });
    expect(argv.state).toBe('exploitable');
    expect(argv.reason).toContain('process.argv');
    const method = tracer.trace({ file: 'tool.ts', line, cwe: 'CWE-78' });
    expect(method.state).toBe('unreachable');
    expect(method.reason).toContain('Tool.run');
  });

  it('answers reachable, never exploitable, when a handler is chosen by a computed key', async () => {
    const root = workspace({ 'app.ts': COMPUTED });
    const { tracer } = await index(root);
    const result = tracer.trace({ file: 'app.ts', line: lineIn(COMPUTED, 'exec(cmd)'), cwe: 'CWE-78' });
    expect(result.state).toBe('reachable');
    expect(result.reason).toContain('no value path');
  });

  it('binds an explicit import across files and proves the path', async () => {
    const root = workspace({ 'lib.ts': LIB, 'app.ts': APP_IMPORT });
    const { graph, tracer } = await index(root);
    expect(graph.stats.byLang['ts']).toBe(2);
    const result = tracer.trace({ file: 'lib.ts', line: lineIn(LIB, 'exec(cmd)'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.path.map((hop) => `${hop.file}:${hop.function}`)).toEqual([
      'app.ts:POST /run',
      'lib.ts:run',
      'lib.ts:run',
    ]);
  });
});
