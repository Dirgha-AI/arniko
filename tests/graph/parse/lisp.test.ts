/**
 * Common Lisp in the code graph.
 *
 * The claim this file checks is the one the gap register asks for: a Lisp
 * repository is parsed natively, not filed under `language_not_modelled`, and
 * the Lisp-specific bindings either work or are reported as unknown. Pinned
 * here: `defun`/`defmethod`/`lambda`, `with-open-file` and `open` with their
 * path, `uiop:run-program`/`load`/`eval` as sinks, command-line and stdin
 * sources, and a call binding across files because Lisp has no per-file
 * namespace.
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildIndex, walkRepository } from '../../../src/graph/indexer.js';
import { Tracer } from '../../../src/graph/trace.js';
import { parseLispFile } from '../../../src/graph/parse/lisp.js';
import { langOf } from '../../../src/graph/languages.js';
import type { Graph } from '../../../src/graph/types.js';
import { GraphStore, sqliteAvailable } from '../../../src/graph/store.js';

const HAS_SQLITE = sqliteAvailable();
const FIXTURE = path.join(__dirname, '..', '..', 'fixtures', 'graph', 'lisp-scripts');
const MODULES = path.join(__dirname, '..', '..', 'fixtures', 'graph', 'lisp-modules');
const read = (name: string): string => fs.readFileSync(path.join(FIXTURE, name), 'utf8');
const readModule = (name: string): string => fs.readFileSync(path.join(MODULES, name), 'utf8');
const WEB = read('web.lisp');
const IO = read('io.lisp');
const LITERAL = read('literal.lisp');
const CLI = read('cli.lisp');
const BROKEN = read('broken.lisp');
const LAMBDA = read('lambda.lisp');
const LIB = readModule('lib.lisp');

function copyTree(from: string, to: string): void {
  for (const entry of fs.readdirSync(from, { withFileTypes: true })) {
    const source = path.join(from, entry.name);
    const target = path.join(to, entry.name);
    if (entry.isDirectory()) {
      fs.mkdirSync(target, { recursive: true });
      copyTree(source, target);
    } else fs.copyFileSync(source, target);
  }
}
function lineIn(source: string, needle: string): number {
  const index = source.split('\n').findIndex((entry) => entry.includes(needle));
  if (index === -1) throw new Error(`no line containing ${needle}`);
  return index + 1;
}
let root = '';
let tracer: Tracer;
async function index(): Promise<void> {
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
  tracer = new Tracer(graph);
}
beforeEach(() => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-lisp-'));
  copyTree(FIXTURE, root);
});
afterEach(() => fs.rmSync(root, { recursive: true, force: true }));
describe('the Common Lisp extractor', () => {
  it('reads `defun`, `defmethod` and the file body as the start', async () => {
    const parsed = await parseLispFile('web.lisp', WEB);
    expect([parsed.parseError, parsed.lang]).toEqual([undefined, 'lisp']);
    expect(parsed.functions.map((fn) => fn.name).sort()).toEqual([
      '__module', 'handle', 'load-script', 'open-input', 'open-output', 'run-dynamic', 'save',
    ]);
    expect(parsed.functions.find((fn) => fn.qname === 'handle')?.params.map((param) => param.name)).toEqual(['req']);
    const save = parsed.functions.find((fn) => fn.qname === 'save');
    expect([save?.kind, save?.params.map((param) => param.name)]).toEqual(['method', ['store', 'path']]);
    expect(parsed.console[0]?.handlerId).toBe('web.lisp:__module:1');
  });
  it('records process, code and file sinks with the value each was handed', async () => {
    const parsed = await parseLispFile('web.lisp', WEB);
    const run = parsed.sinks.find((sink) => sink.text === 'uiop:run-program');
    expect([run?.kind, run?.args.refs, run?.dynamic]).toEqual(['command_exec', ['web.lisp:handle:1::req'], true]);
    expect(parsed.sinks.find((sink) => sink.text === 'load')?.kind).toBe('code_injection');
    expect(parsed.sinks.find((sink) => sink.text === 'eval')?.args.refs).toEqual(['web.lisp:run-dynamic:8::cmd']);
  });
  it('reads `with-open-file` and `open` with the `:direction` that decides write', async () => {
    const parsed = await parseLispFile('web.lisp', WEB);
    const withOpen = parsed.sinks.find((sink) => sink.text === 'with-open-file');
    expect([withOpen?.kind, withOpen?.args.refs]).toEqual(['fs_write', ['web.lisp:save:3::path']]);
    const inputs = parsed.sinks.filter((sink) => sink.text === 'open');
    expect(inputs.map((sink) => sink.kind)).toEqual(['fs_read', 'fs_write']);
    expect(inputs[1]?.args.refs).toEqual(['web.lisp:open-output:12::path']);
  });
  it('records `read-line` as a stdin source and assigns its result', async () => {
    const parsed = await parseLispFile('io.lisp', IO);
    const readCall = parsed.calls.find((call) => call.calleeText === 'read-line');
    expect(readCall?.source).toBe(true);
    expect(parsed.sources.some((entry) => entry.root === 'read-line' && entry.kind === 'stdin')).toBe(true);
    expect(parsed.assigns.find((assign) => assign.target === 'line')?.value.calls).toEqual([readCall?.id]);
  });
  it('records a `lambda` as a function whose body runs, named as a callback', async () => {
    const parsed = await parseLispFile('lambda.lisp', LAMBDA);
    const closure = parsed.functions.find((fn) => fn.name.startsWith('<lambda@L'));
    expect(closure?.params.map((param) => param.name)).toEqual(['item']);
    expect(parsed.callbacks).toEqual([{ caller: 'lambda.lisp:map-callback:1', callee: closure?.id, line: 2 }]);
    expect(parsed.sinks.find((sink) => sink.text === 'eval')?.func).toBe(closure?.id);
  });
  it('reports a syntax error, reads the three Lisp extensions, and leaves `.cl` to OpenCL', async () => {
    expect((await parseLispFile('broken.lisp', BROKEN)).parseError).toBeDefined();
    expect([langOf('a.lisp'), langOf('b.lsp'), langOf('c.asd')]).toEqual(['lisp', 'lisp', 'lisp']);
    expect(langOf('kernel.cl')).toBeNull();
    const walk = walkRepository(FIXTURE);
    expect(walk.modelled.map((file) => file.path).sort()).toEqual([
      'broken.lisp', 'cli.lisp', 'io.lisp', 'lambda.lisp', 'literal.lisp', 'web.lisp',
    ]);
    expect(walk.unanalysed.filter((entry) => entry.reason === 'language_not_modelled')).toEqual([]);
  });
});
describe.skipIf(!HAS_SQLITE)('Lisp in the graph', () => {
  it('proves the command line reaching `uiop:run-program` through a function call', async () => {
    await index();
    const result = tracer.trace({ file: 'cli.lisp', line: lineIn(CLI, '(uiop:run-program cmd)'), cwe: 'CWE-78' });
    expect([result.state, result.evidence, result.sink?.kind]).toEqual(['exploitable', 'taint', 'command_exec']);
    expect(new Set(result.path.map((hop) => hop.function)).size).toBeGreaterThan(1);
  });
  it('proves stdin reaching `eval` and reports a literal command as reachable', async () => {
    await index();
    const stdin = tracer.trace({ file: 'io.lisp', line: lineIn(IO, '(eval line)'), cwe: 'CWE-95' });
    expect([stdin.state, stdin.evidence]).toEqual(['exploitable', 'taint']);
    const literal = tracer.trace({ file: 'literal.lisp', line: lineIn(LITERAL, '(uiop:run-program "ls -la")'), cwe: 'CWE-78' });
    expect([literal.state, literal.evidence]).toEqual(['reachable', 'callgraph']);
  });
  it('refuses to call a sink in a parse-error file unreachable, and binds across files', async () => {
    await index();
    const broken = tracer.trace({ file: 'broken.lisp', line: 2, cwe: 'CWE-95' });
    expect(broken.state).toBe('not_analysed');
    expect(broken.reason).toContain('parse error');
    copyTree(MODULES, root);
    await index();
    const cross = tracer.trace({ file: 'lib.lisp', line: lineIn(LIB, '(uiop:run-program cmd)'), cwe: 'CWE-78' });
    expect([cross.state, cross.evidence]).toEqual(['exploitable', 'taint']);
    expect(new Set(cross.path.map((hop) => hop.function)).size).toBeGreaterThan(1);
  });
});
