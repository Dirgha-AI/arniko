/**
 * Scheme in the code graph.
 *
 * The claim this file checks is that a Scheme repository is parsed by a native
 * grammar and extractor rather than filed under `language_not_modelled`, and
 * that the Scheme-specific bindings either work or are reported as unknown —
 * never guessed.
 *
 * Pinned here: `define` forms are functions and `(command-line)` is the process
 * argv; `let*`, named `let` and `set!` are assignments; a quoted form is data
 * and contributes no call; a call whose head is not a symbol is a call through a
 * value; a sink is `exploitable` through a tainted argument and `reachable`
 * when its command is a literal.
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildIndex, walkRepository } from '../../../src/graph/indexer.js';
import { Tracer } from '../../../src/graph/trace.js';
import { parseSchemeFile } from '../../../src/graph/parse/scheme.js';
import { LANG_EXTENSIONS, langOf } from '../../../src/graph/languages.js';
import type { Graph } from '../../../src/graph/types.js';
import { GraphStore, sqliteAvailable } from '../../../src/graph/store.js';

const HAS_SQLITE = sqliteAvailable();
const FIXTURE = path.join(__dirname, '..', '..', 'fixtures', 'graph', 'scheme', 'app.scm');
const APP = fs.readFileSync(FIXTURE, 'utf8');
const BINDINGS = `(define (f x)
  (let* ((a x) (b (string-append a "!")))
    (let loop ((i 0))
      (set! a b)
      (if (< i 1) (loop (+ i 1)) (system a)))))
(define g (lambda (y) (eval y)))
(define h (lambda (fn v) ((fn v))))
(define q '(system "ls"))
`;
const BROKEN = '(define (f x)\n  (system';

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
  try { graph = store.loadGraph(root); } finally { store.close(); }
  tracer = new Tracer(graph);
}

beforeEach(() => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-scm-'));
  fs.writeFileSync(path.join(root, 'app.scm'), APP);
});
afterEach(() => { fs.rmSync(root, { recursive: true, force: true }); });

describe('the Scheme extractor', () => {
  it('reads a library and its `define` forms as functions', async () => {
    const parsed = await parseSchemeFile('app.scm', APP);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.lang).toBe('scm');
    expect(parsed.pkg).toBe('demo app');
    expect(parsed.imports.map((entry) => entry.source)).toEqual(['scheme base', 'scheme process-context']);
    expect(parsed.functions.map((fn) => fn.qname)).toEqual(['__module', 'run', 'literal', 'main']);
    const run = parsed.functions.find((fn) => fn.qname === 'run');
    expect(run?.params.map((param) => param.name)).toEqual(['cmd']);
    expect(run?.exported).toBe(true);
    expect(parsed.functions.find((fn) => fn.qname === 'main')?.kind).toBe('function');
  });

  it('records `(command-line)` as a source and the call that carries it', async () => {
    const parsed = await parseSchemeFile('app.scm', APP);
    const mainId = `app.scm:main:${lineIn(APP, '(define (main)')}`;
    const runId = `app.scm:run:${lineIn(APP, '(define (run cmd)')}`;
    const argv = parsed.calls.find((call) => call.calleeText === 'command-line');
    expect(argv?.source).toBe(true);
    expect(parsed.sources).toEqual([
      { func: mainId, kind: 'stdin', root: 'command-line', line: lineIn(APP, '(let ((cmd (car (command-line))))') },
    ]);
    const assign = parsed.assigns.find((entry) => entry.target === 'cmd');
    expect(assign?.func).toBe(mainId);
    const car = parsed.calls.find((entry) => entry.calleeText === 'car');
    expect(assign?.value.calls).toEqual([car?.id]);
    expect(car?.args[0]?.calls).toEqual([argv?.id]);
    const call = parsed.calls.find((entry) => entry.calleeText === 'run');
    expect(call?.args[0]?.refs).toEqual([`${mainId}::cmd`]);
    expect(parsed.calls.find((entry) => entry.calleeText === 'system' && entry.line === lineIn(APP, '(system cmd)'))?.args[0]?.refs).toEqual([`${runId}::cmd`]);
  });

  it('records `system` as a command sink, literal or not', async () => {
    const parsed = await parseSchemeFile('app.scm', APP);
    const sinks = parsed.sinks.filter((sink) => sink.text === 'system');
    expect(sinks).toHaveLength(2);
    const dynamic = sinks.find((sink) => sink.dynamic);
    expect(dynamic?.kind).toBe('command_exec');
    expect(dynamic?.cwe).toBe('CWE-78');
    expect(dynamic?.args.refs).toEqual([`app.scm:run:${lineIn(APP, '(define (run cmd)')}::cmd`]);
    expect(sinks.find((sink) => !sink.dynamic)?.args.refs).toEqual([]);
  });

  it('records bindings, `set!`, `lambda`, a quoted form and a call through a value', async () => {
    const parsed = await parseSchemeFile('bindings.scm', BINDINGS);
    const fId = 'bindings.scm:f:1';
    const gId = `bindings.scm:g:${lineIn(BINDINGS, '(define g')}`;
    const hId = `bindings.scm:h:${lineIn(BINDINGS, '(define h')}`;
    expect(parsed.functions.map((fn) => fn.qname)).toEqual(['__module', 'f', 'g', 'h']);
    const targets = parsed.assigns.map((entry) => `${entry.target}@${entry.line}`);
    expect(targets).toEqual(['a@2', 'b@2', 'i@3', 'a@4', `q@${lineIn(BINDINGS, "(define q '")}`]);
    expect(parsed.assigns.find((entry) => entry.target === 'a' && entry.line === 4)?.value.refs).toEqual([`${fId}::b`]);
    const evalSink = parsed.sinks.find((sink) => sink.text === 'eval');
    expect(evalSink?.kind).toBe('code_injection');
    expect(evalSink?.cwe).toBe('CWE-95');
    expect(evalSink?.args.refs).toEqual([`${gId}::y`]);
    const dynamic = parsed.calls.find((call) => call.dynamic);
    expect(dynamic?.caller).toBe(hId);
    expect(dynamic?.calleeText).toBe('(fn v)');
    const quoted = parsed.assigns.find((entry) => entry.target === 'q');
    expect(quoted?.value.calls).toEqual([]);
    expect(parsed.sinks.filter((sink) => sink.text === 'system')).toHaveLength(1);
  });

  it('reports a syntax error instead of an empty parse', async () => {
    expect((await parseSchemeFile('Broken.scm', BROKEN)).parseError).toBeDefined();
  });
});

describe('the language registry and the walk', () => {
  it('maps Scheme extensions and leaves `.sc` to the languages that use it', () => {
    expect(langOf('src/app.scm')).toBe('scm');
    expect(langOf('lib/helper.ss')).toBe('scm');
    expect(langOf('demo.sld')).toBe('scm');
    expect(langOf('script.sc')).toBeNull();
    expect(LANG_EXTENSIONS.scm).toEqual(['.scm', '.ss', '.sld']);
  });

  it('files a `.scm` file under nothing that says unanalysed', () => {
    const walk = walkRepository(root);
    expect(walk.modelled.map((file) => file.path)).toContain('app.scm');
    expect(walk.unanalysed.filter((entry) => entry.reason === 'language_not_modelled')).toEqual([]);
  });
});

describe.skipIf(!HAS_SQLITE)('Scheme in the graph', () => {
  it('proves a command-line value reaching `system` through a function call', async () => {
    await index();
    const result = tracer.trace({ file: 'app.scm', line: lineIn(APP, '(system cmd)'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.evidence).toBe('taint');
    expect(result.sink?.kind).toBe('command_exec');
  });

  it('reports a literal `system` as reachable, never exploitable', async () => {
    await index();
    const result = tracer.trace({ file: 'app.scm', line: lineIn(APP, '(system "ls -la")'), cwe: 'CWE-78' });
    expect(result.state).toBe('reachable');
    expect(result.evidence).toBe('callgraph');
  });
});
