/**
 * Circom in the code graph.
 *
 * The claim this file checks is that a Circom circuit is parsed by a native
 * extractor rather than filed under `language_not_modelled`: a template and a
 * function are functions, `include` is an import and a file read, the main
 * component is the entry, `<==` and `var` are assignments, and a syntax error
 * is reported instead of an empty parse.
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildIndex, walkRepository } from '../../../src/graph/indexer.js';
import { Tracer } from '../../../src/graph/trace.js';
import { parseCircomFile } from '../../../src/graph/parse/circom.js';
import { LANG_EXTENSIONS, langOf } from '../../../src/graph/languages.js';
import type { Graph } from '../../../src/graph/types.js';
import { GraphStore, sqliteAvailable } from '../../../src/graph/store.js';

const HAS_SQLITE = sqliteAvailable();
const FIXTURE = path.join(__dirname, '..', '..', 'fixtures', 'graph', 'circom', 'app.circom');
const APP = fs.readFileSync(FIXTURE, 'utf8');
const BROKEN = 'template Mux(n) {\n  signal input a;\n  out <== helper(\n';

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
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-circom-'));
  fs.writeFileSync(path.join(root, 'app.circom'), APP);
});
afterEach(() => { fs.rmSync(root, { recursive: true, force: true }); });

describe('the Circom extractor', () => {
  it('reads a template, a function and the main component', () => {
    const parsed = parseCircomFile('app.circom', APP);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.lang).toBe('circom');
    expect(parsed.imports).toEqual([{ source: 'lib/poseidon.circom', names: [], line: lineIn(APP, 'include') }]);
    expect(parsed.functions.map((fn) => fn.qname)).toEqual(['__module', 'Mux', 'helper']);
    const mux = parsed.functions.find((fn) => fn.qname === 'Mux');
    expect(mux?.params.map((param) => param.name)).toEqual(['n']);
    expect(parsed.functions.find((fn) => fn.qname === 'helper')?.params.map((param) => param.name)).toEqual(['x']);
    const mainLine = lineIn(APP, 'component main');
    expect(parsed.console).toContainEqual({
      line: mainLine, kind: 'script', handlerName: 'Mux', handlerId: mux?.id, detail: 'circom main component',
    });
  });

  it('records `<==`, `var` and the calls on each side with their symbols', () => {
    const parsed = parseCircomFile('app.circom', APP);
    const muxId = `app.circom:Mux:${lineIn(APP, 'template Mux(')}`;
    const helperId = `app.circom:helper:${lineIn(APP, 'function helper(')}`;
    const x = parsed.assigns.find((entry) => entry.target === 'x');
    expect(x?.func).toBe(muxId);
    expect(x?.value.refs).toEqual([`${muxId}::sel`, `${muxId}::a`]);
    const out = parsed.assigns.find((entry) => entry.target === 'out' && entry.line === lineIn(APP, 'out <== x + b'));
    expect(out?.value.refs).toEqual([`${muxId}::x`, `${muxId}::b`]);
    const helperCall = parsed.calls.find((entry) => entry.calleeText === 'helper');
    expect(helperCall?.caller).toBe(muxId);
    expect(helperCall?.args[0]?.refs).toEqual([`${muxId}::out`]);
    const secondOut = parsed.assigns.find((entry) => entry.target === 'out' && entry.line === lineIn(APP, 'out <== helper(out)'));
    expect(secondOut?.value.calls).toEqual([helperCall?.id]);
    const mainCall = parsed.calls.find((entry) => entry.calleeText === 'Mux');
    expect(mainCall?.args.map((arg) => arg.refs)).toEqual([[]]);
    expect(parsed.assigns.find((entry) => entry.target === 'main')?.value.calls).toEqual([mainCall?.id]);
    expect(parsed.returns.find((entry) => entry.func === helperId)?.value.refs).toEqual([`${helperId}::y`]);
    expect(parsed.control).toEqual([{ func: muxId, fromLine: lineIn(APP, 'if (n > 1)'), toLine: lineIn(APP, 'if (n > 1)'), kind: 'branch' }]);
  });

  it('records `include` as a file-read sink', () => {
    const parsed = parseCircomFile('app.circom', APP);
    const sink = parsed.sinks.find((entry) => entry.text === 'include');
    expect(sink?.kind).toBe('fs_read');
    expect(sink?.dynamic).toBe(false);
  });

  it('reports a syntax error instead of an empty parse', () => {
    expect(parseCircomFile('broken.circom', BROKEN).parseError).toBeDefined();
  });
});

describe('the language registry and the walk', () => {
  it('maps `.circom` to Circom', () => {
    expect(langOf('circuits/mux.circom')).toBe('circom');
    expect(LANG_EXTENSIONS.circom).toEqual(['.circom']);
  });

  it('files a `.circom` file under nothing that says unanalysed', () => {
    const walk = walkRepository(root);
    expect(walk.modelled.map((file) => file.path)).toContain('app.circom');
    expect(walk.unanalysed.filter((entry) => entry.reason === 'language_not_modelled')).toEqual([]);
  });
});

describe.skipIf(!HAS_SQLITE)('Circom in the graph', () => {
  it('reports the include of a circuit whose main component is the entry as reachable', async () => {
    await index();
    const result = tracer.trace({ file: 'app.circom', line: lineIn(APP, 'include'), cwe: 'CWE-73' });
    expect(result.state).toBe('reachable');
    expect(result.evidence).toBe('callgraph');
  });
});
