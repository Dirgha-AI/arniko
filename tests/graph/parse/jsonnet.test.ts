/**
 * Jsonnet in the code graph.
 *
 * The claim this file checks is that a Jsonnet repository is parsed by a native
 * extractor rather than filed under `language_not_modelled`: `local f(x) = …`
 * is a function, `import`/`importstr` are imports and file-read sinks,
 * `std.extVar` is a source, `std.parseJson` a deserialization sink, and a
 * syntax error is reported instead of an empty parse.
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildIndex, walkRepository } from '../../../src/graph/indexer.js';
import { Tracer } from '../../../src/graph/trace.js';
import { parseJsonnetFile } from '../../../src/graph/parse/jsonnet.js';
import { LANG_EXTENSIONS, langOf } from '../../../src/graph/languages.js';
import type { Graph } from '../../../src/graph/types.js';
import { GraphStore, sqliteAvailable } from '../../../src/graph/store.js';

const HAS_SQLITE = sqliteAvailable();
const FIXTURE = path.join(__dirname, '..', '..', 'fixtures', 'graph', 'jsonnet', 'app.jsonnet');
const APP = fs.readFileSync(FIXTURE, 'utf8');
const BROKEN = `{ a: [1, 2 `;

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
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-jsonnet-'));
  fs.writeFileSync(path.join(root, 'app.jsonnet'), APP);
  fs.writeFileSync(path.join(root, 'lib.libsonnet'), '{\n  helper(x):: x,\n}\n');
});
afterEach(() => { fs.rmSync(root, { recursive: true, force: true }); });

describe('the Jsonnet extractor', () => {
  it('reads a local function, a local binding and object fields', () => {
    const parsed = parseJsonnetFile('app.jsonnet', APP);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.lang).toBe('jsonnet');
    expect(parsed.imports.map((entry) => entry.source)).toEqual(['lib.libsonnet', 'static.txt']);
    const fn = parsed.functions.find((entry) => entry.qname === 'format');
    expect(fn?.params.map((param) => param.name)).toEqual(['cmd']);
    expect(fn?.kind).toBe('function');
    expect(parsed.assigns.find((entry) => entry.target === 'lib')?.value.calls).toEqual([]);
    expect(parsed.assigns.find((entry) => entry.target === 'run')?.value.calls).toHaveLength(1);
  });

  it('records `std.extVar` as a source and `std.parseJson` as a deserialization sink', () => {
    const parsed = parseJsonnetFile('app.jsonnet', APP);
    const extVar = parsed.calls.find((call) => call.calleeText === 'std.extVar');
    expect(extVar?.source).toBe(true);
    expect([extVar?.root, extVar?.prop]).toEqual(['std', 'extVar']);
    expect(parsed.sources).toEqual([
      { func: 'app.jsonnet:__module:1', kind: 'stdin', root: 'std.extVar', line: lineIn(APP, "std.extVar('cmd')") },
    ]);
    const parseJson = parsed.sinks.find((sink) => sink.text === 'std.parseJson');
    expect([parseJson?.kind, parseJson?.cwe, parseJson?.dynamic]).toEqual(['deserialization', 'CWE-502', true]);
    expect(parseJson?.args.calls).toHaveLength(1);
  });

  it('records `importstr` as a file-read sink whose path is a literal', () => {
    const parsed = parseJsonnetFile('app.jsonnet', APP);
    const reads = parsed.sinks.filter((sink) => sink.kind === 'fs_read');
    expect(reads).toHaveLength(2);
    expect(reads.every((sink) => !sink.dynamic)).toBe(true);
  });

  it('reads a function call with the value it was handed', () => {
    const parsed = parseJsonnetFile('app.jsonnet', APP);
    const call = parsed.calls.find((entry) => entry.calleeText === 'format');
    expect(call?.caller).toBe('app.jsonnet:__module:1');
    expect(call?.args[0]?.calls).toHaveLength(1);
    expect(parsed.calls.filter((entry) => entry.caller === parsed.functions.find((fn) => fn.qname === 'format')?.id)).toEqual([]);
  });

  it('reports a syntax error instead of an empty parse', () => {
    expect(parseJsonnetFile('broken.jsonnet', BROKEN).parseError).toBeDefined();
  });
});

describe('the language registry and the walk', () => {
  it('maps `.jsonnet` and `.libsonnet` to Jsonnet', () => {
    expect(langOf('app.jsonnet')).toBe('jsonnet');
    expect(langOf('lib/util.libsonnet')).toBe('jsonnet');
    expect(LANG_EXTENSIONS.jsonnet).toEqual(['.jsonnet', '.libsonnet']);
  });

  it('files Jsonnet under nothing that says unanalysed', () => {
    const walk = walkRepository(root);
    expect(walk.modelled.map((file) => file.path).sort()).toEqual(['app.jsonnet', 'lib.libsonnet']);
    expect(walk.unanalysed.filter((entry) => entry.reason === 'language_not_modelled')).toEqual([]);
  });
});

describe.skipIf(!HAS_SQLITE)('Jsonnet in the graph', () => {
  it('proves an external value reaching `std.parseJson`', async () => {
    await index();
    const result = tracer.trace({ file: 'app.jsonnet', line: lineIn(APP, 'std.parseJson'), cwe: 'CWE-502' });
    expect(result.state).toBe('exploitable');
    expect(result.evidence).toBe('taint');
    expect(result.sink?.kind).toBe('deserialization');
  });

  it('reports a literal `importstr` as reachable, never exploitable', async () => {
    await index();
    const result = tracer.trace({ file: 'app.jsonnet', line: lineIn(APP, "importstr 'static.txt'"), cwe: 'CWE-73' });
    expect(result.state).toBe('reachable');
    expect(result.evidence).toBe('callgraph');
  });
});
