import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildIndex } from '../../src/graph/indexer.js';
import { resolveBindings } from '../../src/graph/build.js';
import { parseJsonnetFile } from '../../src/graph/parse/jsonnet.js';
import { Tracer } from '../../src/graph/trace.js';
import { GraphStore, sqliteAvailable } from '../../src/graph/store.js';
type BuildResult = Awaited<ReturnType<typeof buildIndex>>;
import type { Graph, ParsedFile } from '../../src/graph/types.js';

const FIXTURE = path.join(__dirname, '..', 'fixtures', 'graph', 'jsonnet-scripts');
let root = '';
let graph: Graph;
let result: BuildResult;
let parsed: ParsedFile;

beforeEach(async () => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-jsonnet-'));
  fs.mkdirSync(path.join(root, 'main'));
  for (const name of fs.readdirSync(FIXTURE)) {
    const relative = name.endsWith('.jsonnet') && name !== 'broken.jsonnet' || name.endsWith('.libsonnet') || name === 'payload.txt'
      ? path.join('main', name)
      : name;
    fs.writeFileSync(path.join(root, relative), fs.readFileSync(path.join(FIXTURE, name)));
  }
  const dbPath = path.join(root, '.arniko', 'graph.db');
  result = await buildIndex({ root, dbPath, full: true });
  const store = new GraphStore(dbPath);
  try {
    graph = store.loadGraph(root);
    parsed = store.loadParsed().get('main/app.jsonnet') as ParsedFile;
  } finally { store.close(); }
});

afterEach(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

describe.skipIf(!sqliteAvailable())('Jsonnet graph integration', () => {
  it('retains literal import kinds and resolves only imported field calls', () => {
    const lib = parsed.imports.find((item) => item.source === './lib.libsonnet');
    expect(lib).toMatchObject({ namespace: 'settings', kind: 'code' });
    expect(lib?.kind).toBe('code');
    const text = parsed.imports.find((item) => item.kind === 'importstr');
    expect(text).toMatchObject({ source: './payload.txt' });
    const helpers = [...graph.fns.values()].filter((fn) => fn.name === 'helper');
    expect(helpers).toHaveLength(1);
    const helper = helpers[0]!;
    expect(graph.callEdges.some((edge) => edge.callee === helper.id && edge.caller === 'main/app.jsonnet:__module:1')).toBe(true);
    const outer = graph.unresolved?.map((entry) => entry.call.calleeText);
    expect(outer).toContain('std.extVar');
    const hostCalls = parsed.calls.filter((call) => call.calleeText === 'std.extVar');
    expect(hostCalls).toHaveLength(2);
    expect(hostCalls.every((call) => !call.source)).toBe(true);
  });

  it('keeps text content outside the code graph and its file-read boundary untainted', () => {
    expect(parsed.sinks).toHaveLength(1);
    expect(parsed.sinks[0]).toMatchObject({ kind: 'fs_read', cwe: 'CWE-22', text: 'importstr ./payload.txt', dynamic: false, args: { refs: [], calls: [] } });
    expect(result.stats?.byLang).toEqual({ jsonnet: 3 });
    expect(graph.sinks).toHaveLength(1);
    const trace = new Tracer(graph).trace({ file: 'main/app.jsonnet', line: parsed.imports.find((item) => item.kind === 'importstr')?.line ?? 1, cwe: 'CWE-22' });
    expect(trace.state).toBe('reachable');
    expect(trace.evidence).toBe('callgraph');
  });

  it('does not treat text read from a source-looking path as a code dependency', async () => {
    const files = new Map([
      ['app.jsonnet', await parseJsonnetFile('app.jsonnet', 'local text = importstr "./other.libsonnet"; text.helper()')],
      ['other.libsonnet', await parseJsonnetFile('other.libsonnet', '{ helper(): 1 }')],
    ]);
    const { resolver, callBinding } = resolveBindings('.', files);
    expect(resolver.resolvedImportTargets('app.jsonnet')).toEqual([]);
    expect(callBinding.size).toBe(0);
  });

  it('enters module evaluation without manufacturing attacker parameters', () => {
    const entry = graph.entries.find((item) => item.fnId === 'main/app.jsonnet:__module:1');
    expect(entry).toMatchObject({ kind: 'cli', detail: 'jsonnet config evaluation', paramsTainted: false });
    expect(graph.entries.some((item) => item.paramsTainted)).toBe(false);
  });

  it('counts dynamic imports as parse failures, not partial executable graphs', () => {
    expect(result.stats).toMatchObject({ files: 3, parseErrors: 1 });
    expect(result.census?.notAnalysed).toContainEqual({ reason: 'parse_failure', files: ['broken.jsonnet'], count: 1 });
    expect(graph.parseFailures).toEqual(new Set(['broken.jsonnet']));
    expect([...graph.fns.values()].some((fn) => fn.file === 'broken.jsonnet')).toBe(false);
    const sink = graph.sinks.find((item) => item.file === 'broken.jsonnet');
    expect(sink).toBeUndefined();
  });

  it('invalidates cached parser, record and resolver versions', async () => {
    const dbPath = path.join(root, '.arniko', 'graph.db');
    const stale = new GraphStore(dbPath);
    try {
      stale.setMeta('parser_version', '27');
      stale.setMeta('record_version', '9');
      stale.setMeta('resolver_signature', 'resolver-v23|unique|');
    } finally { stale.close(); }

    const rebuilt = await buildIndex({ root, dbPath });
    expect(rebuilt.incremental).toBe(false);
    expect(rebuilt.reparsed).toBe(3);
    const unchanged = await buildIndex({ root, dbPath });
    expect(unchanged).toMatchObject({ incremental: true, reparsed: 0, reused: 3 });

    const store = new GraphStore(dbPath);
    try {
      expect(store.getMeta('record_version')).toBe('10');
      expect(store.getMeta('parser_version')).toBe('30');
      expect(store.getMeta('resolver_signature')).toMatch(/^resolver-v26\|unique\|/);
      expect(store.loadParsed().get('main/app.jsonnet')?.imports.map((item) => item.kind)).toEqual(['code', 'importstr']);
    } finally { store.close(); }
  });

  it('reaches a sink in the imported field through the direct call path', async () => {
    fs.writeFileSync(path.join(root, 'main', 'lib.libsonnet'), '{ helper(value): importstr "./payload.txt" }');
    const dbPath = path.join(root, '.arniko', 'graph.db');
    await buildIndex({ root, dbPath, full: true });
    const store = new GraphStore(dbPath);
    try {
      const imported = store.loadGraph(root);
      const result = new Tracer(imported).trace({ file: 'main/lib.libsonnet', line: 1, cwe: 'CWE-22' });
      expect(result).toMatchObject({ state: 'reachable', evidence: 'callgraph' });
      expect(result.path.map((step) => step.function)).toContain('helper');
      expect(result.path.some((step) => step.inferred)).toBe(false);
    } finally { store.close(); }
  });

  it('keeps an unplaced imported field call open without guessing another file', async () => {
    fs.writeFileSync(path.join(root, 'main', 'app.jsonnet'), 'local settings = import "./missing.libsonnet"; settings.missing(1)');
    const dbPath = path.join(root, '.arniko', 'graph.db');
    await buildIndex({ root, dbPath, full: true });
    const store = new GraphStore(dbPath);
    try {
      const missing = store.loadGraph(root);
      const unresolved = missing.unresolved?.find((site) => site.call.calleeText === 'settings.missing');
      expect(unresolved).toMatchObject({ candidates: [] });
      expect(missing.callEdges.filter((edge) => edge.callee.includes('helper'))).toEqual([]);
    } finally { store.close(); }
  });

  it('does not bind a bare name to a field of an unrelated local object', async () => {
    fs.writeFileSync(path.join(root, 'main', 'app.jsonnet'), 'local accidental = { helper(x): importstr "./payload.txt", result: helper(1) }; accidental');
    const dbPath = path.join(root, '.arniko', 'graph.db');
    await buildIndex({ root, dbPath, full: true });
    const store = new GraphStore(dbPath);
    try {
      const object = store.loadGraph(root);
      const helper = [...object.fns.values()].find((fn) => fn.file === 'main/app.jsonnet' && fn.name === 'helper');
      expect(helper).toBeDefined();
      expect(object.callEdges.some((edge) => edge.callee === helper?.id)).toBe(false);
      expect(object.unresolved?.map((site) => site.call.calleeText)).toContain('helper');
      expect(new Tracer(object).trace({ file: 'main/app.jsonnet', line: 1, cwe: 'CWE-22' }).state).not.toBe('reachable');
    } finally { store.close(); }
  });

  it('does not bind through a parameter or an out-of-scope lexical name', async () => {
    fs.writeFileSync(path.join(root, 'main', 'app.jsonnet'), 'local helper(x) = importstr "./payload.txt"; local run(helper) = helper(1); local other = helper; [run(helper), other(1)]');
    const dbPath = path.join(root, '.arniko', 'graph.db');
    await buildIndex({ root, dbPath, full: true });
    const store = new GraphStore(dbPath);
    try {
      const shadowed = store.loadGraph(root);
      const helper = [...shadowed.fns.values()].find((fn) => fn.file === 'main/app.jsonnet' && fn.name === 'helper');
      expect(helper).toBeDefined();
      expect(shadowed.callEdges.some((edge) => edge.callee === helper?.id)).toBe(false);
      for (const name of ['helper', 'other']) {
        expect(shadowed.unresolved?.some((site) => site.call.calleeText === name)).toBe(true);
      }
    } finally { store.close(); }
  });

  it('keeps same-named import aliases and their target files in lexical scope', async () => {
    fs.writeFileSync(path.join(root, 'main', 'a.libsonnet'), '{ helper(x): importstr "./payload.txt" }');
    fs.writeFileSync(path.join(root, 'main', 'b.libsonnet'), '{ helper(x): 0 }');
    fs.writeFileSync(path.join(root, 'main', 'app.jsonnet'), 'local first() = local settings = import "./a.libsonnet"; settings.helper(1); local second() = local settings = import "./b.libsonnet"; settings.helper(1); [first(), second()]');
    const dbPath = path.join(root, '.arniko', 'graph.db');
    await buildIndex({ root, dbPath, full: true });
    const store = new GraphStore(dbPath);
    try {
      const scoped = store.loadGraph(root);
      const callers = [...scoped.fns.values()].filter((fn) => fn.file === 'main/app.jsonnet' && ['first', 'second'].includes(fn.name));
      const a = [...scoped.fns.values()].find((fn) => fn.file === 'main/a.libsonnet' && fn.name === 'helper');
      const b = [...scoped.fns.values()].find((fn) => fn.file === 'main/b.libsonnet' && fn.name === 'helper');
      for (const caller of callers) {
        const target = caller.name === 'first' ? a : b;
        expect(scoped.callEdges.some((edge) => edge.caller === caller.id && edge.callee === target?.id), caller.name).toBe(true);
      }
      expect(scoped.callEdges.some((edge) => edge.caller === callers.find((fn) => fn.name === 'second')?.id && edge.callee === a?.id)).toBe(false);
    } finally { store.close(); }
  });

  it('does not invent nested imported-field access', async () => {
    fs.writeFileSync(path.join(root, 'main', 'app.jsonnet'), 'local settings = import "./lib.libsonnet"; settings.nested.helper(1)');
    const dbPath = path.join(root, '.arniko', 'graph.db');
    await buildIndex({ root, dbPath, full: true });
    const store = new GraphStore(dbPath);
    try {
      const nested = store.loadGraph(root);
      const helper = [...nested.fns.values()].find((fn) => fn.file === 'main/lib.libsonnet' && fn.name === 'helper');
      expect(nested.callEdges.some((edge) => edge.callee === helper?.id)).toBe(false);
      expect(nested.unresolved?.some((site) => site.call.calleeText === 'settings.nested.helper')).toBe(true);
    } finally { store.close(); }
  });

  it('keeps a unique nested object method out of a direct imported-field call', async () => {
    fs.writeFileSync(path.join(root, 'main', 'app.jsonnet'), 'local api = import "./other.libsonnet"; api.helper()');
    fs.writeFileSync(path.join(root, 'main', 'other.libsonnet'), '{ nested: { helper(): importstr "./payload.txt" } }');
    await buildIndex({ root, dbPath: path.join(root, '.arniko', 'graph.db'), full: true });
    const store = new GraphStore(path.join(root, '.arniko', 'graph.db'));
    try {
      const nested = store.loadGraph(root);
      const helper = [...nested.fns.values()].find((fn) => fn.file === 'main/other.libsonnet' && fn.name === 'helper');
      expect(helper).toBeDefined();
      expect(helper?.jsonnetField).toBe(false);
      expect(nested.unresolved?.some((site) => site.call.calleeText === 'api.helper')).toBe(true);
      expect(nested.callEdges.some((edge) => edge.callee === helper?.id)).toBe(false);
    } finally { store.close(); }
  });

  it('keeps imported object-local helpers open without an absence claim', async () => {
    fs.writeFileSync(path.join(root, 'main', 'app.jsonnet'), 'local api = import "./other.libsonnet"; api.hidden()');
    fs.writeFileSync(path.join(root, 'main', 'other.libsonnet'), '{ local hidden() = importstr "./payload.txt", visible: 2 }');
    await buildIndex({ root, dbPath: path.join(root, '.arniko', 'graph.db'), full: true });
    const store = new GraphStore(path.join(root, '.arniko', 'graph.db'));
    try {
      const hidden = store.loadGraph(root);
      const local = [...hidden.fns.values()].find((fn) => fn.file === 'main/other.libsonnet' && fn.name === 'hidden');
      expect(local).toBeDefined();
      expect(hidden.callEdges.some((edge) => edge.callee === local?.id)).toBe(false);
      expect(hidden.unresolved?.some((site) => site.call.calleeText === 'api.hidden' && site.call.file === 'main/app.jsonnet')).toBe(true);
      expect(new Tracer(hidden).trace({ file: 'main/other.libsonnet', line: 1, cwe: 'CWE-22' }).state).not.toBe('unreachable');
    } finally { store.close(); }
  });

  it('does not let an object-local import authorize a call outside the object', async () => {
    fs.writeFileSync(path.join(root, 'main', 'app.jsonnet'), 'local result = { local settings = import "./lib.libsonnet", value: 0 }; settings.helper(1)');
    const dbPath = path.join(root, '.arniko', 'graph.db');
    await buildIndex({ root, dbPath, full: true });
    const store = new GraphStore(dbPath);
    try {
      const escaped = store.loadGraph(root);
      const helper = [...escaped.fns.values()].find((fn) => fn.file === 'main/lib.libsonnet' && fn.name === 'helper');
      expect(helper).toBeDefined();
      expect(escaped.callEdges.some((edge) => edge.callee === helper?.id)).toBe(false);
    } finally { store.close(); }
  });

  it('keeps a same-file ambiguous bare call unresolved without a cross-file heuristic', async () => {
    fs.writeFileSync(path.join(root, 'main', 'app.jsonnet'), 'local helper(x) = x; local helper(y) = y; helper(1)');
    const dbPath = path.join(root, '.arniko', 'graph.db');
    await buildIndex({ root, dbPath, full: true });
    const store = new GraphStore(dbPath);
    try {
      const ambiguous = store.loadGraph(root);
      const localHelpers = [...ambiguous.fns.values()].filter((fn) => fn.file === 'main/app.jsonnet' && fn.name === 'helper');
      expect(localHelpers).toHaveLength(2);
      expect(ambiguous.unresolved).toContainEqual(expect.objectContaining({ call: expect.objectContaining({ calleeText: 'helper' }) }));
      expect(ambiguous.callEdges.some((edge) => localHelpers.some((fn) => fn.id === edge.callee))).toBe(false);
    } finally { store.close(); }
  });
});
