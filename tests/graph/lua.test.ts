/**
 * Lua in the code graph.
 *
 * The claim this file checks is the one the gap register asks for: a Lua
 * repository is parsed by a native grammar and extractor rather than filed
 * under `language_not_modelled`, and the Lua-specific bindings either work or
 * are reported as unknown — never guessed.
 *
 * Pinned here: a table function (`function M.run`) and a method
 * (`function M:run`) are distinct qualified names; `arg` is the command line
 * and `io.read` is stdin; `os.execute`, `loadstring` and `io.open` are sinks,
 * with `io.open` a write when its mode says so; `H["run"]` is the call
 * `H.run`, a computed key `H[k]` stays an open call site, and
 * `local M = require("a")` binds `M.run` to `a.lua`'s `function M.run`.
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildIndex, walkRepository } from '../../src/graph/indexer.js';
import { Tracer } from '../../src/graph/trace.js';
import { parseLuaFile } from '../../src/graph/parse/lua.js';
import type { Graph } from '../../src/graph/types.js';
import { GraphStore, sqliteAvailable } from '../../src/graph/store.js';

const HAS_SQLITE = sqliteAvailable();
const FIXTURE = path.join(__dirname, '..', 'fixtures', 'graph', 'lua-scripts');
const MODULES = path.join(__dirname, '..', 'fixtures', 'graph', 'lua-modules');
const read = (name: string): string => fs.readFileSync(path.join(FIXTURE, name), 'utf8');
const readModule = (name: string): string => fs.readFileSync(path.join(MODULES, name), 'utf8');
const CLI = read('cli.lua');
const IO = read('io.lua');
const LITERAL = read('literal.lua');
const BROKEN = read('broken.lua');
const WEB = read('web.lua');
const BRACKET = read('bracket.lua');
const COMPUTED = read('computed.lua');
const MAIN = readModule('main.lua');
const MODULE_A = readModule('a.lua');
const ALIAS = readModule('alias.lua');

function copyTree(from: string, to: string): void {
  for (const entry of fs.readdirSync(from, { withFileTypes: true })) {
    const source = path.join(from, entry.name);
    const target = path.join(to, entry.name);
    if (entry.isDirectory()) {
      fs.mkdirSync(target, { recursive: true });
      copyTree(source, target);
    } else {
      fs.copyFileSync(source, target);
    }
  }
}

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
  try {
    graph = store.loadGraph(root);
  } finally {
    store.close();
  }
  tracer = new Tracer(graph);
}

async function indexFrom(dir: string): Promise<void> {
  copyTree(dir, root);
  await index();
}

beforeEach(() => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-lua-'));
  copyTree(FIXTURE, root);
});

afterEach(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

describe('the Lua extractor', () => {
  it('reads a table function and a method with `self` as its first parameter', async () => {
    const parsed = await parseLuaFile('web.lua', WEB);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.lang).toBe('lua');
    const handle = parsed.functions.find((fn) => fn.qname === 'M.handle');
    expect(handle?.name).toBe('handle');
    expect(handle?.params.map((param) => param.name)).toEqual(['req']);
    const save = parsed.functions.find((fn) => fn.qname === 'M:save');
    expect(save?.kind).toBe('method');
    expect(save?.params.map((param) => param.name)).toEqual(['self', 'path']);
    expect(parsed.console[0]?.handlerId).toBe('web.lua:__module:1');
  });

  it('records `os.execute`, `loadstring` and `io.open` as sinks with the value each was handed', async () => {
    const parsed = await parseLuaFile('web.lua', WEB);
    const execute = parsed.sinks.find((sink) => sink.text === 'os.execute');
    expect(execute?.kind).toBe('command_exec');
    expect(execute?.line).toBe(lineIn(WEB, 'os.execute("ls " .. q)'));
    expect(execute?.dynamic).toBe(true);
    expect(execute?.args.refs).toEqual(['web.lua:M.handle:3::q']);
    expect(execute?.args.built).toBe(true);
    const load = parsed.sinks.find((sink) => sink.text === 'loadstring');
    expect(load?.kind).toBe('code_injection');
    const open = parsed.sinks.find((sink) => sink.text === 'io.open');
    expect(open?.kind).toBe('fs_write');
    expect(open?.args.refs).toEqual(['web.lua:M:save:10::path']);
  });

  it('records `io.read` as a stdin source and assigns its result to the variable it names', async () => {
    const parsed = await parseLuaFile('io.lua', IO);
    const readCall = parsed.calls.find((call) => call.calleeText === 'io.read');
    expect(readCall?.source).toBe(true);
    expect(parsed.sources.some((entry) => entry.root === 'io.read' && entry.kind === 'stdin')).toBe(true);
    expect(parsed.assigns.find((assign) => assign.target === 'line')?.value.calls).toEqual([readCall?.id]);
  });

  it('reports a syntax error instead of an empty parse', async () => {
    const parsed = await parseLuaFile('broken.lua', BROKEN);
    expect(parsed.parseError).toBeDefined();
  });

  it('reads `H["run"]` as the call `H.run` and keeps `H[k]` open', async () => {
    const bracket = await parseLuaFile('bracket.lua', BRACKET);
    const literal = bracket.calls.find((call) => call.calleeText === 'H.run');
    expect(literal?.root).toBe('H');
    expect(literal?.prop).toBe('run');
    expect(literal?.dynamic).toBeUndefined();
    const computed = await parseLuaFile('computed.lua', COMPUTED);
    const dynamic = computed.calls.find((call) => call.calleeText === 'H[k]');
    expect(dynamic?.dynamic).toBe(true);
  });

  it('records `local M = require("a")` as the module import `M`', async () => {
    const parsed = await parseLuaFile('main.lua', MAIN);
    expect(parsed.imports).toEqual([
      { source: 'a', names: [{ imported: 'default', local: 'M' }], namespace: 'M', line: 1 },
    ]);
  });
});

describe('the walk counts Lua files as modelled', () => {
  it('files a `.lua` file under nothing that says unanalysed', () => {
    const walk = walkRepository(FIXTURE);
    expect(walk.modelled.map((file) => file.path).sort()).toEqual([
      'bracket.lua', 'broken.lua', 'cli.lua', 'computed.lua', 'io.lua', 'literal.lua', 'web.lua',
    ]);
    expect(walk.unanalysed.filter((entry) => entry.reason === 'language_not_modelled')).toEqual([]);
  });
});

describe.skipIf(!HAS_SQLITE)('Lua in the graph', () => {
  it('proves `arg[1]` reaching `os.execute` through `M.run`', async () => {
    await index();
    const result = tracer.trace({ file: 'cli.lua', line: lineIn(CLI, 'os.execute(cmd)'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.evidence).toBe('taint');
    expect(result.sink?.kind).toBe('command_exec');
    expect(new Set(result.path.map((hop) => hop.function)).size).toBeGreaterThan(1);
  });

  it('proves stdin from `io.read` reaching `os.execute`', async () => {
    await index();
    const result = tracer.trace({ file: 'io.lua', line: lineIn(IO, 'os.execute(line)'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.evidence).toBe('taint');
  });

  it('reports a literal `os.execute` as reachable, never exploitable', async () => {
    await index();
    const result = tracer.trace({ file: 'literal.lua', line: lineIn(LITERAL, 'os.execute("ls")'), cwe: 'CWE-78' });
    expect(result.state).toBe('reachable');
    expect(result.evidence).toBe('callgraph');
  });

  it('proves `arg[1]` reaching `os.execute` through the quoted table key `H["run"]`', async () => {
    await index();
    const result = tracer.trace({ file: 'bracket.lua', line: lineIn(BRACKET, 'os.execute(cmd)'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.evidence).toBe('taint');
  });

  it('never reports a computed-key call `H[k](arg[1])` as unreachable', async () => {
    await index();
    const result = tracer.trace({ file: 'computed.lua', line: lineIn(COMPUTED, 'os.execute(cmd)'), cwe: 'CWE-78' });
    expect(result.state).toBe('not_analysed');
    expect(result.reason).toMatch(/^unknown: .*H\[k\]/);
  });
});

describe.skipIf(!HAS_SQLITE)('Lua modules in the graph', () => {
  it('binds `local M = require("a"); M.run(arg[1])` to `a.lua` and proves the taint path', async () => {
    await indexFrom(MODULES);
    const result = tracer.trace({ file: 'a.lua', line: lineIn(MODULE_A, 'os.execute(cmd)'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.evidence).toBe('taint');
    expect(new Set(result.path.map((hop) => hop.function)).size).toBeGreaterThan(1);
  });

  it('keeps an aliased table call `A["H"]["run"](arg[1])` open, never unreachable', async () => {
    await indexFrom(MODULES);
    const result = tracer.trace({ file: 'alias.lua', line: lineIn(ALIAS, 'os.execute(cmd)'), cwe: 'CWE-78' });
    expect(result.state).toBe('not_analysed');
    expect(result.reason).toMatch(/^unknown: .*A\.H\.run/);
  });
});
