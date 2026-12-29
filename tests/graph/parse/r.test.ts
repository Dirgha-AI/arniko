/**
 * R in the code graph.
 *
 * The claim this file checks is the one the gap register asks for: an R
 * repository is parsed by a native grammar and extractor rather than filed
 * under `language_not_modelled`, and the R-specific bindings either work or
 * are reported as unknown — never guessed.
 *
 * Pinned here: `run <- function(cmd)` defines `run`; `commandArgs` is the
 * command line; `system`, `eval`, `readRDS`, `file` and `download.file` are
 * sinks, with `file` a write when its `open` argument says so; `args[1]` is an
 * element of `args`; a literal handed to `lapply` is an anonymous callback, and
 * `get(name)(x)`, `do.call(name, ...)` and `fns[[1]](x)` stay dynamic.
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildIndex, walkRepository } from '../../../src/graph/indexer.js';
import { Tracer } from '../../../src/graph/trace.js';
import { parseRFile } from '../../../src/graph/parse/r.js';
import { langOf } from '../../../src/graph/languages.js';
import type { Graph } from '../../../src/graph/types.js';
import { GraphStore, sqliteAvailable } from '../../../src/graph/store.js';

const HAS_SQLITE = sqliteAvailable();
const FIXTURE = path.join(__dirname, '..', '..', 'fixtures', 'graph', 'r-scripts');
const read = (name: string): string => fs.readFileSync(path.join(FIXTURE, name), 'utf8');
const CLI = read('cli.R');
const WEB = read('web.R');
const CLOSURE = read('closure.R');
const DYNAMIC = read('dynamic.R');
const LITERAL = read('literal.R');
const BROKEN = read('broken.R');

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

beforeEach(() => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-r-'));
  copyTree(FIXTURE, root);
});

afterEach(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

describe('the R extractor', () => {
  it('reads `run <- function(cmd)` as a function with its parameter', async () => {
    const parsed = await parseRFile('web.R', WEB);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.lang).toBe('r');
    const run = parsed.functions.find((fn) => fn.qname === 'run');
    expect(run?.name).toBe('run');
    expect(run?.params.map((param) => param.name)).toEqual(['cmd']);
    expect(parsed.console[0]?.handlerId).toBe('web.R:__module:1');
  });

  it('records process, evaluation, deserialisation, file and SQL sinks', async () => {
    const parsed = await parseRFile('web.R', WEB);
    const system2 = parsed.sinks.find((sink) => sink.text === 'system2');
    expect(system2?.kind).toBe('command_exec');
    expect(system2?.line).toBe(lineIn(WEB, 'system2("sh"'));
    const evaluate = parsed.sinks.find((sink) => sink.text === 'eval');
    expect(evaluate?.kind).toBe('code_injection');
    expect(evaluate?.args.refs).toEqual(['web.R:run:1::cmd']);
    const read = parsed.sinks.find((sink) => sink.text === 'readRDS');
    expect(read?.kind).toBe('deserialization');
    expect(read?.args.refs).toEqual(['web.R:run:1::cmd']);
    const write = parsed.sinks.find((sink) => sink.text === 'writeLines');
    expect(write?.kind).toBe('fs_write');
    const download = parsed.sinks.find((sink) => sink.text === 'download.file');
    expect(download?.kind).toBe('outbound_http');
    const sql = parsed.sinks.find((sink) => sink.text === 'dbGetQuery');
    expect(sql?.kind).toBe('sql_injection');
    const namespaced = parsed.sinks.find((sink) => sink.text === 'base::system');
    expect(namespaced?.kind).toBe('command_exec');
  });

  it('reads `file` as a write or a read by its `open` argument', async () => {
    const parsed = await parseRFile('web.R', WEB);
    const out = parsed.sinks.find((sink) => sink.line === lineIn(WEB, 'file(cmd, open = "w")'));
    expect(out?.kind).toBe('fs_write');
    const input = parsed.sinks.find((sink) => sink.line === lineIn(WEB, 'file(cmd, open = "r")'));
    expect(input?.kind).toBe('fs_read');
  });

  it('records `return(cmd)` with the value it hands back', async () => {
    const parsed = await parseRFile('web.R', WEB);
    expect(parsed.returns).toHaveLength(1);
    expect(parsed.returns[0]?.value.refs).toEqual(['web.R:run:1::cmd']);
  });

  it('records `args[1]` as an element of `args` and `paste` as a built string', async () => {
    const parsed = await parseRFile('cli.R', CLI);
    const output = parsed.assigns.find((assign) => assign.target === 'cmd');
    expect(output?.value.refs).toEqual(['cli.R:main:1::input']);
    expect(output?.value.built).toBe(true);
    const system = parsed.sinks.find((sink) => sink.text === 'system');
    expect(system?.args.refs).toEqual(['cli.R:main:1::cmd']);
    expect(system?.dynamic).toBe(true);
    const call = parsed.calls.find((entry) => entry.calleeText === 'main');
    expect(call?.args[0]?.refs).toEqual(['cli.R:__module:1::args[...]']);
  });

  it('records `commandArgs` as stdin and the call it arrives through', async () => {
    const parsed = await parseRFile('cli.R', CLI);
    const call = parsed.calls.find((entry) => entry.calleeText === 'commandArgs');
    expect(call?.source).toBe(true);
    expect(parsed.sources).toEqual([{ func: 'cli.R:__module:1', kind: 'stdin', root: 'commandArgs', line: 6 }]);
    expect(parsed.assigns.find((assign) => assign.target === 'args')?.value.calls).toEqual([call?.id]);
  });

  it('records a literal handed to `lapply` as an anonymous callback', async () => {
    const parsed = await parseRFile('closure.R', CLOSURE);
    const closure = parsed.functions.find((fn) => fn.qname.startsWith('<anon@'));
    expect(closure?.params.map((param) => param.name)).toEqual(['item']);
    expect(parsed.callbacks).toEqual([{ caller: 'closure.R:__module:1', callee: closure?.id, line: 2 }]);
    expect(parsed.sinks.find((sink) => sink.text === 'system')?.func).toBe(closure?.id);
  });

  it('keeps `get(name)(x)`, `do.call` and `fns[[1]](x)` dynamic', async () => {
    const parsed = await parseRFile('dynamic.R', DYNAMIC);
    expect(parsed.calls.find((call) => call.calleeText.startsWith('get(name)'))?.dynamic).toBe(true);
    expect(parsed.calls.find((call) => call.calleeText === 'do.call')?.dynamic).toBe(true);
    expect(parsed.calls.find((call) => call.calleeText === 'fns[[1]]')?.dynamic).toBe(true);
  });

  it('reports a syntax error instead of an empty parse', async () => {
    const parsed = await parseRFile('broken.R', BROKEN);
    expect(parsed.parseError).toBeDefined();
  });
});

describe('the walk counts R files as modelled', () => {
  it('files `.r` and `.R` as R rather than as an unmodelled language', () => {
    const walk = walkRepository(FIXTURE);
    expect(walk.modelled.map((file) => file.path).sort()).toEqual([
      'broken.R', 'cli.R', 'closure.R', 'dynamic.R', 'literal.R', 'web.R',
    ]);
    expect(walk.unanalysed.filter((entry) => entry.reason === 'language_not_modelled')).toEqual([]);
    expect(langOf('analysis.R')).toBe('r');
    expect(langOf('script.r')).toBe('r');
  });
});

describe.skipIf(!HAS_SQLITE)('R in the graph', () => {
  it('proves `commandArgs` reaching `system` through `main`', async () => {
    await index();
    const result = tracer.trace({ file: 'cli.R', line: lineIn(CLI, 'system(cmd)'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.evidence).toBe('taint');
    expect(result.sink?.kind).toBe('command_exec');
    expect(new Set(result.path.map((hop) => hop.function)).size).toBeGreaterThan(1);
  });

  it('reaches a sink inside an anonymous `lapply` callback', async () => {
    await index();
    const result = tracer.trace({ file: 'closure.R', line: lineIn(CLOSURE, 'system(item)'), cwe: 'CWE-78' });
    expect(result.state).toBe('reachable');
    expect(result.evidence).toBe('callgraph');
  });

  it('reports a literal `system` as reachable, never exploitable', async () => {
    await index();
    const result = tracer.trace({ file: 'literal.R', line: lineIn(LITERAL, 'system("ls")'), cwe: 'CWE-78' });
    expect(result.state).toBe('reachable');
    expect(result.evidence).toBe('callgraph');
  });

  it('refuses to call a sink in a file with a parse error unreachable', async () => {
    await index();
    const result = tracer.trace({ file: 'broken.R', line: lineIn(BROKEN, 'system(x)'), cwe: 'CWE-78' });
    expect(result.state).toBe('not_analysed');
    expect(result.reason).toContain('parse error');
  });
});
