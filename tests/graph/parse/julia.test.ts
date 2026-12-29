/**
 * Julia in the code graph.
 *
 * The claim this file checks is that a Julia repository is parsed by a native
 * grammar and extractor rather than filed under `language_not_modelled`, and
 * that the Julia-specific bindings either work or are reported as unknown.
 * Pinned here: `function f(x) ... end` and `f(x) = expr` declare a function; a
 * module qualifies its functions; `read(`ls $cmd`)` and `run(cmd)` are command
 * sinks; `open(path, "w")` writes and `open(path)` reads; `eval` executes code;
 * `readline()` is stdin; and a broken file reports a parse error.
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildIndex, walkRepository } from '../../../src/graph/indexer.js';
import { Tracer } from '../../../src/graph/trace.js';
import { parseJuliaFile } from '../../../src/graph/parse/julia.js';
import type { Graph } from '../../../src/graph/types.js';
import { GraphStore, sqliteAvailable } from '../../../src/graph/store.js';

const HAS_SQLITE = sqliteAvailable();

const WEB = `module Web
export run_job
function run_job(cmd::String, n=1; kw=2)
    out = read(\`ls $cmd\`)
    if n > 0
        for i in 1:n
            println(i)
        end
    end
    return out
end
run_short(x) = run(x)
struct Job
    cmd::String
end
function save(path, data)
    open(path, "w") do io
        write(io, data)
    end
end
function load(path)
    open(path) do io
        read(io, String)
    end
end
function dynamic_eval(expr)
    eval(expr)
end
function query(conn, q)
    DBInterface.execute(conn, q)
end
end
`;
const SCRIPT = `cmd = ARGS[1]
Web.run_job(cmd)
`;
const STDIN = `line = readline()
run(line)
`;
const LITERAL = `run("ls -la")
`;
const BROKEN = `function broken(cmd)
    run(cmd)
end
function oops(
`;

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
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-jl-'));
  fs.writeFileSync(path.join(root, 'web.jl'), WEB);
  fs.writeFileSync(path.join(root, 'script.jl'), SCRIPT);
  fs.writeFileSync(path.join(root, 'stdin.jl'), STDIN);
  fs.writeFileSync(path.join(root, 'literal.jl'), LITERAL);
  fs.writeFileSync(path.join(root, 'broken.jl'), BROKEN);
});

afterEach(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

describe('the Julia extractor', () => {
  it('reads long and short functions, parameters and a module-qualified name', async () => {
    const parsed = await parseJuliaFile('web.jl', WEB);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.lang).toBe('jl');
    const runJob = parsed.functions.find((fn) => fn.qname === 'Web.run_job');
    expect(runJob?.name).toBe('run_job');
    expect(runJob?.kind).toBe('function');
    expect(runJob?.exported).toBe(true);
    expect(runJob?.params.map((param) => param.name)).toEqual(['cmd', 'n', 'kw']);
    expect(runJob?.params[0]?.type).toBe('String');
    expect(parsed.functions.find((fn) => fn.qname === 'Web.run_short')?.params.map((param) => param.name)).toEqual(['x']);
    expect(parsed.classes.map((decl) => decl.name)).toEqual(['Job']);
    expect(parsed.console[0]?.handlerId).toBe('web.jl:__module:1');
  });

  it('records the command, file, code and SQL sinks with the value each was handed', async () => {
    const parsed = await parseJuliaFile('web.jl', WEB);
    const runLine = lineIn(WEB, 'function run_job(');
    const read = parsed.sinks.find((sink) => sink.text === 'read');
    expect(read?.kind).toBe('command_exec');
    expect(read?.cwe).toBe('CWE-78');
    expect(read?.dynamic).toBe(true);
    expect(read?.args.refs).toEqual([`web.jl:Web.run_job:${runLine}::cmd`]);
    expect(read?.args.built).toBe(true);
    const short = parsed.sinks.find((sink) => sink.text === 'run');
    expect(short?.kind).toBe('command_exec');
    expect(short?.args.refs).toEqual([`web.jl:Web.run_short:${lineIn(WEB, 'run_short(x)')}::x`]);
    const write = parsed.sinks.find((sink) => sink.kind === 'fs_write');
    expect(write?.text).toBe('open');
    expect(write?.args.refs).toEqual([`web.jl:Web.save:${lineIn(WEB, 'function save(')}::path`]);
    expect(parsed.sinks.find((sink) => sink.kind === 'fs_read')?.args.refs).toEqual([
      `web.jl:Web.load:${lineIn(WEB, 'function load(')}::path`,
    ]);
    const evalSink = parsed.sinks.find((sink) => sink.text === 'eval');
    expect(evalSink?.kind).toBe('code_injection');
    expect(evalSink?.args.refs).toEqual([`web.jl:Web.dynamic_eval:${lineIn(WEB, 'function dynamic_eval(')}::expr`]);
    const sql = parsed.sinks.find((sink) => sink.text === 'DBInterface.execute');
    expect(sql?.kind).toBe('sql_injection');
    expect(sql?.args.refs).toEqual([
      `web.jl:Web.query:${lineIn(WEB, 'function query(')}::conn`,
      `web.jl:Web.query:${lineIn(WEB, 'function query(')}::q`,
    ]);
  });

  it('records `readline()` as a stdin source and assigns its result to the variable it names', async () => {
    const parsed = await parseJuliaFile('stdin.jl', STDIN);
    const call = parsed.calls.find((entry) => entry.calleeText === 'readline');
    expect(call?.source).toBe(true);
    expect(parsed.sources.some((entry) => entry.root === 'readline' && entry.kind === 'stdin')).toBe(true);
    expect(parsed.assigns.find((assign) => assign.target === 'line')?.value.calls).toEqual([call?.id]);
  });

  it('reports a syntax error instead of an empty parse', async () => {
    const parsed = await parseJuliaFile('broken.jl', BROKEN);
    expect(parsed.parseError).toBeDefined();
  });
});

describe('the walk counts Julia files as modelled', () => {
  it('files a `.jl` file under nothing that says unanalysed', () => {
    const walk = walkRepository(root);
    expect(walk.modelled.map((file) => file.path).sort()).toEqual([
      'broken.jl', 'literal.jl', 'script.jl', 'stdin.jl', 'web.jl',
    ]);
    expect(walk.unanalysed.filter((entry) => entry.reason === 'language_not_modelled')).toEqual([]);
  });
});

describe.skipIf(!HAS_SQLITE)('Julia in the graph', () => {
  it('proves `ARGS[1]` reaching the command sink through a module-qualified call', async () => {
    await index();
    const result = tracer.trace({ file: 'web.jl', line: lineIn(WEB, 'out = read(`ls $cmd`)'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.evidence).toBe('taint');
    expect(result.sink?.kind).toBe('command_exec');
    expect(new Set(result.path.map((hop) => hop.function)).size).toBeGreaterThan(1);
  });

  it('proves stdin from `readline()` reaching `run`', async () => {
    await index();
    const result = tracer.trace({ file: 'stdin.jl', line: lineIn(STDIN, 'run(line)'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.evidence).toBe('taint');
  });

  it('reports a literal command as reachable, never exploitable', async () => {
    await index();
    const result = tracer.trace({ file: 'literal.jl', line: lineIn(LITERAL, 'run("ls -la")'), cwe: 'CWE-78' });
    expect(result.state).toBe('reachable');
    expect(result.evidence).toBe('callgraph');
  });

  it('refuses to call a sink in a file with a parse error unreachable', async () => {
    await index();
    const result = tracer.trace({ file: 'broken.jl', line: 2, cwe: 'CWE-78' });
    expect(result.state).toBe('not_analysed');
    expect(result.reason).toContain('parse error');
  });
});
