/**
 * OCaml in the code graph.
 *
 * The claim this file checks is that an OCaml repository is parsed by a native
 * grammar and extractor rather than filed under `language_not_modelled`, and
 * that the OCaml-specific bindings either work or are reported as unknown.
 * Pinned here: `let f x = ...` and `let f = fun x -> ...` declare a function; a
 * file's module name qualifies its functions; `Sys.command` and `Unix.system`
 * are command sinks, `open_out` writes, `open_in` reads, `|>` is a call and
 * `input_line` is stdin; and a broken file reports a parse error.
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildIndex, walkRepository } from '../../../src/graph/indexer.js';
import { Tracer } from '../../../src/graph/trace.js';
import { parseOcamlFile } from '../../../src/graph/parse/ocaml.js';
import type { Graph } from '../../../src/graph/types.js';
import { GraphStore, sqliteAvailable } from '../../../src/graph/store.js';

const HAS_SQLITE = sqliteAvailable();

const WEB = `let version = "1.0"

let run_job cmd n =
  let out = Sys.command cmd in
  if n > 0 then
    for i = 1 to n do
      print_int i
    done;
  out

let rec count x =
  match x with
  | 0 -> ()
  | _ -> count (x - 1)

let echo = fun z -> Unix.system z

let save path data =
  let f = open_out path in
  output_string f data;
  close_out f

let load path = open_in path

let pipe x = x |> Sys.command

let main () =
  let line = input_line stdin in
  ignore (run_job line 3)
`;
const MAIN = `let () =
  let cmd = Sys.argv.(1) in
  ignore (Web.run_job cmd 2)
`;
const LITERAL = `let () = ignore (Sys.command "ls")
`;
const BROKEN = `let run_job cmd =
  ignore (Sys.command cmd)
let oops =
`;
const STDIN_ONLY = `let echo_line () =
  let line = input_line stdin in
  ignore (Sys.command line)
`;
const RETURN_FLOW = `let identity x = x

let () =
  let cmd = identity Sys.argv.(1) in
  ignore (Sys.command cmd)
`;
const MARSHAL = `let decode payload = Marshal.from_bytes payload 0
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
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-ml-'));
  fs.writeFileSync(path.join(root, 'web.ml'), WEB);
  fs.writeFileSync(path.join(root, 'main.ml'), MAIN);
  fs.writeFileSync(path.join(root, 'literal.ml'), LITERAL);
  fs.writeFileSync(path.join(root, 'broken.ml'), BROKEN);
  fs.writeFileSync(path.join(root, 'stdin_only.ml'), STDIN_ONLY);
  fs.writeFileSync(path.join(root, 'return_flow.ml'), RETURN_FLOW);
  fs.writeFileSync(path.join(root, 'marshal.ml'), MARSHAL);
  fs.writeFileSync(path.join(root, 'web.mli'), 'val run_job : string -> int -> string\n');
});

afterEach(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

describe('the OCaml extractor', () => {
  it('reads `let` functions, a `fun` binding and module-qualified names', async () => {
    const parsed = await parseOcamlFile('web.ml', WEB);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.lang).toBe('ml');
    const runJob = parsed.functions.find((fn) => fn.qname === 'Web.run_job');
    expect(runJob?.name).toBe('run_job');
    expect(runJob?.kind).toBe('function');
    expect(runJob?.exported).toBe(true);
    expect(runJob?.params.map((param) => param.name)).toEqual(['cmd', 'n']);
    const echo = parsed.functions.find((fn) => fn.qname === 'Web.echo');
    expect(echo?.params.map((param) => param.name)).toEqual(['z']);
    expect(parsed.functions.find((fn) => fn.qname === 'Web.count')?.params.map((param) => param.name)).toEqual(['x']);
    expect(parsed.assigns.find((assign) => assign.target === 'version')?.value.refs).toEqual([]);
    expect(parsed.console[0]?.handlerId).toBe('web.ml:__module:1');
  });

  it('records the command, file and pipe sinks with the value each was handed', async () => {
    const parsed = await parseOcamlFile('web.ml', WEB);
    const runLine = lineIn(WEB, 'let run_job cmd n =');
    const command = parsed.sinks.find((sink) => sink.text === 'Sys.command');
    expect(command?.kind).toBe('command_exec');
    expect(command?.cwe).toBe('CWE-78');
    expect(command?.args.refs).toEqual([`web.ml:Web.run_job:${runLine}::cmd`]);
    expect(command?.dynamic).toBe(true);
    const system = parsed.sinks.find((sink) => sink.text === 'Unix.system');
    expect(system?.kind).toBe('command_exec');
    expect(system?.args.refs).toEqual([`web.ml:Web.echo:${lineIn(WEB, 'let echo =')}::z`]);
    const write = parsed.sinks.find((sink) => sink.kind === 'fs_write');
    expect(write?.text).toBe('open_out');
    expect(write?.args.refs).toEqual([`web.ml:Web.save:${lineIn(WEB, 'let save path')}::path`]);
    const read = parsed.sinks.find((sink) => sink.kind === 'fs_read');
    expect(read?.text).toBe('open_in');
    expect(read?.args.refs).toEqual([`web.ml:Web.load:${lineIn(WEB, 'let load path')}::path`]);
    const pipe = parsed.sinks.find((sink) => sink.line === lineIn(WEB, 'let pipe x = x |> Sys.command'));
    expect(pipe?.kind).toBe('command_exec');
    expect(pipe?.args.refs).toEqual([`web.ml:Web.pipe:${lineIn(WEB, 'let pipe x =')}::x`]);
    expect(parsed.control.some((entry) => entry.kind === 'branch')).toBe(true);
    expect(parsed.control.some((entry) => entry.kind === 'loop')).toBe(true);
  });

  it('records `input_line stdin` as a stdin source and assigns its result to the variable it names', async () => {
    const parsed = await parseOcamlFile('web.ml', WEB);
    const call = parsed.calls.find((entry) => entry.calleeText === 'input_line');
    expect(call?.source).toBe(true);
    expect(parsed.sources.some((entry) => entry.root === 'input_line' && entry.kind === 'stdin')).toBe(true);
    expect(parsed.assigns.find((assign) => assign.target === 'line')?.value.calls).toEqual([call?.id]);
  });

  it('records `Marshal.from_bytes` as a deserialisation sink', async () => {
    const parsed = await parseOcamlFile('marshal.ml', MARSHAL);
    const sink = parsed.sinks.find((entry) => entry.text === 'Marshal.from_bytes');
    expect(sink?.kind).toBe('deserialization');
    expect(sink?.cwe).toBe('CWE-502');
    expect(sink?.args.refs).toEqual([`marshal.ml:Marshal.decode:${lineIn(MARSHAL, 'let decode')}::payload`]);
  });

  it('records the function body as a return value', async () => {
    const parsed = await parseOcamlFile('return_flow.ml', RETURN_FLOW);
    const identity = parsed.functions.find((fn) => fn.qname === 'Return_flow.identity');
    const ret = parsed.returns.find((entry) => entry.func === identity?.id);
    expect(ret?.value.refs).toEqual([`${identity?.id}::x`]);
  });

  it('reports a syntax error instead of an empty parse', async () => {
    const parsed = await parseOcamlFile('broken.ml', BROKEN);
    expect(parsed.parseError).toBeDefined();
  });
});

describe('the walk counts OCaml files as modelled', () => {
  it('files a `.ml` file under modelled and a `.mli` signature as unmodelled source', () => {
    const walk = walkRepository(root);
    expect(walk.modelled.map((file) => file.path).sort()).toEqual([
      'broken.ml', 'literal.ml', 'main.ml', 'marshal.ml', 'return_flow.ml', 'stdin_only.ml', 'web.ml',
    ]);
    expect(walk.unanalysed.filter((entry) => entry.reason === 'language_not_modelled').map((entry) => entry.path)).toEqual([
      'web.mli',
    ]);
  });
});

describe.skipIf(!HAS_SQLITE)('OCaml in the graph', () => {
  it('proves `Sys.argv.(1)` reaching the command sink through a module-qualified call in another file', async () => {
    await index();
    const result = tracer.trace({ file: 'web.ml', line: lineIn(WEB, 'let out = Sys.command cmd in'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.evidence).toBe('taint');
    expect(result.sink?.kind).toBe('command_exec');
    expect(new Set(result.path.map((hop) => hop.function)).size).toBeGreaterThan(1);
  });

  it('proves stdin from `input_line` reaching a sink in a file with no argv path', async () => {
    await index();
    const result = tracer.trace({ file: 'stdin_only.ml', line: lineIn(STDIN_ONLY, 'Sys.command line'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.evidence).toBe('taint');
    expect(result.sink?.kind).toBe('command_exec');
    expect(result.path.some((hop) => hop.function === 'Stdin_only.echo_line')).toBe(true);
  });

  it('proves `Sys.argv.(1)` reaching a sink through a function return value', async () => {
    await index();
    const result = tracer.trace({ file: 'return_flow.ml', line: lineIn(RETURN_FLOW, 'Sys.command cmd'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.evidence).toBe('taint');
    expect(result.path.some((hop) => hop.function === 'Return_flow.identity')).toBe(true);
  });

  it('reports a literal command as reachable, never exploitable', async () => {
    await index();
    const result = tracer.trace({ file: 'literal.ml', line: lineIn(LITERAL, 'Sys.command "ls"'), cwe: 'CWE-78' });
    expect(result.state).toBe('reachable');
    expect(result.evidence).toBe('callgraph');
  });

  it('refuses to call a sink in a file with a parse error unreachable', async () => {
    await index();
    const result = tracer.trace({ file: 'broken.ml', line: 2, cwe: 'CWE-78' });
    expect(result.state).toBe('not_analysed');
    expect(result.reason).toContain('parse error');
  });
});
