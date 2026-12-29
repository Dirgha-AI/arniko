/**
 * Cairo in the code graph.
 *
 * The claim this file checks is that a Cairo contract is parsed by a native
 * extractor rather than filed under `language_not_modelled`: a `#[starknet::contract]`
 * module holds functions, an `#[external(v0)]` function is an entry whose
 * arguments are caller-chosen, `library_call_syscall` is a code-injection sink,
 * `use` paths are imports, `let` is an assignment, and a syntax error is
 * reported instead of an empty parse.
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildIndex, walkRepository } from '../../../src/graph/indexer.js';
import { Tracer } from '../../../src/graph/trace.js';
import { parseCairoFile } from '../../../src/graph/parse/cairo.js';
import { LANG_EXTENSIONS, langOf } from '../../../src/graph/languages.js';
import type { Graph } from '../../../src/graph/types.js';
import { GraphStore, sqliteAvailable } from '../../../src/graph/store.js';

const HAS_SQLITE = sqliteAvailable();
const FIXTURE = path.join(__dirname, '..', '..', 'fixtures', 'graph', 'cairo', 'contract.cairo');
const APP = fs.readFileSync(FIXTURE, 'utf8');
const BROKEN = 'mod Runner {\n  fn run(ref self: ContractState) {\n    library_call_syscall(\n';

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
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-cairo-'));
  fs.writeFileSync(path.join(root, 'contract.cairo'), APP);
});
afterEach(() => { fs.rmSync(root, { recursive: true, force: true }); });

describe('the Cairo extractor', () => {
  it('reads a contract module, its functions, their parameters and decorators', () => {
    const parsed = parseCairoFile('contract.cairo', APP);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.lang).toBe('cairo');
    expect(parsed.imports.map((entry) => `${entry.source}|${entry.names.map((n) => n.local).join(',')}`)).toEqual([
      'starknet|ContractAddress',
      'starknet::syscalls|library_call_syscall',
    ]);
    expect(parsed.functions.map((fn) => fn.qname)).toEqual(['__module', 'Runner.run', 'Runner.safe', 'Runner.helper']);
    const run = parsed.functions.find((fn) => fn.qname === 'Runner.run');
    expect(run?.kind).toBe('method');
    expect(run?.className).toBe('Runner');
    expect(run?.params.map((param) => param.name)).toEqual(['cmd', 'class_hash']);
    expect(run?.params.map((param) => param.type)).toEqual(['felt252', 'felt252']);
    expect(run?.decorators).toEqual(['external(v0)']);
    expect(parsed.functions.find((fn) => fn.qname === 'Runner.helper')?.decorators).toEqual([]);
  });

  it('records `let` and the calls with the symbols in their arguments', () => {
    const parsed = parseCairoFile('contract.cairo', APP);
    const runId = `contract.cairo:Runner.run:${lineIn(APP, 'fn run(ref self')}`;
    const selector = parsed.assigns.find((entry) => entry.target === 'selector');
    expect(selector?.func).toBe(runId);
    expect(selector?.value.refs).toEqual([]);
    const call = parsed.calls.find((entry) => entry.calleeText === 'library_call_syscall' && entry.line === lineIn(APP, 'library_call_syscall(class_hash'));
    expect(call?.caller).toBe(runId);
    expect(call?.root).toBe('library_call_syscall');
    expect(call?.prop).toBeNull();
    expect(call?.args[0]?.refs).toEqual([`${runId}::class_hash`]);
    expect(call?.args[1]?.refs).toEqual([`${runId}::selector`]);
    const arrayCall = parsed.calls.find((entry) => entry.calleeText === 'array!');
    expect(arrayCall?.args[0]?.refs).toEqual([`${runId}::cmd`]);
    const helperId = `contract.cairo:Runner.helper:${lineIn(APP, 'fn helper(')}`;
    expect(parsed.assigns.find((entry) => entry.target === 'y')?.value.refs).toEqual([`${helperId}::x`]);
  });

  it('records `library_call_syscall` as a code-injection sink, literal or not', () => {
    const parsed = parseCairoFile('contract.cairo', APP);
    const sinks = parsed.sinks.filter((sink) => sink.text === 'library_call_syscall');
    expect(sinks).toHaveLength(2);
    const dynamic = sinks.find((sink) => sink.dynamic);
    expect(dynamic?.kind).toBe('code_injection');
    expect(dynamic?.cwe).toBe('CWE-95');
    expect(dynamic?.args.refs).toEqual([
      `contract.cairo:Runner.run:${lineIn(APP, 'fn run(ref self')}::class_hash`,
      `contract.cairo:Runner.run:${lineIn(APP, 'fn run(ref self')}::selector`,
    ]);
    expect(sinks.find((sink) => !sink.dynamic)?.args.refs).toEqual([]);
  });

  it('visits a call on a `let` RHS once and keeps a `pub fn` decorator', () => {
    const parsed = parseCairoFile('pub.cairo', '#[external(v0)]\npub fn run(cmd: felt252) {\n  let x = library_call_syscall(cmd, 1);\n}\n');
    expect(parsed.functions.find((fn) => fn.qname === 'run')?.decorators).toEqual(['external(v0)']);
    expect(parsed.calls.filter((entry) => entry.calleeText === 'library_call_syscall')).toHaveLength(1);
    expect(parsed.sinks.filter((sink) => sink.text === 'library_call_syscall')).toHaveLength(1);
  });

  it('reports a syntax error instead of an empty parse', () => {
    expect(parseCairoFile('broken.cairo', BROKEN).parseError).toBeDefined();
  });
});

describe('the language registry and the walk', () => {
  it('maps `.cairo` to Cairo', () => {
    expect(langOf('src/contract.cairo')).toBe('cairo');
    expect(LANG_EXTENSIONS.cairo).toEqual(['.cairo']);
  });

  it('files a `.cairo` file under nothing that says unanalysed', () => {
    const walk = walkRepository(root);
    expect(walk.modelled.map((file) => file.path)).toContain('contract.cairo');
    expect(walk.unanalysed.filter((entry) => entry.reason === 'language_not_modelled')).toEqual([]);
  });
});

describe.skipIf(!HAS_SQLITE)('Cairo in the graph', () => {
  it('proves an external function argument reaching `library_call_syscall`', async () => {
    await index();
    const result = tracer.trace({ file: 'contract.cairo', line: lineIn(APP, 'library_call_syscall(class_hash'), cwe: 'CWE-95' });
    expect(result.state).toBe('exploitable');
    expect(result.evidence).toBe('taint');
    expect(result.sink?.kind).toBe('code_injection');
  });

  it('reports a literal `library_call_syscall` as reachable, never exploitable', async () => {
    await index();
    const result = tracer.trace({ file: 'contract.cairo', line: lineIn(APP, 'library_call_syscall(0x1'), cwe: 'CWE-95' });
    expect(result.state).toBe('reachable');
    expect(result.evidence).toBe('callgraph');
  });
});
