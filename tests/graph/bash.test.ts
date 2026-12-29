/**
 * Bash in the code graph.
 *
 * The claim this file checks is the one the gap register asks for: a shell
 * script is parsed by a native grammar and extractor rather than filed under
 * `language_not_modelled`, and the Bash-specific bindings either work or are
 * reported as unknown — never guessed.
 *
 * Pinned here: a script's body is the entry and its positional parameters are
 * the command line; a function's parameters are positional; `read` is stdin; a
 * pipeline runs every stage (`curl … | sh`); and a command word that is an
 * expansion is a dynamic call.
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildIndex, walkRepository } from '../../src/graph/indexer.js';
import { Tracer } from '../../src/graph/trace.js';
import { reachabilityFromTrace } from '../../src/graph/provider.js';
import { parseBashFile } from '../../src/graph/parse/bash.js';
import type { Graph } from '../../src/graph/types.js';
import { GraphStore, sqliteAvailable } from '../../src/graph/store.js';

const HAS_SQLITE = sqliteAvailable();
const FIXTURE = path.join(__dirname, '..', 'fixtures', 'graph', 'bash-scripts');
const read = (name: string): string => fs.readFileSync(path.join(FIXTURE, name), 'utf8');
const DEPLOY = read('deploy.sh');
const READ_LOOP = read('read-loop.sh');
const PIPE = read('pipe.sh');
const LITERAL = read('literal.sh');
const DYNAMIC = read('dynamic.sh');
const BROKEN = read('broken.sh');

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
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-sh-'));
  copyTree(FIXTURE, root);
});

afterEach(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

describe('the Bash extractor', () => {
  it('reads a script body as the entry and a function with positional parameters', async () => {
    const parsed = await parseBashFile('deploy.sh', DEPLOY);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.lang).toBe('sh');
    expect(parsed.functions.map((fn) => fn.name).sort()).toEqual(['__module', 'run_remote']);
    const runRemote = parsed.functions.find((fn) => fn.name === 'run_remote');
    expect(runRemote?.params.map((param) => param.name)).toEqual([
      '$1', '$2', '$3', '$4', '$5', '$6', '$7', '$8', '$9', '$@', '$*',
    ]);
    expect(parsed.console).toHaveLength(1);
    expect(parsed.console[0]?.kind).toBe('argv');
    expect(parsed.console[0]?.handlerId).toBe('deploy.sh:__module:1');
  });

  it('records `source` and `eval` as code-injection sinks and binds assignments to `$1`', async () => {
    const parsed = await parseBashFile('deploy.sh', DEPLOY);
    const sinks = parsed.sinks.filter((sink) => sink.kind === 'code_injection');
    expect(sinks).toHaveLength(2);
    const sourced = sinks.find((sink) => sink.text === 'source');
    expect(sourced?.line).toBe(lineIn(DEPLOY, 'source ./lib.sh'));
    expect(sourced?.dynamic).toBe(false);
    const evaluated = sinks.find((sink) => sink.text === 'eval');
    expect(evaluated?.line).toBe(lineIn(DEPLOY, 'eval "ssh $host"'));
    expect(evaluated?.dynamic).toBe(true);
    expect(evaluated?.args.refs).toEqual(['deploy.sh:run_remote:8::host']);
    expect(parsed.assigns.find((assign) => assign.target === 'TARGET')?.value.refs).toEqual(['deploy.sh:__module:1::$1']);
    expect(parsed.assigns.find((assign) => assign.target === 'host')?.value.refs).toEqual(['deploy.sh:run_remote:8::$1']);
  });

  it('records `read` as a stdin source and assigns its result to the variable it names', async () => {
    const parsed = await parseBashFile('read-loop.sh', READ_LOOP);
    const readCall = parsed.calls.find((call) => call.calleeText === 'read');
    expect(readCall?.source).toBe(true);
    expect(parsed.sources.some((entry) => entry.root === 'read' && entry.kind === 'stdin')).toBe(true);
    expect(parsed.assigns.find((assign) => assign.target === 'line')?.value.calls).toEqual([readCall?.id]);
  });

  it('records both stages of `curl … | sh` and the piped shell as a command sink', async () => {
    const parsed = await parseBashFile('pipe.sh', PIPE);
    const line = lineIn(PIPE, 'curl -s "$URL" | sh');
    const curl = parsed.sinks.find((sink) => sink.text === 'curl');
    expect(curl?.kind).toBe('outbound_http');
    expect(curl?.line).toBe(line);
    const shell = parsed.sinks.find((sink) => sink.text === 'sh <pipeline>');
    expect(shell?.kind).toBe('command_exec');
    expect(shell?.line).toBe(line);
    expect(shell?.args.refs).toEqual(['pipe.sh:__module:1::URL']);
  });

  it('refines `sh -c` and `psql -c` to the argument after the flag', async () => {
    const parsed = await parseBashFile('inline.sh', 'sh -c "$CMD" "$OTHER"\npsql -c "$SQL" db\n');
    const shell = parsed.sinks.find((sink) => sink.text === 'sh');
    expect(shell?.kind).toBe('command_exec');
    expect(shell?.args.refs).toEqual(['inline.sh:__module:1::CMD']);
    const sql = parsed.sinks.find((sink) => sink.text === 'psql');
    expect(sql?.kind).toBe('sql_injection');
    expect(sql?.args.refs).toEqual(['inline.sh:__module:1::SQL']);
  });

  it('records a command word that is an expansion as a dynamic call and a syntax error as a parse error', async () => {
    const dynamic = await parseBashFile('dynamic.sh', DYNAMIC);
    const call = dynamic.calls.find((entry) => entry.calleeText === '$CMD');
    expect(call?.dynamic).toBe(true);
    expect(call?.args[0]?.refs).toEqual([]);
    const broken = await parseBashFile('broken.sh', BROKEN);
    expect(broken.parseError).toBeDefined();
  });
});

describe('the walk counts Bash files as modelled', () => {
  it('files `.sh` and `.bash` under nothing that says unanalysed, and names `.zsh` as unmodelled', () => {
    const walk = walkRepository(FIXTURE);
    expect(walk.modelled.map((file) => file.path).sort()).toEqual([
      'broken.sh', 'deploy.sh', 'dynamic.sh', 'lib.sh', 'literal.sh', 'pipe.sh', 'read-loop.sh',
    ]);
    expect(walk.unanalysed.filter((entry) => entry.reason === 'language_not_modelled').map((entry) => entry.path)).toEqual([
      'notes.zsh',
    ]);
  });
});

describe.skipIf(!HAS_SQLITE)('Bash in the graph', () => {
  it('proves a positional parameter reaching `eval` through a function call', async () => {
    await index();
    const result = tracer.trace({ file: 'deploy.sh', line: lineIn(DEPLOY, 'eval "ssh $host"'), cwe: 'CWE-95' });
    expect(result.state).toBe('exploitable');
    expect(result.evidence).toBe('taint');
    expect(result.sink?.kind).toBe('code_injection');
    expect(new Set(result.path.map((hop) => hop.function)).size).toBeGreaterThan(1);
    const mapped = reachabilityFromTrace(result, 'analysis-1');
    expect(mapped.status).toBe('analysed');
    if (mapped.status === 'analysed') {
      expect(mapped.reachable).toBe(true);
      expect(mapped.sinkConfirmed).toBe(true);
    }
  });

  it('proves stdin from `read` reaching `eval`', async () => {
    await index();
    const result = tracer.trace({ file: 'read-loop.sh', line: lineIn(READ_LOOP, 'eval "$line"'), cwe: 'CWE-95' });
    expect(result.state).toBe('exploitable');
    expect(result.evidence).toBe('taint');
  });

  it('proves a URL reaching the piped shell and the outbound request', async () => {
    await index();
    const line = lineIn(PIPE, 'curl -s "$URL" | sh');
    const shell = tracer.trace({ file: 'pipe.sh', line, cwe: 'CWE-78' });
    expect(shell.state).toBe('exploitable');
    expect(shell.sink?.kind).toBe('command_exec');
    const request = tracer.trace({ file: 'pipe.sh', line, cwe: 'CWE-918' });
    expect(request.state).toBe('exploitable');
    expect(request.sink?.kind).toBe('outbound_http');
  });

  it('reports a literal `eval` as reachable, never exploitable', async () => {
    await index();
    const result = tracer.trace({ file: 'literal.sh', line: lineIn(LITERAL, 'eval "echo hello"'), cwe: 'CWE-95' });
    expect(result.state).toBe('reachable');
    expect(result.evidence).toBe('callgraph');
  });

  it('refuses to call a sink in a file with a parse error unreachable', async () => {
    await index();
    const result = tracer.trace({ file: 'broken.sh', line: lineIn(BROKEN, 'eval "$1"'), cwe: 'CWE-95' });
    expect(result.state).toBe('not_analysed');
    expect(result.reason).toContain('parse error');
  });
});
