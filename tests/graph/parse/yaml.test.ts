/**
 * YAML in the code graph.
 *
 * The claim this file checks is the one the gap register asks for: a YAML file
 * is parsed by a native grammar and extractor rather than left outside the
 * denominator, and what it reads is structure the file actually spells.
 *
 * Pinned here: a CI document's `run` text is a command sink with its `${{ … }}`
 * expressions and `$NAME` expansions as arguments; a literal `run` is not
 * dynamic; an `env` entry is the assignment a later `$NAME` reads; an anchor
 * (`&name`) assigns and an alias (`*name`, including the merge key) reads;
 * a syntax error is reported; and a lockfile stays out of the denominator.
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildIndex, walkRepository } from '../../../src/graph/indexer.js';
import { Tracer } from '../../../src/graph/trace.js';
import { parseYamlFile } from '../../../src/graph/parse/yaml.js';
import type { Graph } from '../../../src/graph/types.js';
import { GraphStore, sqliteAvailable } from '../../../src/graph/store.js';

const HAS_SQLITE = sqliteAvailable();
const FIXTURE = path.join(__dirname, '..', '..', 'fixtures', 'graph', 'yaml-configs');
const read = (name: string): string => fs.readFileSync(path.join(FIXTURE, name), 'utf8');
const COMMANDS = read('commands.yml');
const ANCHORS = read('anchors.yml');
const BROKEN = read('broken.yml');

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
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-yaml-'));
  copyTree(FIXTURE, root);
});

afterEach(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

describe('the YAML extractor', () => {
  it('reads the document as a module and, because it holds a command, as a script entry', async () => {
    const parsed = await parseYamlFile('commands.yml', COMMANDS);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.lang).toBe('yaml');
    expect(parsed.functions.map((fn) => fn.name)).toEqual(['__module']);
    expect(parsed.console).toHaveLength(1);
    expect(parsed.console[0]?.kind).toBe('script');
    expect(parsed.console[0]?.handlerId).toBe('commands.yml:__module:1');
  });

  it('records each `run` as a command sink with the expressions and variables it names', async () => {
    const parsed = await parseYamlFile('commands.yml', COMMANDS);
    const runs = parsed.sinks.filter((sink) => sink.text === 'run');
    expect(runs).toHaveLength(3);

    const target = runs.find((sink) => sink.line === lineIn(COMMANDS, 'run: eval "$TARGET"'));
    expect(target?.kind).toBe('command_exec');
    expect(target?.dynamic).toBe(true);
    expect(target?.args.refs).toEqual(['commands.yml:__module:1::TARGET']);
    expect(target?.args.built).toBeFalsy();

    const command = runs.find((sink) => sink.line === lineIn(COMMANDS, 'run: bash -c "$CMD"'));
    expect(command?.args.refs).toEqual(['commands.yml:__module:1::CMD']);

    const literal = runs.find((sink) => sink.line === lineIn(COMMANDS, 'run: echo hello'));
    expect(literal?.dynamic).toBe(false);
    expect(literal?.args.refs).toEqual([]);
  });

  it('records `script`, `before_script` and `after_script` as command sinks', async () => {
    const parsed = await parseYamlFile(
      'pipeline.yml',
      'before_script:\n  - echo before\nafter_script:\n  - echo after\nscript:\n  - echo run\n',
    );
    expect(parsed.sinks.map((sink) => sink.text).sort()).toEqual(['after_script', 'before_script', 'script']);
    expect(parsed.sinks.every((sink) => sink.kind === 'command_exec')).toBe(true);
    expect(parsed.sinks.every((sink) => sink.dynamic === false)).toBe(true);
  });

  it('records an `env` entry as the assignment a `$NAME` read resolves to, with its expression reference', async () => {
    const parsed = await parseYamlFile('commands.yml', COMMANDS);
    const target = parsed.assigns.find((assign) => assign.target === 'TARGET');
    expect(target?.value.refs).toEqual(['commands.yml:__module:1::inputs.target']);
    const command = parsed.assigns.find((assign) => assign.target === 'CMD');
    expect(command?.value.refs).toEqual(['commands.yml:__module:1::inputs.command']);
    const literal = parsed.assigns.find((assign) => assign.target === 'GREETING');
    expect(literal?.value.refs).toEqual([]);
    // An expression is a reference, not a call, and not a seeded process source.
    expect(parsed.calls).toEqual([]);
    expect(parsed.sources).toEqual([]);
  });

  it('reads an anchor as an assignment and an alias, including a merge key, as a read of it', async () => {
    const parsed = await parseYamlFile('anchors.yml', ANCHORS);

    const base = parsed.assigns.find((assign) => assign.target === 'base');
    expect(base?.line).toBe(lineIn(ANCHORS, 'defaults: &base'));
    expect(base?.value.refs).toEqual(['anchors.yml:__module:1::inputs.cmd']);

    const merge = parsed.assigns.find((assign) => assign.target === '<<');
    expect(merge?.value.refs).toEqual(['anchors.yml:__module:1::base']);

    const command = parsed.assigns.find((assign) => assign.target === 'cmd');
    expect(command?.value.refs).toEqual(['anchors.yml:__module:1::PAYLOAD']);

    const run = parsed.sinks.find((sink) => sink.text === 'run');
    expect(run?.line).toBe(lineIn(ANCHORS, 'run: *cmd'));
    expect(run?.args.refs).toEqual(['anchors.yml:__module:1::cmd']);
  });

  it('reports a syntax error instead of an empty parse', async () => {
    const parsed = await parseYamlFile('broken.yml', BROKEN);
    expect(parsed.parseError).toBeDefined();
  });
});

describe('the walk counts YAML files as modelled', () => {
  it('files `.yaml` and `.yml` as modelled and a lockfile as excluded', () => {
    const walk = walkRepository(FIXTURE);
    expect(walk.modelled.map((file) => file.path).sort()).toEqual([
      'anchors.yml', 'broken.yml', 'commands.yml',
    ]);
    expect(walk.unanalysed.filter((entry) => entry.reason === 'language_not_modelled')).toEqual([]);
    expect(walk.unanalysed.filter((entry) => entry.reason === 'excluded').map((entry) => entry.path)).toEqual([
      'deps.lock.yaml',
    ]);
  });
});

describe.skipIf(!HAS_SQLITE)('YAML in the graph', () => {
  it('reports a command reached from the document entry as reachable, never exploitable', async () => {
    await index();
    const result = tracer.trace({ file: 'commands.yml', line: lineIn(COMMANDS, 'run: eval "$TARGET"'), cwe: 'CWE-78' });
    expect(result.state).toBe('reachable');
    expect(result.evidence).toBe('callgraph');
    expect(result.sink?.kind).toBe('command_exec');
  });

  it('reports an aliased command as reachable through its anchor', async () => {
    await index();
    const result = tracer.trace({ file: 'anchors.yml', line: lineIn(ANCHORS, 'run: *cmd'), cwe: 'CWE-78' });
    expect(result.state).toBe('reachable');
    expect(result.evidence).toBe('callgraph');
  });
});
