/**
 * Clojure in the code graph.
 *
 * Pinned here: a Clojure file is parsed by a native grammar and extractor
 * rather than filed under `language_not_modelled`; `defn` defines a function
 * and `-main` is the CLI entry; a `:require` alias expands to the namespace it
 * names, so `sh/sh` is the `clojure.java.shell/sh` sink; a `:refer`red helper
 * resolves across files; `let` binds a value from `*command-line-args*`; and a
 * call through a value keeps the absence claim open, never `unreachable`.
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildIndex, walkRepository } from '../../src/graph/indexer.js';
import { LANG_EXTENSIONS, langOf } from '../../src/graph/languages.js';
import { Tracer } from '../../src/graph/trace.js';
import { reachabilityFromTrace } from '../../src/graph/provider.js';
import { parseClojureFile } from '../../src/graph/parse/clojure.js';
import type { Graph } from '../../src/graph/types.js';
import { GraphStore, sqliteAvailable } from '../../src/graph/store.js';

const HAS_SQLITE = sqliteAvailable();
const FIXTURE = path.join(__dirname, '..', 'fixtures', 'graph', 'clojure');
const read = (name: string): string => fs.readFileSync(path.join(FIXTURE, name), 'utf8');
const MAIN = read('main.clj');
const LIB = read('lib.clj');
const LITERAL = `(ns demo.literal\n  (:require [clojure.java.shell :as sh]))\n\n(defn -main [& args]\n  (sh/sh "ls" "-la"))\n`;
const DYNAMIC = `(ns demo.dynamic\n  (:require [clojure.java.shell :as sh]))\n\n(defn run [cmd]\n  (sh/sh "bash" "-c" cmd))\n\n(defn -main [& args]\n  (let [handlers [run]]\n    ((first handlers) (first args))))\n`;
const BROKEN = `(ns demo.broken)\n\n(defn run [cmd]\n  (clojure.java.shell/sh "bash" "-c" cmd\n`;
const INLINE: Record<string, string> = { 'literal.clj': LITERAL, 'dynamic.clj': DYNAMIC, 'broken.clj': BROKEN };

const lineIn = (source: string, needle: string): number =>
  source.split('\n').findIndex((entry) => entry.includes(needle)) + 1;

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
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-clj-'));
  for (const [name, content] of Object.entries({ 'main.clj': MAIN, 'lib.clj': LIB, ...INLINE })) {
    fs.writeFileSync(path.join(root, name), content);
  }
});

afterEach(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

describe('the Clojure extractor', () => {
  it('reads defn, -main, the namespace and the requires the file declares', async () => {
    const parsed = await parseClojureFile('main.clj', MAIN);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.lang).toBe('clj');
    expect(parsed.pkg).toBe('demo.core');
    expect(parsed.functions.map((fn) => fn.name).sort()).toEqual(['-main', '__module', 'run']);
    const main = parsed.functions.find((fn) => fn.name === '-main');
    expect(main?.params.map((param) => param.name)).toEqual(['args']);
    expect(parsed.console.some((entry) => entry.kind === 'argv' && entry.handlerId === main?.id)).toBe(true);
    expect(parsed.imports.find((imp) => imp.source === 'clojure.java.shell')?.namespace).toBe('sh');
    expect(parsed.imports.find((imp) => imp.source === 'demo.lib')?.names).toEqual([{ imported: 'helper', local: 'helper' }]);
  });

  it('expands the alias for the sink and records the let binding as an assignment', async () => {
    const parsed = await parseClojureFile('main.clj', MAIN);
    const sink = parsed.sinks.find((entry) => entry.kind === 'command_exec');
    expect(sink?.text).toBe('sh/sh');
    expect(sink?.line).toBe(lineIn(MAIN, '(sh/sh "bash"'));
    expect(sink?.dynamic).toBe(true);
    expect(sink?.args.refs).toEqual(['main.clj:run:5::cmd']);
    const first = parsed.calls.find((call) => call.calleeText === 'first');
    expect(first?.args[0]?.refs).toEqual(['main.clj:-main:8::args']);
    const assign = parsed.assigns.find((entry) => entry.target === 'cmd');
    expect(assign?.line).toBe(lineIn(MAIN, '[cmd (first args)]'));
    expect(assign?.value.calls).toEqual([first?.id]);
    expect(parsed.calls.map((call) => call.calleeText)).toEqual(expect.arrayContaining(['sh/sh', 'first', 'run', 'helper']));
  });

  it('records a literal sink as not dynamic and a qualified shell call as a sink', async () => {
    const literal = await parseClojureFile('literal.clj', LITERAL);
    const sink = literal.sinks.find((entry) => entry.kind === 'command_exec');
    expect(sink?.dynamic).toBe(false);
    expect(sink?.args.refs).toEqual([]);
    const lib = await parseClojureFile('lib.clj', LIB);
    const qualified = lib.sinks.find((entry) => entry.kind === 'command_exec');
    expect(qualified?.text).toBe('clojure.java.shell/sh');
    expect(qualified?.args.refs).toEqual(['lib.clj:helper:3::value']);
  });

  it('records a call through a value as dynamic and a syntax error as a parse error', async () => {
    const dynamic = await parseClojureFile('dynamic.clj', DYNAMIC);
    expect(dynamic.calls.find((entry) => entry.dynamic === true)?.calleeText).toBe('(first handlers)');
    expect((await parseClojureFile('broken.clj', BROKEN)).parseError).toBeDefined();
  });
});

describe('Clojure is registered as a native language', () => {
  it('maps `.clj`, `.cljs` and `.cljc` and leaves `.edn` data unmapped', () => {
    expect(langOf('src/demo/core.clj')).toBe('clj');
    expect(langOf('src/demo/app.cljs')).toBe('clj');
    expect(langOf('src/demo/shared.cljc')).toBe('clj');
    expect(langOf('CORE.CLJ')).toBe('clj');
    expect(langOf('data.edn')).toBeNull();
    expect(LANG_EXTENSIONS.clj).toEqual(['.clj', '.cljs', '.cljc']);
  });

  it('files Clojure files under modelled rather than language_not_modelled', () => {
    const walk = walkRepository(FIXTURE);
    expect(walk.modelled.map((file) => file.path).sort()).toEqual(['lib.clj', 'main.clj']);
    expect(walk.unanalysed.filter((entry) => entry.reason === 'language_not_modelled')).toEqual([]);
  });
});

describe.skipIf(!HAS_SQLITE)('Clojure in the graph', () => {
  it('proves a command-line argument reaching the shell sink through a function call', async () => {
    await index();
    const result = tracer.trace({ file: 'main.clj', line: lineIn(MAIN, '(sh/sh "bash"'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.evidence).toBe('taint');
    expect(result.sink?.kind).toBe('command_exec');
    expect(new Set(result.path.map((hop) => hop.function)).size).toBeGreaterThan(1);
    const mapped = reachabilityFromTrace(result, 'analysis-1');
    expect(mapped.status).toBe('analysed');
    if (mapped.status === 'analysed') expect(mapped.sinkConfirmed).toBe(true);
  });

  it('proves a command-line argument reaching a :refer red helper in another namespace', async () => {
    await index();
    const result = tracer.trace({ file: 'lib.clj', line: lineIn(LIB, '(clojure.java.shell/sh "bash"'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.path.some((hop) => hop.function === 'helper')).toBe(true);
  });

  it('reports a literal shell call as reachable, never exploitable', async () => {
    await index();
    const result = tracer.trace({ file: 'literal.clj', line: lineIn(LITERAL, '(sh/sh "ls"'), cwe: 'CWE-78' });
    expect(result.state).toBe('reachable');
    expect(result.evidence).toBe('callgraph');
  });

  it('keeps a sink behind a call through a value not analysed, never unreachable', async () => {
    await index();
    const result = tracer.trace({ file: 'dynamic.clj', line: lineIn(DYNAMIC, '(sh/sh "bash"'), cwe: 'CWE-78' });
    expect(result.state).toBe('not_analysed');
    expect(result.reason).toContain('call site');
  });

  it('records a broken file as a parse failure in the graph', async () => {
    await index();
    expect(graph.stats.parseErrors).toBe(1);
    expect([...(graph.parseFailures ?? [])]).toContain('broken.clj');
    expect(graph.stats.byLang.clj).toBe(5);
  });
});
