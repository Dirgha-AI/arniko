/**
 * Rust language boundary (SEM-LANG-023).
 *
 * The claim this file checks is the declared Rust boundary: the identity maps
 * `.rs` to the Rust grammar and extractor, the maturity record names what the
 * corpus proves and what it does not claim, and the corpus holds function,
 * struct and impl-method spans, an Axum route, an Actix `crate::` call bound
 * across files, a `std::env::args` source, an `unsafe` sink, a dead function
 * reported unreachable, a tree with no entry point answered unknown and a
 * parse failure.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { buildIndex, walkRepository } from '../../../src/graph/indexer.js';
import { identityForFile, languageIdentity } from '../../../src/graph/language-identity.js';
import { languageReport, languageStatus } from '../../../src/graph/language-maturity.js';
import { parseRustFile } from '../../../src/graph/parse/rust.js';
import { GraphStore, sqliteAvailable } from '../../../src/graph/store.js';
import { Tracer } from '../../../src/graph/trace.js';
import type { Graph } from '../../../src/graph/types.js';

const HAS_SQLITE = sqliteAvailable();
const dirs: string[] = [];

function workspace(files: Record<string, string>): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-rs-'));
  dirs.push(root);
  for (const [name, content] of Object.entries(files)) {
    const file = path.join(root, name);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, content);
  }
  return root;
}

function lineIn(source: string, needle: string, occurrence = 1): number {
  const lines = source.split('\n');
  let seen = 0;
  for (let i = 0; i < lines.length; i += 1) {
    if (lines[i]!.includes(needle)) {
      seen += 1;
      if (seen === occurrence) return i + 1;
    }
  }
  return 0;
}

async function index(root: string): Promise<{ graph: Graph; tracer: Tracer }> {
  const dbPath = path.join(root, '.arniko', 'graph.db');
  fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  await buildIndex({ root, dbPath, full: true });
  const store = new GraphStore(dbPath);
  try {
    const graph = store.loadGraph(root);
    return { graph, tracer: new Tracer(graph) };
  } finally {
    store.close();
  }
}

afterEach(() => {
  while (dirs.length > 0) fs.rmSync(dirs.pop()!, { recursive: true, force: true });
});

const AXUM = `use axum::{routing::get, Router};
use std::process::Command;

async fn handler(cmd_query: String) -> String {
    let q = cmd_query;
    spawn(q)
}

fn spawn(cmd: String) {
    Command::new(cmd).status().unwrap();
}

fn dead(cmd: String) {
    Command::new(cmd).status().unwrap();
}

pub fn router() -> Router {
    Router::new().route("/run", get(handler))
}
`;

const IMPL = `pub struct Service;

impl Service {
    pub fn helper(&self, s: String) { let _ = s; }
    pub fn caller(&self, s: String) {
        self.helper(s);
        crate::util::run(s);
    }
}

fn main() { let _ = 0; }
`;

const UTIL = `pub fn run(cmd: String) {
    let _ = cmd;
}
`;

const ARGV = `use std::process::Command;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = &args[1];
    Command::new(cmd).status().unwrap();
}
`;

const SOLO = `use std::process::Command;

fn helper(cmd: String) {
    Command::new(cmd).status().unwrap();
}
`;

describe('the Rust identity and maturity declaration', () => {
  it('maps .rs to the Rust grammar and extractor', () => {
    const identity = languageIdentity('rust');
    expect(identity?.id).toBe('rust');
    expect(identity?.lang).toBe('rs');
    expect(identity?.reader).toBe('extractor');
    expect(identity?.grammar).toBe('tree-sitter-rust');
    expect(identity?.extensions).toEqual(['.rs']);
    expect(languageIdentity('rs')?.id).toBe('rust');
    expect(identityForFile('src/main.rs')?.id).toBe('rust');
    expect(identityForFile('src/app.py')?.id).toBe('python');
  });

  it('declares the proven capabilities and the limits named in the boundary', () => {
    const status = languageStatus('rust');
    expect(status?.maturity?.state).toBe('declared');
    expect(status?.maturity?.lifecycle).toBe('extractor');
    expect(status?.maturity?.capabilities).toEqual({
      parse: true,
      functions: true,
      classes: true,
      calls: true,
      imports: true,
      entries: true,
      sinks: true,
      sources: true,
      taint: true,
      crossFile: true,
    });
    const limits = status?.maturity?.limits.join(' ') ?? '';
    expect(limits).toContain('crate::');
    expect(limits).toContain('unreachable');
    expect(limits).toContain('no entry point');
    expect(limits).toContain('unsafe');
    expect(status?.maturity?.conformance).toContain('tests/graph/languages/rust.test.ts');
    expect(languageReport().languages.find((language) => language.id === 'rust')?.maturity).toBe('declared');
  });
});

describe('the Rust extractor corpus', () => {
  it('reads an Axum route, its handler and the command sinks with exact spans', async () => {
    const parsed = await parseRustFile('src/app.rs', AXUM);
    expect(parsed.parseError).toBeUndefined();
    const handler = parsed.functions.find((fn) => fn.qname === 'handler');
    expect(handler?.kind).toBe('function');
    expect(handler?.startLine).toBe(lineIn(AXUM, 'async fn handler'));
    expect(handler?.endLine).toBe(lineIn(AXUM, 'fn spawn') - 2);
    const spawn = parsed.functions.find((fn) => fn.qname === 'spawn');
    expect(spawn?.startLine).toBe(lineIn(AXUM, 'fn spawn'));
    expect(spawn?.endLine).toBe(lineIn(AXUM, 'fn dead') - 2);
    const router = parsed.functions.find((fn) => fn.qname === 'router');
    expect(router?.exported).toBe(true);
    expect(router?.startLine).toBe(lineIn(AXUM, 'pub fn router'));
    expect(router?.endLine).toBe(AXUM.split('\n').length - 1);
    expect(parsed.routes.map((route) => `${route.framework} ${route.verb} ${route.path}`)).toEqual(['axum ANY /run']);
    expect(parsed.routes[0]?.handlerName).toBe('handler');
    expect(parsed.routes[0]?.line).toBe(lineIn(AXUM, 'Router::new().route'));
    expect(parsed.imports.map((entry) => entry.source)).toEqual(['axum', 'std::process']);
    const command = parsed.sinks.filter((sink) => sink.kind === 'command_exec');
    expect(command.map((sink) => sink.line)).toEqual([
      lineIn(AXUM, 'Command::new(cmd)'),
      lineIn(AXUM, 'Command::new(cmd)', 2),
    ]);
  });

  it('reads a struct and its impl methods with exact spans', async () => {
    const parsed = await parseRustFile('src/main.rs', IMPL);
    expect(parsed.parseError).toBeUndefined();
    const service = parsed.classes.find((decl) => decl.name === 'Service');
    expect(service?.startLine).toBe(lineIn(IMPL, 'impl Service'));
    expect(service?.endLine).toBe(IMPL.split('\n').indexOf('}') + 1);
    const helper = parsed.functions.find((fn) => fn.qname === 'Service::helper');
    expect(helper?.kind).toBe('method');
    expect(helper?.className).toBe('Service');
    expect(helper?.startLine).toBe(lineIn(IMPL, 'pub fn helper'));
    expect(helper?.endLine).toBe(lineIn(IMPL, 'pub fn helper'));
    const caller = parsed.functions.find((fn) => fn.qname === 'Service::caller');
    expect(caller?.startLine).toBe(lineIn(IMPL, 'pub fn caller'));
    expect(caller?.endLine).toBe(lineIn(IMPL, 'fn main') - 3);
    expect(parsed.calls.map((call) => call.calleeText)).toEqual(
      expect.arrayContaining(['self.helper', 'crate::util::run']),
    );
  });

  it('reads a std::env::args source and reports malformed Rust as a parse error', async () => {
    const parsed = await parseRustFile('tool.rs', ARGV);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.sources.map((entry) => `${entry.kind}:${entry.root}`)).toContain('cli:std::env::args');
    expect(parsed.console.map((entry) => entry.kind)).toContain('argv');
    expect(parsed.sinks.filter((sink) => sink.kind === 'command_exec').map((sink) => sink.line)).toEqual([
      lineIn(ARGV, 'Command::new'),
    ]);
    const broken = await parseRustFile('bad.rs', 'fn broken( {\n    let x = 1;\n}\n');
    expect(broken.parseError).toBe('syntax errors present');
  });
});

describe.skipIf(!HAS_SQLITE)('Rust in the graph', () => {
  it('counts a .rs file as modelled and proves an Axum route to Command::new', async () => {
    const root = workspace({ 'src/app.rs': AXUM });
    const walk = walkRepository(root);
    expect(walk.modelled.map((file) => `${file.path}:${file.lang}`)).toEqual(['src/app.rs:rs']);
    const { graph, tracer } = await index(root);
    expect(graph.stats.byLang['rs']).toBe(1);
    const result = tracer.trace({ file: 'src/app.rs', line: lineIn(AXUM, 'Command::new(cmd)'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.evidence).toBe('taint');
    expect(result.sink?.kind).toBe('command_exec');
    expect(result.reason).toContain('axum ANY /run');
    expect(result.path.map((hop) => `${hop.file}:${hop.function}`)).toEqual([
      'src/app.rs:handler',
      'src/app.rs:spawn',
      'src/app.rs:spawn',
    ]);
  });

  it('reports a dead function unreachable and a tree with no entry point unknown', async () => {
    const root = workspace({ 'src/app.rs': AXUM });
    const { tracer } = await index(root);
    const dead = tracer.trace({ file: 'src/app.rs', line: lineIn(AXUM, 'Command::new(cmd)', 2), cwe: 'CWE-78' });
    expect(dead.state).toBe('unreachable');
    expect(dead.reason).toContain('dead');
    expect(dead.path).toEqual([]);
    const solo = await index(workspace({ 'solo.rs': SOLO }));
    expect(solo.graph.entries).toEqual([]);
    const unknown = solo.tracer.trace({ file: 'solo.rs', line: lineIn(SOLO, 'Command::new'), cwe: 'CWE-78' });
    expect(unknown.state).toBe('not_analysed');
    expect(unknown.reason.startsWith('unknown:')).toBe(true);
    expect(unknown.reason).toContain('no entry point');
  });

  it('proves a std::env::args path and binds a crate:: call across files', async () => {
    const argv = await index(workspace({ 'tool.rs': ARGV }));
    expect(argv.graph.entries.map((entry) => `${entry.file}:${entry.kind}:${entry.detail}`)).toEqual([
      'tool.rs:cli:rust main',
    ]);
    const result = argv.tracer.trace({ file: 'tool.rs', line: lineIn(ARGV, 'Command::new'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.reason).toContain('rust main');
    expect(result.path.map((hop) => `${hop.file}:${hop.function}`)).toEqual(['tool.rs:main', 'tool.rs:main']);
    const cross = await index(workspace({ 'src/main.rs': IMPL, 'src/util.rs': UTIL }));
    expect(cross.graph.stats.byLang['rs']).toBe(2);
    const caller = [...cross.graph.fns.values()].find((fn) => fn.qname === 'Service::caller');
    const edges = cross.graph.callEdgeByCaller.get(caller?.id ?? '') ?? [];
    expect(edges.map((edge) => cross.graph.fns.get(edge.callee)?.qname)).toEqual(
      expect.arrayContaining(['Service::helper', 'run']),
    );
  });
});
