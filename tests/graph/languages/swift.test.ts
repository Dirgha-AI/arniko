/**
 * Swift language boundary (SEM-LANG-026).
 *
 * The claim this file checks is the declared Swift boundary: the identity maps
 * `.swift` to the Swift grammar and extractor, the maturity record names what
 * the corpus proves and what it does not claim, and the corpus holds class and
 * method spans, Vapor routes, a call bound across files of the same module, a
 * command sink through a `Process`, a literal command that is not a sink, a
 * reachable constant and an unreachable function, a `main.swift` top-level
 * entry and a parse failure.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { buildIndex, walkRepository } from '../../../src/graph/indexer.js';
import { identityForFile, languageIdentity } from '../../../src/graph/language-identity.js';
import { languageReport, languageStatus } from '../../../src/graph/language-maturity.js';
import { parseSwiftFile } from '../../../src/graph/parse/swift.js';
import { GraphStore, sqliteAvailable } from '../../../src/graph/store.js';
import { Tracer } from '../../../src/graph/trace.js';
import type { Graph } from '../../../src/graph/types.js';

const HAS_SQLITE = sqliteAvailable();
const SERVICE = path.join(__dirname, '..', '..', 'fixtures', 'graph', 'swift-service');
const CLI = path.join(__dirname, '..', '..', 'fixtures', 'graph', 'swift-cli');
const dirs: string[] = [];

function workspace(from: string): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-swift-'));
  dirs.push(root);
  fs.cpSync(from, root, { recursive: true });
  return root;
}

function lineIn(source: string, needle: string): number {
  return source.split('\n').findIndex((line) => line.includes(needle)) + 1;
}

function read(root: string, rel: string): string {
  return fs.readFileSync(path.join(root, rel), 'utf8');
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

describe('the Swift identity and maturity declaration', () => {
  it('maps .swift to the Swift grammar and extractor', () => {
    const identity = languageIdentity('swift');
    expect(identity?.id).toBe('swift');
    expect(identity?.lang).toBe('swift');
    expect(identity?.reader).toBe('extractor');
    expect(identity?.grammar).toBe('tree-sitter-swift');
    expect(identity?.extensions).toEqual(['.swift']);
    expect(identityForFile('Sources/App/Controller.swift')?.id).toBe('swift');
    expect(identityForFile('src/App.kt')?.id).toBe('kotlin');
  });

  it('declares the proven capabilities and the limits named in the boundary', () => {
    const status = languageStatus('swift');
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
    expect(limits).toContain('unreachable');
    expect(limits).toContain('CommandLine.arguments');
    expect(limits).toContain('literal');
    expect(limits).toContain('extension');
    expect(status?.maturity?.conformance).toContain('tests/graph/languages/swift.test.ts');
    expect(languageReport().languages.find((language) => language.id === 'swift')?.maturity).toBe('declared');
  });
});

describe('the Swift extractor corpus', () => {
  it('reads a Vapor controller, its classes, methods, routes and SQL sinks with exact spans', async () => {
    const root = workspace(SERVICE);
    const source = read(root, 'Sources/App/Controller.swift');
    const parsed = await parseSwiftFile('Sources/App/Controller.swift', source);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.imports.map((entry) => entry.source)).toEqual(['Vapor']);
    const controller = parsed.classes.find((decl) => decl.name === 'ItemController');
    expect(controller?.startLine).toBe(lineIn(source, 'final class ItemController'));
    expect(controller?.endLine).toBe(lineIn(source, 'func lookup') - 4);
    expect(controller?.bases).toEqual(['RouteCollection']);
    const show = parsed.functions.find((fn) => fn.qname === 'ItemController.show');
    expect(show?.kind).toBe('method');
    expect(show?.className).toBe('ItemController');
    expect(show?.startLine).toBe(lineIn(source, 'func show(req: Request)'));
    expect(show?.endLine).toBe(lineIn(source, 'func search(req: Request)') - 2);
    expect(parsed.routes.map((route) => `${route.verb} ${route.path}`)).toEqual([
      'GET /items/:id',
      'GET /search',
      'GET /files',
      'POST /import',
      'POST /backup',
      'GET /listing',
      'GET /fixed',
      'GET /via-parameter',
    ]);
    expect(parsed.routes[0]?.framework).toBe('vapor');
    expect(parsed.routes[0]?.line).toBe(lineIn(source, 'routes.get("items"'));
    const sql = parsed.sinks.filter((sink) => sink.kind === 'sql_injection');
    expect(sql.map((sink) => sink.line)).toEqual([
      lineIn(source, 'SELECT * FROM items WHERE name LIKE'),
      lineIn(source, 'SELECT count(*) FROM " + req'),
      lineIn(source, 'SELECT count(*) FROM items'),
    ]);
  });

  it('reads a struct, its method and the file and archive sinks with exact spans', async () => {
    const root = workspace(SERVICE);
    const source = read(root, 'Sources/App/Store.swift');
    const parsed = await parseSwiftFile('Sources/App/Store.swift', source);
    expect(parsed.parseError).toBeUndefined();
    const store = parsed.classes.find((decl) => decl.name === 'ItemStore');
    expect(store?.startLine).toBe(lineIn(source, 'struct ItemStore'));
    expect(store?.endLine).toBe(lineIn(source, 'func readDocument') - 2);
    const load = parsed.functions.find((fn) => fn.qname === 'ItemStore.load');
    expect(load?.kind).toBe('method');
    expect(load?.className).toBe('ItemStore');
    expect(load?.startLine).toBe(lineIn(source, 'func load'));
    expect(load?.endLine).toBe(source.split('\n').indexOf('    }') + 1);
    expect(parsed.sinks.filter((sink) => sink.kind === 'fs_read').map((sink) => sink.line)).toEqual([
      lineIn(source, 'Data(contentsOf:'),
      lineIn(source, 'FileManager.default.contents'),
    ]);
    const archive = parsed.sinks.filter((sink) => sink.kind === 'deserialization');
    expect(archive.map((sink) => sink.line)).toEqual([lineIn(source, 'unarchiveObject')]);
  });

  it('records the command written to a Process and not the literal twin, and reports malformed Swift', async () => {
    const root = workspace(SERVICE);
    const source = read(root, 'Sources/App/Exec.swift');
    const parsed = await parseSwiftFile('Sources/App/Exec.swift', source);
    expect(parsed.functions.map((fn) => `${fn.qname}@${fn.startLine}-${fn.endLine}`)).toEqual(
      expect.arrayContaining(['runBackup@3-8', 'runFixedBackup@10-15']),
    );
    const command = parsed.sinks.filter((sink) => sink.kind === 'command_exec');
    expect(command.map((sink) => sink.line)).toEqual([lineIn(source, 'tar czf backup.tgz " + name')]);
    expect(command[0]?.cwe).toBe('CWE-78');
    expect(command[0]?.args.refs.some((ref) => ref.endsWith('::name'))).toBe(true);
    const broken = await parseSwiftFile('bad.swift', 'func broken( {\n    return 1\n}\n');
    expect(broken.parseError).toBe('syntax errors present');
  });
});

describe.skipIf(!HAS_SQLITE)('Swift in the graph', () => {
  it('counts .swift files as modelled and proves a Vapor route through another file to SQL and to a shell', async () => {
    const root = workspace(SERVICE);
    const walk = walkRepository(root);
    expect(walk.modelled.map((file) => file.lang)).toEqual(['swift', 'swift', 'swift', 'swift']);
    expect(walk.unanalysed).toEqual([]);
    const { graph, tracer } = await index(root);
    expect(graph.stats.byLang).toEqual({ swift: 4 });
    expect(graph.entries.map((entry) => entry.detail)).toEqual(
      expect.arrayContaining(['vapor GET /items/:id', 'vapor POST /backup', 'vapor GET /listing', 'vapor GET /via-parameter']),
    );
    const store = read(root, 'Sources/App/Store.swift');
    const sql = tracer.trace({ file: 'Sources/App/Store.swift', line: lineIn(store, 'SELECT * FROM items WHERE id = " + id'), cwe: 'CWE-89' });
    expect(sql.state).toBe('exploitable');
    expect(sql.evidence).toBe('taint');
    expect(sql.entry?.detail).toBe('vapor GET /items/:id');
    expect(new Set(sql.path.map((hop) => hop.file)).size).toBeGreaterThan(1);
    expect(sql.path.some((hop) => hop.inferred)).toBe(false);
    const exec = read(root, 'Sources/App/Exec.swift');
    const command = tracer.trace({ file: 'Sources/App/Exec.swift', line: lineIn(exec, 'tar czf backup.tgz " + name'), cwe: 'CWE-78' });
    expect(command.state).toBe('exploitable');
    expect(command.entry?.detail).toBe('vapor POST /backup');
    const literalLine = lineIn(exec, 'backup.tgz ./data');
    expect(graph.sinks.filter((sink) => sink.file === 'Sources/App/Exec.swift' && sink.line === literalLine)).toEqual([]);
  });

  it('reports a reachable constant and an unreachable function', async () => {
    const root = workspace(SERVICE);
    const { tracer } = await index(root);
    const controller = read(root, 'Sources/App/Controller.swift');
    const constant = tracer.trace({ file: 'Sources/App/Controller.swift', line: lineIn(controller, 'SELECT count(*) FROM " + req'), cwe: 'CWE-89' });
    expect(constant.state).toBe('reachable');
    expect(constant.evidence).toBe('callgraph');
    expect(constant.path.length).toBeGreaterThan(0);
    const unused = tracer.trace({ file: 'Sources/App/Controller.swift', line: lineIn(controller, 'SELECT count(*) FROM items'), cwe: 'CWE-89' });
    expect(unused.state).toBe('unreachable');
    expect(unused.reason).toContain('no entry point reaches');
  });

  it('reads main.swift top-level code as the entry and proves a CommandLine path into a shell', async () => {
    const root = workspace(CLI);
    const { graph, tracer } = await index(root);
    expect(graph.entries.map((entry) => entry.detail)).toEqual(['main.swift top-level code']);
    const main = read(root, 'Sources/tool/main.swift');
    const result = tracer.trace({ file: 'Sources/tool/main.swift', line: lineIn(main, '"tar czf backup.tgz " + target'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.entry?.detail).toBe('main.swift top-level code');
  });
});
