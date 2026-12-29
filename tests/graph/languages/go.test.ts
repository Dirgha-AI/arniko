/**
 * Go language boundary (SEM-LANG-008).
 *
 * The claim this file checks is the declared Go boundary: the identity maps
 * `.go` to the Go grammar and extractor, the maturity record names what the
 * corpus proves and what it does not claim, and the corpus holds function and
 * method spans, a router registration and `func main` as entries, a call bound
 * to a sibling file of the same package, an `os.Args` path, a request path to
 * SQL, an uncalled function reported unreachable, a tree with no entry point
 * answered unknown and a parse failure.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { buildIndex, walkRepository } from '../../../src/graph/indexer.js';
import { identityForFile, languageIdentity } from '../../../src/graph/language-identity.js';
import { languageReport, languageStatus } from '../../../src/graph/language-maturity.js';
import { parseGoFile } from '../../../src/graph/parse/go.js';
import { GraphStore, sqliteAvailable } from '../../../src/graph/store.js';
import { Tracer } from '../../../src/graph/trace.js';
import type { Graph } from '../../../src/graph/types.js';

const HAS_SQLITE = sqliteAvailable();
const SERVICE = path.join(__dirname, '..', '..', 'fixtures', 'graph', 'go-service');
const dirs: string[] = [];

function workspace(files: Record<string, string> | string): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-go-'));
  dirs.push(root);
  if (typeof files === 'string') {
    fs.cpSync(files, root, { recursive: true });
    return root;
  }
  for (const [name, content] of Object.entries(files)) {
    const file = path.join(root, name);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, content);
  }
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

const NO_ENTRY = `package demo

import (
	"net/http"
	"os/exec"
)

func handler(w http.ResponseWriter, r *http.Request) {
	cmd := r.URL.Query().Get("c")
	fn := run
	fn(cmd)
}

func run(c string) {
	exec.Command("sh", "-c", c)
}
`;

describe('the Go identity and maturity declaration', () => {
  it('maps .go to the Go grammar and extractor', () => {
    const identity = languageIdentity('go');
    expect(identity?.id).toBe('go');
    expect(identity?.lang).toBe('go');
    expect(identity?.reader).toBe('extractor');
    expect(identity?.grammar).toBe('tree-sitter-go');
    expect(identity?.extensions).toEqual(['.go']);
    expect(languageIdentity('golang')?.id).toBe('go');
    expect(identityForFile('internal/handlers/run.go')?.id).toBe('go');
    expect(identityForFile('src/App.java')?.id).toBe('java');
  });

  it('declares the proven capabilities and the limits named in the boundary', () => {
    const status = languageStatus('go');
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
    expect(limits).toContain('sibling file');
    expect(limits).toContain('os.Args');
    expect(limits).toContain('unreachable');
    expect(limits).toContain('no `func main`');
    expect(status?.maturity?.conformance).toContain('tests/graph/languages/go.test.ts');
    expect(languageReport().languages.find((language) => language.id === 'go')?.maturity).toBe('declared');
  });
});

describe('the Go extractor corpus', () => {
  it('reads main, the router registrations and the handler spans', async () => {
    const root = workspace(SERVICE);
    const source = read(root, 'main.go');
    const parsed = await parseGoFile('main.go', source);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.pkg).toBe('main');
    expect(parsed.imports.map((entry) => entry.source)).toEqual(
      expect.arrayContaining(['net/http', 'os', 'example.com/orders/internal/handlers']),
    );
    const main = parsed.functions.find((fn) => fn.qname === 'main');
    expect(main?.kind).toBe('function');
    expect(main?.startLine).toBe(lineIn(source, 'func main()'));
    expect(main?.endLine).toBe(source.split('\n').indexOf('}') + 1);
    const handler = parsed.functions.find((fn) => fn.qname === 'handleReport');
    expect(handler?.startLine).toBe(lineIn(source, 'func handleReport'));
    expect(handler?.endLine).toBe(source.split('\n').length - 1);
    expect(parsed.routes.map((route) => `${route.verb} ${route.path}`).sort()).toEqual(['ANY /report', 'ANY /run']);
    expect(parsed.console.map((entry) => entry.handlerName)).toContain('main');
  });

  it('reads a receiver method, its struct class and the command and SQL sinks with exact spans', async () => {
    const root = workspace(SERVICE);
    const orders = read(root, 'internal/handlers/orders.go');
    const parsed = await parseGoFile('internal/handlers/orders.go', orders);
    const store = parsed.classes.find((decl) => decl.name === 'Store');
    expect(store?.startLine).toBe(lineIn(orders, 'type Store struct'));
    expect(store?.endLine).toBe(lineIn(orders, '}'));
    const lookup = parsed.functions.find((fn) => fn.qname === 'Store.lookup');
    expect(lookup?.kind).toBe('method');
    expect(lookup?.className).toBe('Store');
    expect(lookup?.receiver).toBe('s');
    expect(lookup?.startLine).toBe(lineIn(orders, 'func (s *Store) lookup'));
    expect(lookup?.endLine).toBe(orders.split('\n').length - 1);
    const sql = parsed.sinks.find((sink) => sink.kind === 'sql_injection');
    expect(sql?.text).toBe('s.db.Query');
    expect(sql?.line).toBe(lineIn(orders, 's.db.Query'));
    const run = read(root, 'internal/handlers/run.go');
    const runner = await parseGoFile('internal/handlers/run.go', run);
    const command = runner.sinks.find((sink) => sink.kind === 'command_exec');
    expect(command?.line).toBe(lineIn(run, 'exec.Command'));
    expect(command?.dynamic).toBe(true);
    expect(command?.args.refs.some((ref) => ref.endsWith('::command'))).toBe(true);
  });

  it('reports malformed Go as a parse error, never as an empty parse', async () => {
    const parsed = await parseGoFile('broken.go', 'package demo\n\nfunc run( {\n');
    expect(parsed.parseError).toBeDefined();
  });
});

describe.skipIf(!HAS_SQLITE)('Go in the graph', () => {
  it('counts .go files as modelled and proves a route through sibling files to a SQL sink', async () => {
    const root = workspace(SERVICE);
    const walk = walkRepository(root);
    expect(walk.modelled.map((file) => file.path).sort()).toEqual([
      'cmd/tool/main.go',
      'internal/handlers/orders.go',
      'internal/handlers/run.go',
      'internal/handlers/safe.go',
      'main.go',
    ]);
    expect(walk.unanalysed.map((entry) => entry.path)).toContain('internal/handlers/run_test.go');
    const { graph, tracer } = await index(root);
    expect(graph.stats.byLang['go']).toBe(5);
    expect(graph.stats.parseErrors).toBe(0);
    const orders = read(root, 'internal/handlers/orders.go');
    const sql = tracer.trace({ file: 'internal/handlers/orders.go', line: lineIn(orders, 's.db.Query'), cwe: 'CWE-89' });
    expect(sql.state).toBe('exploitable');
    expect(sql.evidence).toBe('taint');
    expect(sql.sink?.kind).toBe('sql_injection');
    expect(sql.entry?.detail).toBe('net/http ANY /report');
    expect(sql.path.map((hop) => `${hop.file}:${hop.function}`)).toEqual([
      'main.go:handleReport',
      'internal/handlers/orders.go:FindOrders',
      'internal/handlers/orders.go:query',
      'internal/handlers/orders.go:Store.lookup',
      'internal/handlers/orders.go:Store.lookup',
    ]);
  });

  it('proves an os.Args path into a shell and reports an uncalled function unreachable', async () => {
    const root = workspace(SERVICE);
    const { graph, tracer } = await index(root);
    const run = read(root, 'internal/handlers/run.go');
    const command = tracer.trace({ file: 'internal/handlers/run.go', line: lineIn(run, 'exec.Command'), cwe: 'CWE-78' });
    expect(command.state).toBe('exploitable');
    expect(command.entry?.kind).toBe('cli');
    expect(command.entry?.detail).toBe('go main');
    expect(command.path.map((hop) => `${hop.file}:${hop.function}`)).toEqual([
      'main.go:main',
      'internal/handlers/run.go:RunCommand',
      'internal/handlers/run.go:RunCommand',
    ]);
    const safe = read(root, 'internal/handlers/safe.go');
    const unused = tracer.trace({ file: 'internal/handlers/safe.go', line: lineIn(safe, 'md5.Sum'), cwe: 'CWE-327' });
    expect(unused.state).toBe('unreachable');
    expect(unused.reason).toContain('Version');
    expect(graph.entries.some((entry) => entry.kind === 'cli')).toBe(true);
  });

  it('answers not_analysed with an unknown reason when the tree has no entry point', async () => {
    const root = workspace({ 'dyn.go': NO_ENTRY });
    const { tracer } = await index(root);
    const result = tracer.trace({ file: 'dyn.go', line: lineIn(NO_ENTRY, 'exec.Command'), cwe: 'CWE-78' });
    expect(result.state).toBe('not_analysed');
    expect(result.reason.startsWith('unknown:')).toBe(true);
    expect(result.reason).toContain('no entry point');
  });
});
