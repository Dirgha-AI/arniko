/**
 * PHP language boundary (SEM-LANG-019).
 *
 * The claim this file checks is the declared PHP boundary: the identity maps
 * `.php` to the PHP grammar and extractor, the maturity record names what the
 * corpus proves and what it does not claim, and the corpus holds routes,
 * superglobal sources, a namespace-bound call across files, a script body and
 * an argv start, a dynamic dispatch answered unknown and a parse failure.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { buildIndex, walkRepository } from '../../../src/graph/indexer.js';
import { identityForFile, languageIdentity } from '../../../src/graph/language-identity.js';
import { languageReport, languageStatus } from '../../../src/graph/language-maturity.js';
import { parsePhpFile } from '../../../src/graph/parse/php.js';
import { GraphStore, sqliteAvailable } from '../../../src/graph/store.js';
import { Tracer } from '../../../src/graph/trace.js';
import type { Graph } from '../../../src/graph/types.js';

const HAS_SQLITE = sqliteAvailable();
const SERVICE = path.join(__dirname, '..', '..', 'fixtures', 'graph', 'php-service');
const DYNAMIC = path.join(__dirname, '..', '..', 'fixtures', 'graph', 'php-dynamic');
const dirs: string[] = [];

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

function workspace(from: string): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-php-'));
  dirs.push(root);
  copyTree(from, root);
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

describe('the PHP identity and maturity declaration', () => {
  it('maps .php to the PHP grammar and extractor', () => {
    const identity = languageIdentity('php');
    expect(identity?.id).toBe('php');
    expect(identity?.lang).toBe('php');
    expect(identity?.reader).toBe('extractor');
    expect(identity?.grammar).toBe('tree-sitter-php');
    expect(identity?.extensions).toEqual(['.php']);
    expect(identityForFile('src/Http/OrdersController.php')?.id).toBe('php');
    expect(identityForFile('src/App.py')?.id).toBe('python');
  });

  it('declares the proven capabilities and the limits named in the boundary', () => {
    const status = languageStatus('php');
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
    expect(limits).toContain('superglobal');
    expect(limits).toContain('call_user_func');
    expect(limits).toContain('namespace');
    expect(limits).toContain('unreachable');
    expect(status?.maturity?.conformance).toContain('tests/graph/languages/php.test.ts');
    expect(languageReport().languages.find((language) => language.id === 'php')?.maturity).toBe('declared');
  });
});

describe('the PHP extractor corpus', () => {
  it('reads routes, namespaces and handler names from the router file', async () => {
    const parsed = await parsePhpFile('public/index.php', read(SERVICE, 'public/index.php'));
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.imports.map((entry) => entry.source)).toContain('App\\Http');
    expect(parsed.routes.map((route) => `${route.verb} ${route.path}`)).toEqual(['GET /orders/{id}', 'GET /run']);
    const handlers = parsed.routes.map((route) => route.handlerName);
    expect(handlers).toContain('OrdersController::index');
    expect(handlers).toContain('OrdersController@run');
  });

  it('reads superglobal sources, class methods and the shell sink with exact spans', async () => {
    const source = read(SERVICE, 'src/Http/OrdersController.php');
    const parsed = await parsePhpFile('src/Http/OrdersController.php', source);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.pkg).toBe('App\\Http');
    const controller = parsed.classes.find((decl) => decl.name === 'OrdersController');
    expect(controller?.startLine).toBe(lineIn(source, 'class OrdersController'));
    expect(controller?.endLine).toBe(source.split('\n').length - 1);
    const index = parsed.functions.find((fn) => fn.qname === 'OrdersController.index');
    expect(index?.kind).toBe('method');
    expect(index?.className).toBe('OrdersController');
    expect(index?.startLine).toBe(lineIn(source, 'public function index'));
    expect(index?.endLine).toBe(source.split('\n').indexOf('    }') + 1);
    expect(parsed.sources.map((entry) => entry.root)).toEqual(expect.arrayContaining(['$_GET', '$_REQUEST']));
    const command = parsed.sinks.filter((sink) => sink.kind === 'command_exec');
    expect(command).toHaveLength(1);
    expect(command[0]?.line).toBe(lineIn(source, 'shell_exec'));
  });

  it('reads a dynamic SQL sink, a script body start and an argv start', async () => {
    const runner = await parsePhpFile('src/Service/Runner.php', read(SERVICE, 'src/Service/Runner.php'));
    const sql = runner.sinks.filter((sink) => sink.kind === 'sql_injection');
    expect(sql).toHaveLength(1);
    expect(sql[0]?.text).toBe('$db->query');
    expect(sql[0]?.dynamic).toBe(true);
    const legacy = await parsePhpFile('public/legacy.php', read(SERVICE, 'public/legacy.php'));
    expect(legacy.console.map((entry) => entry.kind)).toEqual(['script']);
    expect(legacy.sources.find((entry) => entry.root === '$_GET')?.kind).toBe('http');
    const cli = await parsePhpFile('cli/report.php', read(SERVICE, 'cli/report.php'));
    expect(cli.console.map((entry) => entry.kind)).toEqual(['argv']);
    expect(cli.sources.find((entry) => entry.root === '$argv')?.kind).toBe('cli');
    expect(cli.sinks.filter((sink) => sink.kind === 'fs_read')).toHaveLength(1);
  });

  it('reports malformed PHP as a parse error, never as an empty parse', async () => {
    const parsed = await parsePhpFile('broken.php', '<?php\nclass Broken {\n  public function run( {\n');
    expect(parsed.parseError).toBe('syntax errors present');
  });
});

describe.skipIf(!HAS_SQLITE)('PHP in the graph', () => {
  it('counts .php files as modelled and proves a request value through a controller to SQL and to a shell', async () => {
    const root = workspace(SERVICE);
    const walk = walkRepository(root);
    expect(walk.modelled.map((file) => file.path).sort()).toEqual([
      'cli/report.php',
      'public/index.php',
      'public/legacy.php',
      'src/Http/OrdersController.php',
      'src/Service/Runner.php',
    ]);
    expect(walk.unanalysed.filter((entry) => entry.reason === 'language_not_modelled')).toEqual([]);
    const { graph, tracer } = await index(root);
    expect(graph.stats.byLang['php']).toBe(5);
    expect(graph.stats.parseErrors).toBe(0);
    const runner = read(root, 'src/Service/Runner.php');
    const sql = tracer.trace({ file: 'src/Service/Runner.php', line: lineIn(runner, 'db->query'), cwe: 'CWE-89' });
    expect(sql.state).toBe('exploitable');
    expect(sql.evidence).toBe('taint');
    expect(sql.sink?.kind).toBe('sql_injection');
    expect(new Set(sql.path.map((hop) => hop.file)).size).toBeGreaterThan(1);
    const command = tracer.trace({ file: 'src/Service/Runner.php', line: lineIn(runner, 'shell_exec($command)'), cwe: 'CWE-78' });
    expect(command.state).toBe('exploitable');
    expect(command.entry?.detail).toContain('GET /run');
  });

  it('proves a script body request and an argv value reach their sinks', async () => {
    const root = workspace(SERVICE);
    const { tracer } = await index(root);
    const legacy = read(root, 'public/legacy.php');
    const script = tracer.trace({ file: 'public/legacy.php', line: lineIn(legacy, 'system('), cwe: 'CWE-78' });
    expect(script.state).toBe('exploitable');
    expect(script.entry?.detail).toBe('php script body');
    const cli = read(root, 'cli/report.php');
    const argv = tracer.trace({ file: 'cli/report.php', line: lineIn(cli, 'file_get_contents'), cwe: 'CWE-22' });
    expect(argv.state).toBe('exploitable');
    expect(argv.entry?.kind).toBe('cli');
  });

  it('answers not_analysed with an unknown reason when a dispatch cannot be followed', async () => {
    const root = workspace(DYNAMIC);
    const { tracer } = await index(root);
    const worker = read(root, 'src/Worker.php');
    const result = tracer.trace({ file: 'src/Worker.php', line: lineIn(worker, 'shell_exec'), cwe: 'CWE-78' });
    expect(result.state).toBe('not_analysed');
    expect(result.reason.startsWith('unknown:')).toBe(true);
    expect(result.reason).toContain('call_user_func');
  });
});
