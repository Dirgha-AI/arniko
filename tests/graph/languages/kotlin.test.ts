/**
 * Kotlin language boundary (SEM-LANG-016).
 *
 * The claim this file checks is the declared Kotlin boundary: the identity maps
 * `.kt` and `.kts` to the Kotlin grammar and extractor, the maturity record
 * names what the corpus proves and what it does not claim, and the corpus holds
 * class and method spans, Spring routes, a same-package `object` call bound
 * across files, a `main` entry, a constant-argument sink reported reachable, an
 * uncalled method reported unreachable and a parse failure.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { buildIndex, walkRepository } from '../../../src/graph/indexer.js';
import { identityForFile, languageIdentity } from '../../../src/graph/language-identity.js';
import { languageReport, languageStatus } from '../../../src/graph/language-maturity.js';
import { parseKotlinFile } from '../../../src/graph/parse/kotlin.js';
import { GraphStore, sqliteAvailable } from '../../../src/graph/store.js';
import { Tracer } from '../../../src/graph/trace.js';
import type { Graph } from '../../../src/graph/types.js';

const HAS_SQLITE = sqliteAvailable();
const dirs: string[] = [];

function workspace(files: Record<string, string>): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-kt-'));
  dirs.push(root);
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

const CONTROLLER = `package demo

import org.springframework.web.bind.annotation.*
import java.sql.*

@RestController
class OrderController {
    private val stmt = DriverManager.getConnection("jdbc:x").createStatement()
    private var cached = ""

    @GetMapping("/orders")
    fun list(@RequestParam name: String): String {
        stmt.executeQuery("SELECT * FROM orders WHERE name = '$name'")
        return name
    }

    @PostMapping("/run")
    fun run(@RequestParam cmd: String) {
        Runtime.getRuntime().exec(cmd)
    }

    @RequestMapping("/safe")
    fun safe() {
        Runtime.getRuntime().exec("ls -la")
    }
}
`;

const MAIN_APP = `fun main(args: Array<String>) {
    Runtime.getRuntime().exec(args[0])
}
`;

const CRYPTO = `import java.security.MessageDigest
import java.util.Random

class Hash {
    fun weak(): String = MessageDigest.getInstance("MD5").toString()

    fun strong(): String = MessageDigest.getInstance("SHA-512").toString()

    fun roll(): Int = Random().nextInt(6)
}
`;

const UNUSED = `package demo

class Unused {
    fun probe(): Any = MessageDigest.getInstance("MD5")
}
`;

const CALLER = `package demo

import org.springframework.web.bind.annotation.*

@RestController
class Controller {
    @GetMapping("/go")
    fun go(@RequestParam cmd: String): String = Util.run(cmd)
}
`;

const UTIL = `package demo

object Util {
    fun run(cmd: String): String {
        Runtime.getRuntime().exec(cmd)
        return "ok"
    }
}
`;

describe('the Kotlin identity and maturity declaration', () => {
  it('maps .kt and .kts to the Kotlin grammar and extractor', () => {
    const identity = languageIdentity('kotlin');
    expect(identity?.id).toBe('kotlin');
    expect(identity?.lang).toBe('kt');
    expect(identity?.reader).toBe('extractor');
    expect(identity?.grammar).toBe('@tree-sitter-grammars/tree-sitter-kotlin');
    expect(identity?.extensions).toEqual(['.kt', '.kts']);
    expect(languageIdentity('kt')?.id).toBe('kotlin');
    expect(identityForFile('src/OrderController.kt')?.id).toBe('kotlin');
    expect(identityForFile('src/App.java')?.id).toBe('java');
  });

  it('declares the proven capabilities and the limits named in the boundary', () => {
    const status = languageStatus('kotlin');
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
    expect(limits).toContain('object');
    expect(limits).toContain('unreachable');
    expect(limits).toContain('constant-argument sink');
    expect(limits).toContain('interpolation');
    expect(status?.maturity?.conformance).toContain('tests/graph/languages/kotlin.test.ts');
    expect(languageReport().languages.find((language) => language.id === 'kotlin')?.maturity).toBe('declared');
  });
});

describe('the Kotlin extractor corpus', () => {
  it('reads a Spring controller as routes with class, method and sink spans', async () => {
    const parsed = await parseKotlinFile('src/OrderController.kt', CONTROLLER);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.pkg).toBe('demo');
    expect(parsed.imports.map((entry) => entry.source)).toEqual(['org.springframework.web.bind.annotation', 'java.sql']);
    const controller = parsed.classes.find((decl) => decl.name === 'OrderController');
    expect(controller?.startLine).toBe(lineIn(CONTROLLER, '@RestController'));
    expect(controller?.endLine).toBe(CONTROLLER.split('\n').length - 1);
    const list = parsed.functions.find((fn) => fn.qname === 'OrderController.list');
    expect(list?.kind).toBe('method');
    expect(list?.className).toBe('OrderController');
    expect(list?.startLine).toBe(lineIn(CONTROLLER, '@GetMapping("/orders")'));
    expect(list?.endLine).toBe(CONTROLLER.split('\n').indexOf('    }') + 1);
    expect(parsed.routes.map((route) => `${route.verb} ${route.path}`).sort()).toEqual([
      'GET /orders',
      'POST /run',
      'REQUEST /safe',
    ]);
    const sql = parsed.sinks.filter((sink) => sink.kind === 'sql_injection');
    expect(sql.map((sink) => sink.line)).toEqual([
      lineIn(CONTROLLER, 'createStatement'),
      lineIn(CONTROLLER, 'stmt.executeQuery'),
    ]);
    expect(sql.every((sink) => sink.cwe === 'CWE-89')).toBe(true);
    const command = parsed.sinks.filter((sink) => sink.kind === 'command_exec');
    expect(command.map((sink) => sink.line)).toEqual([lineIn(CONTROLLER, 'exec(cmd)'), lineIn(CONTROLLER, 'exec("ls -la")')]);
  });

  it('reads a weak algorithm as a sink and reports malformed Kotlin as a parse error', async () => {
    const parsed = await parseKotlinFile('src/Hash.kt', CRYPTO);
    const crypto = parsed.sinks.filter((sink) => sink.kind === 'weak_crypto');
    expect(crypto).toHaveLength(1);
    expect(crypto[0]?.line).toBe(lineIn(CRYPTO, 'MD5'));
    expect(parsed.sinks.some((sink) => sink.kind === 'weak_random')).toBe(true);
    const broken = await parseKotlinFile('broken.kt', 'package demo\nclass Broken {\n    fun run( {\n}\n');
    expect(broken.parseError).toBe('syntax errors present');
  });
});

describe.skipIf(!HAS_SQLITE)('Kotlin in the graph', () => {
  it('counts a .kt file as modelled and proves a handler taint path to the SQL sink', async () => {
    const root = workspace({ 'src/OrderController.kt': CONTROLLER });
    const walk = walkRepository(root);
    expect(walk.modelled.map((file) => `${file.path}:${file.lang}`)).toEqual(['src/OrderController.kt:kt']);
    const { graph, tracer } = await index(root);
    expect(graph.entries.map((entry) => entry.detail)).toEqual(
      expect.arrayContaining(['spring GET /orders', 'spring POST /run']),
    );
    const result = tracer.trace({
      file: 'src/OrderController.kt',
      line: lineIn(CONTROLLER, 'stmt.executeQuery'),
      cwe: 'CWE-89',
    });
    expect(result.state).toBe('exploitable');
    expect(result.evidence).toBe('taint');
    expect(result.sink?.kind).toBe('sql_injection');
    expect(result.path[0]?.via).toBe('entry');
  });

  it('reports a constant-argument sink reachable and an uncalled method unreachable', async () => {
    const root = workspace({ 'src/OrderController.kt': CONTROLLER, 'src/Unused.kt': UNUSED });
    const { tracer } = await index(root);
    const safe = tracer.trace({
      file: 'src/OrderController.kt',
      line: lineIn(CONTROLLER, 'exec("ls -la")'),
      cwe: 'CWE-78',
    });
    expect(safe.state).toBe('reachable');
    expect(safe.evidence).toBe('callgraph');
    const unused = tracer.trace({ file: 'src/Unused.kt', line: lineIn(UNUSED, 'getInstance'), cwe: 'CWE-327' });
    expect(unused.state).toBe('unreachable');
    expect(unused.path).toHaveLength(0);
  });

  it('treats main and its args as an entry path into a process spawn', async () => {
    const root = workspace({ 'src/Main.kt': MAIN_APP });
    const { graph, tracer } = await index(root);
    expect(graph.entries.some((entry) => entry.kind === 'cli')).toBe(true);
    const result = tracer.trace({ file: 'src/Main.kt', line: lineIn(MAIN_APP, 'exec(args'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.sink?.kind).toBe('command_exec');
  });

  it('binds a call to an object in another file of the same package', async () => {
    const root = workspace({ 'src/demo/Controller.kt': CALLER, 'src/demo/Util.kt': UTIL });
    const { graph, tracer } = await index(root);
    expect(graph.stats.byLang['kt']).toBe(2);
    const result = tracer.trace({ file: 'src/demo/Util.kt', line: lineIn(UTIL, 'exec(cmd)'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.path[0]?.function).toBe('Controller.go');
  });
});
