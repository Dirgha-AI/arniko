/**
 * Scala language boundary (SEM-LANG-024).
 *
 * The claim this file checks is the declared Scala boundary: the identity maps
 * `.scala` to the Scala grammar and extractor, the maturity record names what
 * the corpus proves and what it does not claim, and the corpus holds class and
 * method spans, Spring and Play entries, a `@main` parameter source, a
 * constant-argument sink reported reachable, an unreachable method and a parse
 * failure.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { buildIndex, walkRepository } from '../../../src/graph/indexer.js';
import { identityForFile, languageIdentity } from '../../../src/graph/language-identity.js';
import { languageReport, languageStatus } from '../../../src/graph/language-maturity.js';
import { parseScalaFile } from '../../../src/graph/parse/scala.js';
import { GraphStore, sqliteAvailable } from '../../../src/graph/store.js';
import { Tracer } from '../../../src/graph/trace.js';
import type { Graph } from '../../../src/graph/types.js';

const HAS_SQLITE = sqliteAvailable();
const dirs: string[] = [];

function workspace(files: Record<string, string>): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-scala-'));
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

import org.springframework.web.bind.annotation._
import java.sql.DriverManager

@RestController
class OrderController {
  private val stmt = DriverManager.getConnection("jdbc:x").createStatement()
  private var cached = ""

  @GetMapping("/orders")
  def list(@RequestParam name: String): String = {
    stmt.executeQuery("SELECT * FROM orders WHERE name = '" + name + "'")
    name
  }

  @PostMapping("/run")
  def run(@RequestParam cmd: String): Unit = {
    Runtime.getRuntime.exec(cmd)
  }

  @RequestMapping("/safe")
  def safe(): Unit = {
    Runtime.getRuntime.exec("ls -la")
  }
}
`;

const PLAY = `package controllers

import play.api.mvc._
import javax.inject.Inject

class HomeController @Inject() (cc: ControllerComponents) extends AbstractController(cc) {
  def wipe(target: String): Action[AnyContent] = Action {
    new java.io.FileOutputStream(target)
    Ok("done")
  }
}
`;

const MAIN_OBJECT = `package demo

object Boot {
  def main(args: Array[String]): Unit = {
    Runtime.getRuntime.exec(args(0))
  }
}
`;

const MAIN_ANNOTATION = `package demo

@main def run(path: String): Unit =
  Runtime.getRuntime.exec("sh -c " + path)
`;

const UNUSED = `package demo

object Unused {
  def probe: Any = java.security.MessageDigest.getInstance("MD5")
}
`;

const CALLER = `package demo

import org.springframework.web.bind.annotation._
import demo.helpers.Helper

@RestController
class Controller {
  @GetMapping("/go")
  def go(@RequestParam cmd: String): String = {
    Helper.run(cmd)
  }
}
`;

const HELPER = `package demo.helpers

object Helper {
  def run(cmd: String): String = {
    Runtime.getRuntime.exec(cmd)
    "ok"
  }
}
`;

describe('the Scala identity and maturity declaration', () => {
  it('maps .scala to the Scala grammar and extractor', () => {
    const identity = languageIdentity('scala');
    expect(identity?.id).toBe('scala');
    expect(identity?.lang).toBe('scala');
    expect(identity?.reader).toBe('extractor');
    expect(identity?.grammar).toBe('tree-sitter-scala');
    expect(identity?.extensions).toEqual(['.scala']);
    expect(identityForFile('src/OrderController.scala')?.id).toBe('scala');
    expect(identityForFile('src/App.java')?.id).toBe('java');
  });

  it('declares the proven capabilities and the limits named in the boundary', () => {
    const status = languageStatus('scala');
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
    expect(limits).toContain('constant-argument sink');
    expect(limits).toContain('conf/routes');
    expect(limits).toContain('import');
    expect(status?.maturity?.conformance).toContain('tests/graph/languages/scala.test.ts');
    expect(languageReport().languages.find((language) => language.id === 'scala')?.maturity).toBe('declared');
  });
});

describe('the Scala extractor corpus', () => {
  it('reads a Spring controller as routes with class, method and sink spans', async () => {
    const parsed = await parseScalaFile('src/OrderController.scala', CONTROLLER);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.pkg).toBe('demo');
    const controller = parsed.classes.find((decl) => decl.name === 'OrderController');
    expect(controller?.startLine).toBe(lineIn(CONTROLLER, '@RestController'));
    expect(controller?.endLine).toBe(CONTROLLER.split('\n').length - 1);
    const list = parsed.functions.find((fn) => fn.qname === 'OrderController.list');
    expect(list?.kind).toBe('method');
    expect(list?.className).toBe('OrderController');
    expect(list?.startLine).toBe(lineIn(CONTROLLER, '@GetMapping'));
    expect(list?.endLine).toBe(CONTROLLER.split('\n').indexOf('  }') + 1);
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
    expect(parsed.imports.map((entry) => entry.source)).toEqual(
      expect.arrayContaining(['org.springframework.web.bind.annotation', 'java.sql']),
    );
  });

  it('reads a @main parameter as the process entry and a Play action as a handler', async () => {
    const annotated = await parseScalaFile('src/demo/Run.scala', MAIN_ANNOTATION);
    expect(annotated.parseError).toBeUndefined();
    expect(annotated.sources.map((entry) => entry.root)).toEqual(['@main def run']);
    const play = await parseScalaFile('app/controllers/HomeController.scala', PLAY);
    expect(play.routes.map((route) => `${route.framework} ${route.verb} ${route.path}`)).toEqual([
      'play HANDLER HomeController.wipe',
    ]);
  });

  it('reports malformed Scala as a parse error, never as an empty parse', async () => {
    const parsed = await parseScalaFile('src/Broken.scala', 'package demo\nclass Broken {\n  def run(: Unit = {\n}\n');
    expect(parsed.parseError).toBeDefined();
  });
});

describe.skipIf(!HAS_SQLITE)('Scala in the graph', () => {
  it('counts a .scala file as modelled and proves a handler taint path to the SQL sink', async () => {
    const root = workspace({ 'src/OrderController.scala': CONTROLLER });
    const walk = walkRepository(root);
    expect(walk.modelled.map((file) => `${file.path}:${file.lang}`)).toEqual(['src/OrderController.scala:scala']);
    const { graph, tracer } = await index(root);
    expect(graph.entries.map((entry) => entry.detail)).toEqual(
      expect.arrayContaining(['spring GET /orders', 'spring POST /run']),
    );
    const result = tracer.trace({
      file: 'src/OrderController.scala',
      line: lineIn(CONTROLLER, 'stmt.executeQuery'),
      cwe: 'CWE-89',
    });
    expect(result.state).toBe('exploitable');
    expect(result.evidence).toBe('taint');
    expect(result.path[0]?.via).toBe('entry');
  });

  it('reports a constant-argument sink reachable and an uncalled method unreachable', async () => {
    const root = workspace({ 'src/OrderController.scala': CONTROLLER, 'src/Unused.scala': UNUSED });
    const { tracer } = await index(root);
    const safe = tracer.trace({
      file: 'src/OrderController.scala',
      line: lineIn(CONTROLLER, 'exec("ls -la")'),
      cwe: 'CWE-78',
    });
    expect(safe.state).toBe('reachable');
    expect(safe.evidence).toBe('callgraph');
    const unused = tracer.trace({ file: 'src/Unused.scala', line: lineIn(UNUSED, 'getInstance'), cwe: 'CWE-327' });
    expect(unused.state).toBe('unreachable');
    expect(unused.path).toHaveLength(0);
  });

  it('proves a @main parameter path and an object main path into a process spawn', async () => {
    const annotated = await index(workspace({ 'src/demo/Run.scala': MAIN_ANNOTATION }));
    const annotatedResult = annotated.tracer.trace({
      file: 'src/demo/Run.scala',
      line: lineIn(MAIN_ANNOTATION, 'exec('),
      cwe: 'CWE-78',
    });
    expect(annotatedResult.state).toBe('exploitable');
    const object = await index(workspace({ 'src/Boot.scala': MAIN_OBJECT }));
    expect(object.graph.entries.some((entry) => entry.kind === 'cli')).toBe(true);
    const objectResult = object.tracer.trace({
      file: 'src/Boot.scala',
      line: lineIn(MAIN_OBJECT, 'exec(args'),
      cwe: 'CWE-78',
    });
    expect(objectResult.state).toBe('exploitable');
    expect(objectResult.sink?.kind).toBe('command_exec');
  });

  it('binds a call through its import across files and proves the path', async () => {
    const root = workspace({
      'src/demo/Controller.scala': CALLER,
      'src/demo/helpers/Helper.scala': HELPER,
    });
    const { graph, tracer } = await index(root);
    expect(graph.stats.byLang['scala']).toBe(2);
    const result = tracer.trace({
      file: 'src/demo/helpers/Helper.scala',
      line: lineIn(HELPER, 'Runtime.getRuntime'),
      cwe: 'CWE-78',
    });
    expect(result.state).toBe('exploitable');
    expect(result.path.map((hop) => `${hop.file}:${hop.function}`)).toEqual([
      'src/demo/Controller.scala:Controller.go',
      'src/demo/helpers/Helper.scala:Helper.run',
      'src/demo/helpers/Helper.scala:Helper.run',
    ]);
  });

  it('takes a Play action parameter to a file sink', async () => {
    const root = workspace({ 'app/controllers/HomeController.scala': PLAY });
    const { graph, tracer } = await index(root);
    expect(graph.entries.map((entry) => entry.detail)).toContain('play HANDLER HomeController.wipe');
    const result = tracer.trace({
      file: 'app/controllers/HomeController.scala',
      line: lineIn(PLAY, 'FileOutputStream'),
      cwe: 'CWE-22',
    });
    expect(result.state).toBe('exploitable');
    expect(result.sink?.kind).toBe('fs_write');
  });
});
