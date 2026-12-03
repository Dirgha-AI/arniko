/**
 * Scala in the code graph.
 *
 * Same claim as the Java and Kotlin suites: Scala earns **reachability**, never
 * exploitability. A graph path proves a route a human can walk; the contract
 * reserves `exploitable` for an executed check.
 *
 * What is Scala's own and worth a test each: an `object` is a type with static
 * members and its `main` is the JVM entry; Scala 3's significant indentation
 * gives `indented_block` where Scala 2 gives a block; an `s"…$name"` string is a
 * concatenation; and Play dispatches from `conf/routes`, so a controller's base
 * class is the only contract left to read.
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildIndex, walkRepository } from '../../src/graph/indexer.js';
import { GraphStore, sqliteAvailable } from '../../src/graph/store.js';
import { Tracer } from '../../src/graph/trace.js';
import { reachabilityFromTrace } from '../../src/graph/provider.js';
import { parseScalaFile } from '../../src/graph/parse/scala.js';
import type { Graph } from '../../src/graph/types.js';

const HAS_SQLITE = sqliteAvailable();

const SPRING_CONTROLLER = `package demo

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

const PLAY_CONTROLLER = `package controllers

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

const CRYPTO = `import java.security.MessageDigest
import java.util.Random

object Hash {
  def weak(): String = MessageDigest.getInstance("MD5").toString

  def strong(): String = MessageDigest.getInstance("SHA-512").toString

  def roll(): Int = new Random().nextInt(6)
}
`;

let root: string;
let graph: Graph;
let tracer: Tracer;

function writeRepo(files: Record<string, string>): void {
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(root, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content);
  }
}

async function index(options: { uniqueNames?: boolean } = {}): Promise<void> {
  const dbPath = path.join(root, '.arniko', 'graph.db');
  await buildIndex({ root, dbPath, full: true, ...options });
  const store = new GraphStore(dbPath);
  try {
    graph = store.loadGraph(root);
  } finally {
    store.close();
  }
  tracer = new Tracer(graph);
}

function lineOf(file: string, needle: string): number {
  const lines = fs.readFileSync(path.join(root, file), 'utf8').split('\n');
  const index = lines.findIndex((entry) => entry.includes(needle));
  if (index === -1) throw new Error(`no line containing ${needle}`);
  return index + 1;
}

function lineIn(source: string, needle: string): number {
  return source.split('\n').findIndex((line) => line.includes(needle)) + 1;
}

beforeEach(() => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-scala-'));
});

afterEach(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

describe('the Scala extractor', () => {
  it('reads a Spring controller as routes, not as plain methods', async () => {
    const parsed = await parseScalaFile('src/OrderController.scala', SPRING_CONTROLLER);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.lang).toBe('scala');
    expect(parsed.pkg).toBe('demo');
    expect(parsed.routes.map((route) => `${route.verb} ${route.path}`).sort()).toEqual([
      'GET /orders',
      'POST /run',
      'REQUEST /safe',
    ]);
    expect(parsed.functions.map((fn) => fn.qname)).toContain('OrderController.list');
  });

  it('records a `val` field under the class, so another method sees it', async () => {
    const parsed = await parseScalaFile('src/OrderController.scala', SPRING_CONTROLLER);
    const writes = parsed.assigns.filter((entry) => entry.func.endsWith('#OrderController'));
    expect(writes.map((entry) => entry.target).sort()).toEqual(['cached', 'stmt']);
  });

  it('reads a `s"…"` string as a concatenation, not a constant', async () => {
    const source = `package demo

class Q {
  def find(name: String): Unit = {
    val sql = s"SELECT * FROM t WHERE n = '$name'"
    stmt.executeQuery(sql)
  }
}
`;
    const parsed = await parseScalaFile('src/Q.scala', source);
    const assign = parsed.assigns.find((entry) => entry.target === 'sql');
    expect(assign?.value.built).toBe(true);
    expect(assign?.value.refs.some((ref) => ref.endsWith('::name'))).toBe(true);
  });

  it('treats a weak algorithm as a sink and a strong one as the fix', async () => {
    const parsed = await parseScalaFile('src/Hash.scala', CRYPTO);
    const crypto = parsed.sinks.filter((sink) => sink.kind === 'weak_crypto');
    expect(crypto).toHaveLength(1);
    expect(crypto[0]?.line).toBe(lineIn(CRYPTO, 'MD5'));
    expect(parsed.sinks.some((sink) => sink.kind === 'weak_random')).toBe(true);
  });

  it('reads Scala 3 significant indentation as a statement sequence', async () => {
    const source = `package demo

object Boot:
  def main(args: Array[String]): Unit =
    val cmd = args(0)
    Runtime.getRuntime.exec(cmd)
`;
    const parsed = await parseScalaFile('src/Boot.scala', source);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.sources.map((entry) => entry.root)).toEqual(['main(args: Array[String])']);
    expect(parsed.sinks.some((sink) => sink.kind === 'command_exec')).toBe(true);
    expect(parsed.control.some((entry) => entry.kind === 'seq')).toBe(true);
  });

  it('skips a private method when reading a Play controller', async () => {
    const source = `package controllers

import play.api.mvc._

class HomeController(cc: ControllerComponents) extends AbstractController(cc) {
  def wipe(t: String): Action[AnyContent] = Action { Ok(t) }

  private def helper(t: String): String = t
}
`;
    const parsed = await parseScalaFile('app/controllers/HomeController.scala', source);
    // Play routes through conf/routes, which cannot name a private method.
    expect(parsed.routes.map((route) => route.path)).toEqual(['HomeController.wipe']);
  });

  it('does not read a base class whose name merely ends in BaseController as Play', async () => {
    const source = `package demo

import play.api.mvc._

class Home extends LegacyBaseController {
  def wipe(t: String): Unit = new java.io.FileOutputStream(t)
}
`;
    const parsed = await parseScalaFile('app/Home.scala', source);
    // The file imports Play, so the import alone would make this a controller; the
    // base class is what decides it. A pattern matched any name ending in
    // `BaseController`, and every method of that class became a handler with
    // attacker-controlled parameters.
    expect(parsed.routes).toEqual([]);
  });

  it('does not read a class method named `main` as the process entry', async () => {
    const source = `package demo

class Cli {
  def main(args: Array[String]): Unit = Runtime.getRuntime.exec(args(0))
}
`;
    const parsed = await parseScalaFile('src/Cli.scala', source);
    // The JVM starts only an object's `main`. A class method that takes the
    // argument array is an ordinary method, and calling it an entry made its
    // parameter attacker input. This is the one shape the type check cannot
    // reject, so it is what the placement rule is for.
    expect(parsed.sources).toEqual([]);
  });

  it('reads Scala 3 `@main def` as the process entry', async () => {
    const source = `package demo

@main def run(path: String): Unit =
  Runtime.getRuntime.exec("sh -c " + path)
`;
    const parsed = await parseScalaFile('src/Run.scala', source);
    // The annotation replaces the `main` method: the compiler generates a class
    // whose static `main(args)` parses the command line into this method's own
    // parameters. A program written this way had no entry point at all.
    expect(parsed.sources.map((entry) => entry.root)).toEqual(['@main def run']);
  });

  it('proves a sink reachable from a `@main` parameter, which arrives from the command line', async () => {
    writeRepo({
      'src/demo/Run.scala': `package demo

@main def run(path: String): Unit =
  Runtime.getRuntime.exec("sh -c " + path)
`,
    });
    await index();
    const result = tracer.trace({ file: 'src/demo/Run.scala', line: lineOf('src/demo/Run.scala', 'exec('), cwe: 'CWE-78' });
    // A `@main` parameter is parsed from argv, so it is outside input and not a
    // constant written in this file.
    expect(result.state).toBe('exploitable');
  });

  it('does not read an annotated method inside a class as the process entry', async () => {
    const source = `package demo

class Cli {
  @main def run(path: String): Unit = Runtime.getRuntime.exec(path)
}
`;
    const parsed = await parseScalaFile('src/Cli.scala', source);
    // Scala 3 allows `@main` on a top-level method only. Accepting it inside a
    // class makes a method nothing starts the entry point of the program.
    expect(parsed.sources).toEqual([]);
  });

  it('reads `@main` inside a statically accessible object as the process entry', async () => {
    const source = `package demo

object Cli {
  @main def run(path: String): Unit = Runtime.getRuntime.exec(path)
}
`;
    const parsed = await parseScalaFile('src/Cli.scala', source);
    // The Scala 3 documentation allows the annotation "either at the top-level, or
    // inside a statically accessible object". Archiving only the top-level form
    // left this program with no entry point, and its sink answered `unreachable`.
    expect(parsed.sources.map((entry) => entry.root)).toEqual(['@main def run']);
  });

  it('records a statement in an object body as the constructor, not as nothing', async () => {
    const source = `package demo

object Boot:
  val cmd = System.getenv("CMD")
  Runtime.getRuntime.exec(cmd)
  def run(): Unit = ()
`;
    const parsed = await parseScalaFile('src/Boot.scala', source);
    // A bare statement in a template body is the primary constructor's body. When
    // it is dropped its sink is unrecorded, and the tracer explains the line as
    // "no sink kind for this weakness" — a reason that is not true.
    const sink = parsed.sinks.find((entry) => entry.kind === 'command_exec');
    expect(sink).toBeDefined();
    expect(parsed.functions.find((fn) => fn.id === sink?.func)?.kind).toBe('constructor');
  });

  it('reads a Play controller base as a handler, since Play routes from conf/routes', async () => {
    const parsed = await parseScalaFile('app/controllers/HomeController.scala', PLAY_CONTROLLER);
    // Play has no class-name-to-URL convention: `conf/routes` names the handler,
    // so the entry names the handler and no path. A URL here would be one no Play
    // application serves.
    expect(parsed.routes.map((route) => `${route.framework} ${route.verb} ${route.path}`)).toEqual([
      'play HANDLER HomeController.wipe',
    ]);
  });
});

describe.skipIf(!HAS_SQLITE)('Scala in the graph', () => {
  it('finds a Spring handler, a Play action and an object `main` as entry points', async () => {
    writeRepo({
      'src/OrderController.scala': SPRING_CONTROLLER,
      'app/controllers/HomeController.scala': PLAY_CONTROLLER,
      'src/Boot.scala': MAIN_OBJECT,
    });
    await index();
    const details = graph.entries.map((entry) => entry.detail);
    expect(details).toContain('spring GET /orders');
    expect(details).toContain('spring POST /run');
    expect(details).toContain('play HANDLER HomeController.wipe');
    expect(details).toContain('main(args: Array[String]) read');
    expect(graph.stats.byLang['scala']).toBe(3);
  });

  it('proves a value path from a handler parameter to a SQL sink', async () => {
    writeRepo({ 'src/OrderController.scala': SPRING_CONTROLLER });
    await index();
    const result = tracer.trace({
      file: 'src/OrderController.scala',
      line: lineOf('src/OrderController.scala', 'stmt.executeQuery'),
      cwe: 'CWE-89',
    });
    expect(result.state).toBe('exploitable');
    expect(result.evidence).toBe('taint');
    expect(result.sink?.kind).toBe('sql_injection');
    expect(result.path[0]?.via).toBe('entry');
  });

  it('treats `main` and its args as an entry path into a process spawn', async () => {
    writeRepo({ 'src/Boot.scala': MAIN_OBJECT });
    await index();
    const result = tracer.trace({ file: 'src/Boot.scala', line: lineOf('src/Boot.scala', 'exec(args'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.sink?.kind).toBe('command_exec');
    expect(graph.entries.some((entry) => entry.kind === 'cli')).toBe(true);
  });

  it('takes a Play action parameter to a file sink', async () => {
    writeRepo({ 'app/controllers/HomeController.scala': PLAY_CONTROLLER });
    await index();
    const result = tracer.trace({
      file: 'app/controllers/HomeController.scala',
      line: lineOf('app/controllers/HomeController.scala', 'FileOutputStream'),
      cwe: 'CWE-22',
    });
    expect(result.state).toBe('exploitable');
    expect(result.sink?.kind).toBe('fs_write');
  });

  it('reaches a constant-argument sink without claiming a taint path', async () => {
    writeRepo({ 'src/OrderController.scala': SPRING_CONTROLLER });
    await index();
    const result = tracer.trace({
      file: 'src/OrderController.scala',
      line: lineOf('src/OrderController.scala', 'exec("ls -la")'),
      cwe: 'CWE-78',
    });
    expect(result.state).toBe('reachable');
    expect(result.evidence).toBe('callgraph');
  });

  it('reaches a sink inside a class constructor through `new X(...)`', async () => {
    writeRepo({
      'src/demo/Controller.scala': `package demo

import org.springframework.web.bind.annotation._

@RestController
class Controller {
  @GetMapping("/go")
  def go(@RequestParam cmd: String): String = {
    new Worker(cmd).run()
    "ok"
  }
}

class Worker(cmd: String) {
  Runtime.getRuntime.exec(cmd)

  def run(): Unit = ()
}
`,
    });
    await index();
    const result = tracer.trace({
      file: 'src/demo/Controller.scala',
      line: lineOf('src/demo/Controller.scala', 'exec(cmd)'),
      cwe: 'CWE-78',
    });
    // Scala statements in a class body are the primary constructor's body, and
    // `new Worker(cmd)` executes them. Before the constructor was bound, this
    // sink answered `not_analysed`; now it has a call path from the route.
    expect(result.state).toBe('reachable');
    expect(result.evidence).toBe('callgraph');
    expect(result.path.length).toBeGreaterThan(0);

    // The chained form must produce both edges: the creation to `Worker.Worker`
    // and the outer call to `Worker.run`.
    const fns = [...graph.fns.values()];
    const callees = new Set(graph.callEdges.map((edge) => edge.callee));
    expect(callees.has(fns.find((fn) => fn.qname === 'Worker.Worker')?.id ?? '')).toBe(true);
    expect(callees.has(fns.find((fn) => fn.qname === 'Worker.run')?.id ?? '')).toBe(true);
  });

  it('denies a method no entry point reaches', async () => {
    writeRepo({
      'src/OrderController.scala': SPRING_CONTROLLER,
      'src/Unused.scala': `package demo

object Unused {
  def probe: Any = java.security.MessageDigest.getInstance("MD5")
}
`,
    });
    await index();
    const result = tracer.trace({ file: 'src/Unused.scala', line: lineOf('src/Unused.scala', 'getInstance'), cwe: 'CWE-327' });
    expect(result.state).toBe('unreachable');
    expect(result.path).toHaveLength(0);
  });

  it('never lets a graph path reach the contract as exploitable', async () => {
    writeRepo({ 'src/OrderController.scala': SPRING_CONTROLLER });
    await index();
    const trace = tracer.trace({
      file: 'src/OrderController.scala',
      line: lineOf('src/OrderController.scala', 'stmt.executeQuery'),
      cwe: 'CWE-89',
    });
    expect(trace.state).toBe('exploitable');
    const answer = reachabilityFromTrace(trace, 'analysis_test');
    expect(answer.status).toBe('analysed');
    if (answer.status === 'analysed') {
      expect(answer.reachable).toBe(true);
      expect(answer.sinkConfirmed).toBe(true);
      expect(answer.path.length).toBeGreaterThan(0);
    }
  });
});

describe.skipIf(!HAS_SQLITE)('Scala reachability across the JVM shapes', () => {
  it('binds a call to a method of an `object` in another file of the same package', async () => {
    writeRepo({
      'src/demo/Controller.scala': `package demo

import org.springframework.web.bind.annotation._

@RestController
class Controller {
  @GetMapping("/go")
  def go(@RequestParam cmd: String): String = Util.run(cmd)
}
`,
      'src/demo/Util.scala': `package demo

object Util {
  def run(cmd: String): String = {
    Runtime.getRuntime.exec(cmd)
    "ok"
  }
}
`,
    });
    await index();
    const result = tracer.trace({ file: 'src/demo/Util.scala', line: lineOf('src/demo/Util.scala', 'exec(cmd)'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.path[0]?.function).toBe('Controller.go');
  });

  it('binds a Scala 3 top-level def imported by package and name', async () => {
    writeRepo({
      'src/demo/Controller.scala': `package demo

import org.springframework.web.bind.annotation._
import helpers.shellout

@RestController
class Controller {
  @GetMapping("/go")
  def go(@RequestParam cmd: String): String = shellout(cmd)
}
`,
      'src/helpers/Shell.scala': `package helpers

def shellout(cmd: String): String = {
  Runtime.getRuntime.exec(cmd)
  "ok"
}
`,
    });
    // Uniqueness inference is off, so the only thing that can bind this call is
    // the package index for functions. With inference on, the resolver would bind
    // it by unique name and the test would pass without the fix.
    await index({ uniqueNames: false });
    const result = tracer.trace({ file: 'src/helpers/Shell.scala', line: lineOf('src/helpers/Shell.scala', 'exec(cmd)'), cwe: 'CWE-78' });
    // A top-level `def` has no type to resolve; without the package index for
    // functions the call is unbound and this answers `not_analysed`.
    expect(result.state).toBe('exploitable');
  });

  it('reads a servlet override on a Scala class as a route', async () => {
    writeRepo({
      'src/demo/WipeServlet.scala': `package demo

import jakarta.servlet.http._
import java.io.FileOutputStream

class WipeServlet extends HttpServlet {
  override def doGet(request: HttpServletRequest, response: HttpServletResponse): Unit = {
    val target = request.getParameter("path")
    new FileOutputStream(target)
  }
}
`,
    });
    await index();
    expect(graph.entries.map((entry) => entry.detail)).toContain('servlet GET /WipeServlet');
    const result = tracer.trace({
      file: 'src/demo/WipeServlet.scala',
      line: lineOf('src/demo/WipeServlet.scala', 'new FileOutputStream'),
      cwe: 'CWE-22',
    });
    expect(result.state).toBe('exploitable');
  });

  it('reports a file with a syntax error as unparsed, not as a file with nothing in it', async () => {
    writeRepo({
      'src/demo/Broken.scala': `package demo

object Broken {
  def oops(cmd: String): Unit = {
    Runtime.getRuntime.exec(cmd
  }
}
`,
    });
    await index();
    expect(graph.parseFailures?.has('src/demo/Broken.scala')).toBe(true);
  });
});

describe('the walk counts Scala files as modelled', () => {
  it('files `.scala` and `.rs` under nothing that says unanalysed, and names `.sc` as unmodelled', () => {
    writeRepo({
      'src/A.scala': 'package demo\n\nclass A\n',
      // `.sc` is a SuperCollider file as often as an Ammonite script, so it is
      // source in a language this graph does not model rather than Scala.
      'scripts/tone.sc': 'SinOsc.ar(440)\n',
      // Rust has its own extractor, so a `.rs` file is modelled like any other.
      'src/main.rs': 'fn main() {}\n',
    });
    const walk = walkRepository(root);
    expect(walk.modelled.map((file) => file.path).sort()).toEqual(['src/A.scala', 'src/main.rs']);
    expect(walk.unanalysed.filter((entry) => entry.reason === 'language_not_modelled').map((entry) => entry.path).sort()).toEqual([
      'scripts/tone.sc',
    ]);
  });
});
