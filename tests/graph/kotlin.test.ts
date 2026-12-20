/**
 * Kotlin in the code graph.
 *
 * The claim this file checks is the same one the Java suite makes: Kotlin earns
 * **reachability**, never exploitability. A graph path proves a route a human
 * can walk; the contract reserves `exploitable` for an executed check.
 *
 * The rest is the grammar, the shared JVM model and the sink table doing what
 * they say. Spring annotations are entry points through `parse/jvm.ts`, a
 * servlet override is one because the container calls it, `fun main` is one, a
 * class property joins two methods, and `"SELECT … '$name'"` is a concatenation
 * even though the grammar leaves the `$name` in a text token.
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildIndex } from '../../src/graph/indexer.js';
import { walkRepository } from '../../src/graph/indexer.js';
import { GraphStore, sqliteAvailable } from '../../src/graph/store.js';
import { Tracer } from '../../src/graph/trace.js';
import { reachabilityFromTrace } from '../../src/graph/provider.js';
import { parseKotlinFile } from '../../src/graph/parse/kotlin.js';
import type { Graph } from '../../src/graph/types.js';

const HAS_SQLITE = sqliteAvailable();

const SPRING_CONTROLLER = `package demo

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

const SERVLET = `package demo

import jakarta.servlet.http.*
import java.io.FileOutputStream

class WipeServlet : HttpServlet() {
    override fun doGet(request: HttpServletRequest, response: HttpServletResponse) {
        val target = request.getParameter("path")
        FileOutputStream(target)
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
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-kotlin-'));
});

afterEach(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

describe('the Kotlin extractor', () => {
  it('reads a Spring controller as routes, not as plain methods', async () => {
    const parsed = await parseKotlinFile('src/OrderController.kt', SPRING_CONTROLLER);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.lang).toBe('kt');
    expect(parsed.pkg).toBe('demo');
    expect(parsed.routes.map((route) => `${route.verb} ${route.path}`).sort()).toEqual([
      'GET /orders',
      'POST /run',
      'REQUEST /safe',
    ]);
    expect(parsed.classes[0]?.name).toBe('OrderController');
    expect(parsed.functions.map((fn) => fn.qname)).toContain('OrderController.list');
  });

  it('records a class property write under the class, so another method sees it', async () => {
    const parsed = await parseKotlinFile('src/OrderController.kt', SPRING_CONTROLLER);
    const writes = parsed.assigns.filter((entry) => entry.func.endsWith('#OrderController'));
    expect(writes.map((entry) => entry.target).sort()).toEqual(['cached', 'stmt']);
  });

  it('treats a weak algorithm as a sink and a strong one as the fix', async () => {
    const parsed = await parseKotlinFile('src/Hash.kt', CRYPTO);
    const crypto = parsed.sinks.filter((sink) => sink.kind === 'weak_crypto');
    expect(crypto).toHaveLength(1);
    expect(crypto[0]?.line).toBe(lineIn(CRYPTO, 'MD5'));
    expect(parsed.sinks.some((sink) => sink.kind === 'weak_random')).toBe(true);
  });

  it('reads a bare `$name` interpolation, which the grammar leaves in a text token', async () => {
    const source = `package demo

class Q {
    fun find(name: String) {
        stmt.executeQuery("SELECT * FROM t WHERE n = '\$name'")
    }
}
`;
    const parsed = await parseKotlinFile('src/Q.kt', source);
    const sink = parsed.sinks.find((entry) => entry.kind === 'sql_injection');
    expect(sink).toBeDefined();
    expect(sink?.dynamic).toBe(true);
    // The reference the string carries is what makes a taint path possible. An
    // extractor that only saw the literal would report zero references here.
    const refs = sink?.args.refs ?? [];
    expect(refs.some((ref) => ref.endsWith('::name'))).toBe(true);
    expect(sink?.args.built).toBe(true);
  });

  it('reads a `${expr}` interpolation as a reference too', async () => {
    const source = `package demo

class Q {
    fun find(name: String) {
        stmt.executeQuery("SELECT * FROM t WHERE n = '\${name.trim()}'")
    }
}
`;
    const parsed = await parseKotlinFile('src/Q.kt', source);
    const sink = parsed.sinks.find((entry) => entry.kind === 'sql_injection');
    expect(sink?.args.refs.some((ref) => ref.endsWith('::name'))).toBe(true);
    expect(sink?.args.built).toBe(true);
  });

  it('records a constructor call as a `new` for the sink table', async () => {
    const source = `package demo

class T {
    fun wipe(target: String) {
        FileOutputStream(target)
    }
}
`;
    const parsed = await parseKotlinFile('src/T.kt', source);
    expect(parsed.calls.map((call) => call.calleeText)).toContain('new FileOutputStream');
    expect(parsed.sinks.some((sink) => sink.kind === 'fs_write')).toBe(true);
  });

  it('records an `init` block as the class constructor, not as nothing', async () => {
    const source = `package demo

class Boot(cmd: String) {
    init {
        Runtime.getRuntime().exec(cmd)
    }
}
`;
    const parsed = await parseKotlinFile('src/Boot.kt', source);
    // A dropped `init` leaves its sink unrecorded, and the tracer then explains
    // the line as "no sink kind for this weakness" — a reason that is not true.
    const sink = parsed.sinks.find((entry) => entry.kind === 'command_exec');
    expect(sink).toBeDefined();
    expect(parsed.functions.find((fn) => fn.id === sink?.func)?.kind).toBe('constructor');
  });

  it('does not read a class method named `main` as the process entry', async () => {
    const source = `package demo

class Cli {
    fun main(args: Array<String>) {
        Runtime.getRuntime().exec(args[0])
    }
}
`;
    const parsed = await parseKotlinFile('src/Cli.kt', source);
    // The JVM starts only a top-level `main`, or one on an `object`. A method that
    // takes the argument array but sits on a class is an ordinary method, and
    // calling it an entry made its parameter attacker input. This is the one shape
    // the type check cannot reject, so it is the shape the placement rule is for.
    expect(parsed.sources).toEqual([]);
  });

  it('reads a `vararg` main as the process entry', async () => {
    const source = `package demo

fun main(vararg args: String) {
    Runtime.getRuntime().exec(args[0])
}
`;
    const parsed = await parseKotlinFile('src/Cli.kt', source);
    // This grammar writes the modifier on the parameter list, so a check that looked
    // at the parameter alone read this as a one-string function and dropped a main
    // that Kotlin accepts.
    expect(parsed.sources.map((entry) => entry.root)).toEqual(['main(args: Array<String>)']);
  });

  it('reads `@JvmStatic fun main` on a companion as the process entry', async () => {
    const source = `package demo

class Cli {
    companion object {
        @JvmStatic
        fun main(args: Array<String>) {
            Runtime.getRuntime().exec(args[0])
        }
    }
}
`;
    const parsed = await parseKotlinFile('src/Cli.kt', source);
    // A companion object is an object, so its static main is the class's entry.
    expect(parsed.sources.map((entry) => entry.root)).toEqual(['main(args: Array<String>)']);
  });

  it('reads a plain object\'s `main` as the process entry, with no annotation', async () => {
    const source = `package demo

object Boot {
    fun main(args: Array<String>) {
        Runtime.getRuntime().exec(args[0])
    }
}
`;
    const parsed = await parseKotlinFile('src/Boot.kt', source);
    // Kotlin generates the static `main` on an object's own class, so this is an
    // entry without `@JvmStatic`. Requiring the annotation for every object member
    // dropped it.
    expect(parsed.sources.map((entry) => entry.root)).toEqual(['main(args: Array<String>)']);
  });

  it('does not read a companion `main` without `@JvmStatic` as the process entry', async () => {
    const source = `package demo

class Cli {
    companion object {
        fun main(args: Array<String>) {
            Runtime.getRuntime().exec(args[0])
        }
    }
}
`;
    const parsed = await parseKotlinFile('src/Cli.kt', source);
    // The JVM has no static entry to call without the annotation, so this main is
    // reached by nothing, and reading it as an entry makes its parameter attacker
    // input.
    expect(parsed.sources).toEqual([]);
  });

  it('reads a Play controller written against the Kotlin (Java) API', async () => {
    writeRepo({
      'app/controllers/HomeController.kt': `package controllers

import play.mvc.*

class HomeController(cc: ControllerComponents) : Controller() {
    fun wipe(target: String) {
        Runtime.getRuntime().exec(target)
    }

    private fun helper(target: String): String = target
}
`,
    });
    await index();
    // Kotlin Play code imports `play.mvc`, not the Scala API's `play.api`. Gating on
    // `play.api` alone left every Kotlin Play controller without an entry.
    expect(graph.entries.map((entry) => entry.detail)).toContain('play HANDLER HomeController.wipe');
  });

  it('reads `main` on an object as the process entry', async () => {
    const source = `package demo

object Cli {
    @JvmStatic
    fun main(args: Array<String>) {
        Runtime.getRuntime().exec(args[0])
    }
}
`;
    const parsed = await parseKotlinFile('src/Cli.kt', source);
    expect(parsed.sources.map((entry) => entry.root)).toEqual(['main(args: Array<String>)']);
  });

  it('reads a no-argument `main` as the process entry', async () => {
    const source = `package demo

fun main() {
    Runtime.getRuntime().exec(System.getenv("CMD"))
}
`;
    const parsed = await parseKotlinFile('src/App.kt', source);
    // `fun main()` is what the Kotlin documentation opens with, and the compiler
    // generates the JVM's static `main(args)` to call it. Reading only the
    // argument-taking form left the process entry of a program written that way
    // unrecorded, so every sink inside it answered "no entry point reaches this".
    expect(parsed.console.map((entry) => entry.kind)).toEqual(['script']);
    // The JVM passes it nothing, so there is no parameter to treat as input.
    expect(parsed.sources).toEqual([]);
  });

  it('reaches a sink inside a no-argument `main` from the entry', async () => {
    writeRepo({
      'src/demo/App.kt': `package demo

fun main() {
    val cmd = System.getenv("CMD")
    Runtime.getRuntime().exec("sh -c " + cmd)
}
`,
    });
    await index();
    const result = tracer.trace({ file: 'src/demo/App.kt', line: lineOf('src/demo/App.kt', 'exec('), cwe: 'CWE-78' });
    // A sink in code the JVM runs first is not unreachable. An environment read is
    // not one of the tracer's value sources, so the state is a call path and not a
    // proven value path.
    expect(result.state).toBe('reachable');
  });

  it('does not read a no-argument class method named `main` as the process entry', async () => {
    const source = `package demo

class Cli {
    fun main() {
        Runtime.getRuntime().exec(System.getenv("CMD"))
    }
}
`;
    const parsed = await parseKotlinFile('src/Cli.kt', source);
    // The no-argument form is an entry only at the top level: for a top-level
    // `fun main()` the compiler emits a `main(String[])` that calls it, and for the
    // same function on an `object` it emits `main()` with no argument array, which
    // the launcher does not find. Accepting it everywhere makes a method nothing
    // runs the entry point of the program.
    expect(parsed.console).toEqual([]);
  });

  it('does not read a no-argument `main` on an object as the process entry', async () => {
    const source = `package demo

object Boot {
    fun main() {
        Runtime.getRuntime().exec(System.getenv("CMD"))
    }
}
`;
    const parsed = await parseKotlinFile('src/Boot.kt', source);
    // Measured with kotlinc: `object Boot { fun main() }` compiles to a class whose
    // only `main` is `public final void main()`. `java demo.Boot` answers "Main
    // method not found", so an entry here claims a start the runtime does not have.
    expect(parsed.console).toEqual([]);
  });

  it('does not seed a Kotlin local from TypeScript`s request names', async () => {
    writeRepo({
      'src/demo/App.kt': `package demo

fun main() {
    val event = java.io.File("/tmp/x").readText()
    Runtime.getRuntime().exec(event)
}
`,
    });
    await index();
    const result = tracer.trace({ file: 'src/demo/App.kt', line: lineOf('src/demo/App.kt', 'exec('), cwe: 'CWE-78' });
    // `event` is a TypeScript framework's request name. Seeding it made a value read
    // from a local file a proven injection, which is a path the source does not have.
    expect(result.state).not.toBe('exploitable');
    expect(result.state).toBe('reachable');
  });

  it('binds `X.Companion.m()` when X is a class with a companion', async () => {
    writeRepo({
      'src/demo/Controller.kt': `package demo

import org.springframework.web.bind.annotation.*

@RestController
class Controller {
    @GetMapping("/go")
    fun go(@RequestParam cmd: String): String = Svc.Companion.hello(cmd)
}
`,
      'src/demo/Svc.kt': `package demo

class Svc {
    companion object {
        fun hello(cmd: String): String {
            Runtime.getRuntime().exec(cmd)
            return "ok"
        }
    }
}
`,
    });
    await index();
    const result = tracer.trace({ file: 'src/demo/Svc.kt', line: lineOf('src/demo/Svc.kt', 'exec(cmd)'), cwe: 'CWE-78' });
    // The compiler resolves a companion member through the class. Reading the call
    // as `Svc.Companion.hello` leaves the sink unreachable from a route that
    // plainly calls it.
    expect(result.state).toBe('exploitable');
  });

  it('does not read a nested class named `Companion` as the class that holds it', async () => {
    writeRepo({
      'src/demo/Controller.kt': `package demo

import org.springframework.web.bind.annotation.*

@RestController
class Controller {
    @GetMapping("/go")
    fun go(@RequestParam cmd: String): String = Outer.Companion.hello(cmd)
}
`,
      'src/demo/Outer.kt': `package demo

class Outer {
    fun hello(cmd: String): String {
        Runtime.getRuntime().exec(cmd)
        return "outer"
    }

    class Companion {
        fun hello(cmd: String): String = "nested"
    }
}
`,
    });
    await index({ uniqueNames: false });
    // `Outer.Companion` here is a nested type that the file declares, not a
    // companion object: rewriting it to `Outer.hello` binds a method the call never
    // reaches and would answer `exploitable` for it.
    const result = tracer.trace({ file: 'src/demo/Outer.kt', line: lineOf('src/demo/Outer.kt', 'exec(cmd)'), cwe: 'CWE-78' });
    expect(result.state).not.toBe('exploitable');
  });

  it('does not bind an import that names another package even when a local function shares the name', async () => {
    writeRepo({
      'src/demo/Controller.kt': `package demo

import org.springframework.web.bind.annotation.*
import org.vendor.shellout

@RestController
class Controller {
    @GetMapping("/go")
    fun go(@RequestParam cmd: String): String = shellout(cmd)
}
`,
      'src/demo/Util.kt': `package demo

fun shellout(cmd: String): String {
    Runtime.getRuntime().exec(cmd)
    return "ours"
}
`,
    });
    await index({ uniqueNames: false });
    // `import org.vendor.shellout` settles which `shellout` the call means. Falling
    // through to the importer's own package bound a vendor call to our function and
    // answered `exploitable` for a path the language refuses.
    const result = tracer.trace({ file: 'src/demo/Util.kt', line: lineOf('src/demo/Util.kt', 'exec(cmd)'), cwe: 'CWE-78' });
    expect(result.state).not.toBe('exploitable');
  });

  it('does not bind a package function when the name is the caller\'s own parameter', async () => {
    writeRepo({
      'src/demo/Local.kt': `package demo

import org.springframework.web.bind.annotation.*

@RestController
class Local {
    @GetMapping("/go")
    fun go(@RequestParam cmd: String, run: (String) -> String): String = run(cmd)
}
`,
      'src/helpers/Shell.kt': `package demo

fun run(cmd: String): String {
    Runtime.getRuntime().exec(cmd)
    return "the package function"
}
`,
    });
    await index({ uniqueNames: false });
    const result = tracer.trace({ file: 'src/helpers/Shell.kt', line: lineOf('src/helpers/Shell.kt', 'exec(cmd)'), cwe: 'CWE-78' });
    // `run` here is the parameter. Binding the package function of the same name
    // claims a path the call does not take.
    expect(result.state).not.toBe('exploitable');
  });

  it('records the constructor a chained call hangs off', async () => {
    const source = `package demo

class T {
    fun wipe(target: String) {
        FileOutputStream(target).use { it.write(1) }
    }
}
`;
    const parsed = await parseKotlinFile('src/T.kt', source);
    // `x.use { }` is how Kotlin writes a file. The sink is the constructor the
    // chain hangs off, and reading only the outer call loses it.
    expect(parsed.sinks.map((sink) => sink.kind)).toEqual(['fs_write']);
    expect(parsed.sinks[0]?.text).toBe('new FileOutputStream');
    // One site, one record: the constructor is reachable both as a statement and
    // as the receiver of `use`, and both paths must produce the same record.
    expect(parsed.calls.filter((call) => call.calleeText === 'new FileOutputStream')).toHaveLength(1);
  });

  it('records a wildcard import as the package, not as a member import', async () => {
    const source = `package demo

import play.mvc.*

class A
`;
    const parsed = await parseKotlinFile('src/A.kt', source);
    // `import play.mvc.*` is the package `play.mvc`. Read the other way it was the
    // package `play` with a member called `mvc`, and every framework check that
    // reads an import saw a name the file never wrote.
    expect(parsed.imports.map((entry) => entry.source)).toEqual(['play.mvc']);
    expect(parsed.imports[0]?.names).toEqual([{ imported: '*', local: '*' }]);
  });

  it('reads a class-level mapping annotation as the path prefix', async () => {
    const source = `package demo

import org.springframework.web.bind.annotation.*

@RestController
@RequestMapping("/api")
class Api {
    @GetMapping("/orders")
    fun list(): String = "ok"
}
`;
    const parsed = await parseKotlinFile('src/Api.kt', source);
    expect(parsed.routes.map((route) => `${route.verb} ${route.path}`)).toEqual(['GET /api/orders']);
  });
});

describe.skipIf(!HAS_SQLITE)('Kotlin in the graph', () => {
  it('finds Spring handlers, a servlet override and `main` as entry points', async () => {
    writeRepo({
      'src/OrderController.kt': SPRING_CONTROLLER,
      'src/WipeServlet.kt': SERVLET,
      'src/Main.kt': MAIN_APP,
    });
    await index();
    const details = graph.entries.map((entry) => entry.detail);
    expect(details).toContain('spring GET /orders');
    expect(details).toContain('spring POST /run');
    expect(details).toContain('servlet GET /WipeServlet');
    expect(details).toContain('main(args: Array<String>) read');
    expect(graph.stats.byLang['kt']).toBe(3);
  });

  it('proves a value path from a handler parameter to a SQL sink', async () => {
    writeRepo({ 'src/OrderController.kt': SPRING_CONTROLLER });
    await index();
    const result = tracer.trace({
      file: 'src/OrderController.kt',
      line: lineOf('src/OrderController.kt', 'stmt.executeQuery'),
      cwe: 'CWE-89',
    });
    expect(result.state).toBe('exploitable');
    expect(result.evidence).toBe('taint');
    expect(result.sink?.kind).toBe('sql_injection');
    expect(result.path[0]?.via).toBe('entry');
  });

  it('takes a servlet request parameter to a file sink', async () => {
    writeRepo({ 'src/WipeServlet.kt': SERVLET });
    await index();
    const result = tracer.trace({
      file: 'src/WipeServlet.kt',
      line: lineOf('src/WipeServlet.kt', 'FileOutputStream(target)'),
      cwe: 'CWE-22',
    });
    expect(result.state).toBe('exploitable');
    expect(result.sink?.kind).toBe('fs_write');
  });

  it('treats `main` and its args as an entry path into a process spawn', async () => {
    writeRepo({ 'src/Main.kt': MAIN_APP });
    await index();
    const result = tracer.trace({ file: 'src/Main.kt', line: lineOf('src/Main.kt', 'exec(args'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.sink?.kind).toBe('command_exec');
    expect(graph.entries.some((entry) => entry.kind === 'cli')).toBe(true);
  });

  it('reaches a constant-argument sink without claiming a taint path', async () => {
    writeRepo({ 'src/OrderController.kt': SPRING_CONTROLLER });
    await index();
    const result = tracer.trace({
      file: 'src/OrderController.kt',
      line: lineOf('src/OrderController.kt', 'exec("ls -la")'),
      cwe: 'CWE-78',
    });
    expect(result.state).toBe('reachable');
    expect(result.evidence).toBe('callgraph');
  });

  it('reaches a sink inside a class constructor through `Worker(...)`', async () => {
    writeRepo({
      'src/demo/Controller.kt': `package demo

import org.springframework.web.bind.annotation.*

@RestController
class Controller {
    @GetMapping("/go")
    fun go(@RequestParam cmd: String): String {
        Worker(cmd).run()
        return "ok"
    }
}

class Worker(private val cmd: String) {
    init {
        Runtime.getRuntime().exec(cmd)
    }

    fun run() {}
}
`,
    });
    await index();
    const result = tracer.trace({
      file: 'src/demo/Controller.kt',
      line: lineOf('src/demo/Controller.kt', 'exec(cmd)'),
      cwe: 'CWE-78',
    });
    // Kotlin writes a constructor call as `Worker(cmd)`, with no `new`. The
    // route executes the constructor, so a sink in its `init` block is on the
    // path; before the constructor was bound the line answered `not_analysed`.
    // The evidence is the call path: `init` receives no parameter record of its
    // own, so the tracer does not claim the value was followed into the field.
    expect(result.state).toBe('reachable');
    expect(result.evidence).toBe('callgraph');
    expect(result.path.length).toBeGreaterThan(0);

    // A chained `Worker(cmd).run()` must record and resolve both sites, not
    // only the outer call: the constructor is the `new Worker` edge.
    const fns = [...graph.fns.values()];
    const callees = new Set(graph.callEdges.map((edge) => edge.callee));
    expect(callees.has(fns.find((fn) => fn.qname === 'Worker.Worker')?.id ?? '')).toBe(true);
    expect(callees.has(fns.find((fn) => fn.qname === 'Worker.run')?.id ?? '')).toBe(true);
  });

  it('denies a method no entry point reaches', async () => {
    writeRepo({
      'src/OrderController.kt': SPRING_CONTROLLER,
      'src/Unused.kt': `package demo

class Unused {
    fun probe(): Any = MessageDigest.getInstance("MD5")
}
`,
    });
    await index();
    const result = tracer.trace({ file: 'src/Unused.kt', line: lineOf('src/Unused.kt', 'getInstance'), cwe: 'CWE-327' });
    expect(result.state).toBe('unreachable');
    expect(result.path).toHaveLength(0);
  });

  it('never lets a graph path reach the contract as exploitable', async () => {
    writeRepo({ 'src/OrderController.kt': SPRING_CONTROLLER });
    await index();
    const trace = tracer.trace({
      file: 'src/OrderController.kt',
      line: lineOf('src/OrderController.kt', 'stmt.executeQuery'),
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

describe.skipIf(!HAS_SQLITE)('Kotlin reachability across the JVM shapes', () => {
  it('binds a call to a method of an `object` in another file of the same package', async () => {
    writeRepo({
      'src/demo/Controller.kt': `package demo

import org.springframework.web.bind.annotation.*

@RestController
class Controller {
    @GetMapping("/go")
    fun go(@RequestParam cmd: String): String = Util.run(cmd)
}
`,
      'src/demo/Util.kt': `package demo

object Util {
    fun run(cmd: String): String {
        Runtime.getRuntime().exec(cmd)
        return "ok"
    }
}
`,
    });
    await index();
    const result = tracer.trace({ file: 'src/demo/Util.kt', line: lineOf('src/demo/Util.kt', 'exec(cmd)'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.path[0]?.function).toBe('Controller.go');
  });

  it('binds a top-level function imported by package and name', async () => {
    writeRepo({
      'src/demo/Controller.kt': `package demo

import org.springframework.web.bind.annotation.*
import helpers.shellout

@RestController
class Controller {
    @GetMapping("/go")
    fun go(@RequestParam cmd: String): String = shellout(cmd)
}
`,
      'src/helpers/Shell.kt': `package helpers

fun shellout(cmd: String): String {
    Runtime.getRuntime().exec(cmd)
    return "ok"
}
`,
    });
    // Uniqueness inference is off, so the only thing that can bind this call is
    // the package index for functions. With inference on, the resolver would bind
    // it by unique name and the test would pass without the fix — which is the
    // failure this file exists to prevent.
    await index({ uniqueNames: false });
    const result = tracer.trace({ file: 'src/helpers/Shell.kt', line: lineOf('src/helpers/Shell.kt', 'exec(cmd)'), cwe: 'CWE-78' });
    // A top-level Kotlin function has no type to resolve, so without the package
    // index for functions the call is unbound and this answers `not_analysed`.
    expect(result.state).toBe('exploitable');
  });

  it('does not bind a top-level function the importer never imported and does not share a package with', async () => {
    writeRepo({
      'src/demo/Controller.kt': `package demo

import org.springframework.web.bind.annotation.*

@RestController
class Controller {
    @GetMapping("/go")
    fun go(@RequestParam cmd: String): String = shellout(cmd)
}
`,
      'src/helpers/Shell.kt': `package helpers

fun shellout(cmd: String): String {
    Runtime.getRuntime().exec(cmd)
    return "ok"
}
`,
    });
    // Uniqueness inference is off, so a name the importer never imported stays
    // unresolved. With it on, the resolver binds by unique name and marks the hop
    // `inferred`, which the contract carries downstream as a weaker rule; that is
    // a guess either way, and this test is about the direct binding declining.
    await index({ uniqueNames: false });
    const result = tracer.trace({ file: 'src/helpers/Shell.kt', line: lineOf('src/helpers/Shell.kt', 'exec(cmd)'), cwe: 'CWE-78' });
    // The name exists in the repository, so the site is unresolved rather than
    // absent: binding by simple name would invent an edge the language refuses.
    expect(result.state).toBe('not_analysed');
    expect(result.reason).toMatch(/could not be resolved/);
  });

  it('reads Jakarta REST verbs only when the file imports the package', async () => {
    writeRepo({
      'src/demo/Rest.kt': `package demo

import jakarta.ws.rs.*
import jakarta.ws.rs.core.MediaType

@Path("/items")
class ItemResource {
    @GET
    @Path("/run")
    fun run(@QueryParam("cmd") cmd: String): String {
        Runtime.getRuntime().exec(cmd)
        return "ok"
    }
}
`,
      'src/demo/NotRest.kt': `package demo

class Marker

@Marker
class Plain {
    @GET
    fun notARoute(): String = "no"
}
`,
    });
    await index();
    const details = graph.entries.map((entry) => entry.detail);
    expect(details).toContain('jaxrs GET /items/run');
    // `@GET` from a library that is not JAX-RS is not a route. A file without the
    // import gains no entry point, which is the check this pair exists for.
    expect(graph.entries.some((entry) => entry.file === 'src/demo/NotRest.kt')).toBe(false);
    const result = tracer.trace({ file: 'src/demo/Rest.kt', line: lineOf('src/demo/Rest.kt', 'exec(cmd)'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
  });

  it('reports a file with a syntax error as unparsed, not as a file with nothing in it', async () => {
    writeRepo({
      'src/demo/Broken.kt': `package demo

class Broken {
    fun oops(cmd: String) {
        Runtime.getRuntime().exec(cmd
    }
}
`,
    });
    await index();
    expect(graph.parseFailures?.has('src/demo/Broken.kt')).toBe(true);
  });
});

describe('the census reports what was read', () => {
  it('counts a Kotlin file the grammar rejected as a parse failure, not as an indexed file', async () => {
    writeRepo({
      'src/Good.kt': 'package demo\n\nclass Good {\n    fun hi(): String = "hi"\n}\n',
      'src/Broken.kt': 'package demo\n\nclass Broken {\n    fun oops( {\n}\n',
    });
    const dbPath = path.join(root, '.arniko', 'graph.db');
    const report = await buildIndex({ root, dbPath, full: true });
    expect(report.census.indexed).toBe(1);
    const failures = report.census.notAnalysed.find((group) => group.reason === 'parse_failure');
    expect(failures?.files).toEqual(['src/Broken.kt']);
  });
});

describe('the walk counts Kotlin files as modelled', () => {
  it('files `.kt`, `.kts` and `.rs` under nothing that says unanalysed', () => {
    writeRepo({
      'src/A.kt': 'package demo\n\nclass A\n',
      'build.gradle.kts': 'plugins { }\n',
      // Rust has an extractor of its own, so the walk reads it rather than
      // reporting it as a language this graph does not model.
      'src/main.rs': 'fn main() {}\n',
    });
    const walk = walkRepository(root);
    const modelled = walk.modelled.map((file) => file.path).sort();
    expect(modelled).toEqual(['build.gradle.kts', 'src/A.kt', 'src/main.rs']);
    expect(walk.unanalysed.filter((entry) => entry.reason === 'language_not_modelled').map((entry) => entry.path)).toEqual([]);
  });
});
