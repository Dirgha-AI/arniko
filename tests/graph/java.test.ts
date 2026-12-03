/**
 * Java in the code graph.
 *
 * The claim this file exists to check is narrow and it is the one that matters:
 * Java earns **reachability**, never exploitability. A graph path proves a route
 * a human can walk; the contract reserves `exploitable` for an executed check,
 * and a Java finding that skipped that step would be the over-claim the
 * benchmark's own column is designed to catch.
 *
 * The rest is the grammar and the sink table doing what they say: Spring
 * annotations and servlet overrides are entry points, `main` is one too,
 * `this.field` joins methods in a class, and a weak algorithm is only a sink
 * when the literal argument says so.
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createRequire } from 'node:module';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildIndex } from '../../src/graph/indexer.js';
import { GraphStore, sqliteAvailable } from '../../src/graph/store.js';
import { Tracer } from '../../src/graph/trace.js';
import { reachabilityFromTrace } from '../../src/graph/provider.js';
import { j0Verdict } from '../../src/judge/j0.js';
import { parseJavaFile } from '../../src/graph/parse/java.js';
import type { Graph } from '../../src/graph/types.js';

const HAS_SQLITE = sqliteAvailable();

const SPRING_CONTROLLER = `package demo;

import org.springframework.web.bind.annotation.*;
import java.io.*;
import java.sql.*;

@RestController
public class OrderController {
    private Statement stmt;
    private String cached;

    @GetMapping("/orders")
    public String list(@RequestParam String name) throws Exception {
        stmt = DriverManager.getConnection("jdbc:x").createStatement();
        stmt.executeQuery("SELECT * FROM orders WHERE name = '" + name + "'");
        return name;
    }

    @PostMapping(value = "/run")
    public String run(@RequestParam String cmd) throws Exception {
        Runtime.getRuntime().exec(cmd);
        return "done";
    }

    @RequestMapping("/safe")
    public String safe() throws Exception {
        Runtime.getRuntime().exec("ls -la");
        return "done";
    }
}
`;

const SERVLET = `package demo;

import jakarta.servlet.http.*;
import java.io.*;

public class WipeServlet extends HttpServlet {
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String target = request.getParameter("path");
        new FileOutputStream(target);
    }
}
`;

const MAIN_APP = `public class Tool {
    public static void main(String[] args) throws Exception {
        new ProcessBuilder(args[0]).start();
    }
}
`;

const CRYPTO = `import java.security.MessageDigest;
import java.util.Random;

public class Hash {
    public String weak() throws Exception {
        return MessageDigest.getInstance("MD5").toString();
    }

    public String strong() throws Exception {
        return MessageDigest.getInstance("SHA-512").toString();
    }

    public int roll() {
        return new Random().nextInt(6);
    }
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

async function index(): Promise<void> {
  const dbPath = path.join(root, '.arniko', 'graph.db');
  await buildIndex({ root, dbPath, full: true });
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

beforeEach(() => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-java-'));
});

afterEach(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

describe('the Java extractor', () => {
  it('reads a Spring controller as routes, not as plain methods', async () => {
    const parsed = await parseJavaFile('src/OrderController.java', SPRING_CONTROLLER);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.routes.map((route) => `${route.verb} ${route.path}`).sort()).toEqual(['GET /orders', 'POST /run', 'REQUEST /safe']);
    expect(parsed.classes[0]?.name).toBe('OrderController');
    expect(parsed.functions.map((fn) => fn.qname)).toContain('OrderController.run');
  });

  it('records a `this.field` write under the class, so another method sees it', async () => {
    const parsed = await parseJavaFile('src/OrderController.java', SPRING_CONTROLLER);
    const writes = parsed.assigns.filter((entry) => entry.func.endsWith('#OrderController'));
    expect(writes.map((entry) => entry.target)).toContain('stmt');
    expect(writes.length).toBe(parsed.assigns.length);
  });

  it('treats a weak algorithm as a sink and a strong one as the fix', async () => {
    const parsed = await parseJavaFile('src/Hash.java', CRYPTO);
    const crypto = parsed.sinks.filter((sink) => sink.kind === 'weak_crypto');
    expect(crypto).toHaveLength(1);
    expect(crypto[0]?.line).toBe(lineIn(CRYPTO, 'MD5'));
    expect(parsed.sinks.some((sink) => sink.kind === 'weak_random')).toBe(true);
  });
});

function lineIn(source: string, needle: string): number {
  return source.split('\n').findIndex((line) => line.includes(needle)) + 1;
}

describe.skipIf(!HAS_SQLITE)('Java in the graph', () => {
  it('finds Spring handlers and the servlet override as entry points', async () => {
    writeRepo({
      'src/OrderController.java': SPRING_CONTROLLER,
      'src/WipeServlet.java': SERVLET,
      'src/Tool.java': MAIN_APP,
    });
    await index();
    const details = graph.entries.map((entry) => entry.detail);
    expect(details).toContain('spring GET /orders');
    expect(details).toContain('spring POST /run');
    expect(details).toContain('servlet GET /WipeServlet');
    expect(details).toContain('main(String[] args) read');
    expect(graph.stats.byLang['java']).toBe(3);
  });

  it('proves a value path from a handler parameter to a SQL sink', async () => {
    writeRepo({ 'src/OrderController.java': SPRING_CONTROLLER });
    await index();
    const result = tracer.trace({ file: 'src/OrderController.java', line: lineOf('src/OrderController.java', 'stmt.executeQuery'), cwe: 'CWE-89' });
    expect(result.state).toBe('exploitable');
    expect(result.evidence).toBe('taint');
    expect(result.sink?.kind).toBe('sql_injection');
    expect(result.path[0]?.via).toBe('entry');
  });

  it('takes a servlet request parameter to a file sink', async () => {
    writeRepo({ 'src/WipeServlet.java': SERVLET });
    await index();
    const result = tracer.trace({ file: 'src/WipeServlet.java', line: lineOf('src/WipeServlet.java', 'new FileOutputStream'), cwe: 'CWE-22' });
    expect(result.state).toBe('exploitable');
    expect(result.sink?.kind).toBe('fs_write');
  });

  it('reaches a sink inside a class constructor through `new X(...)`', async () => {
    writeRepo({
      'src/demo/Controller.java': `package demo;

import org.springframework.web.bind.annotation.*;

@RestController
public class Controller {
    @GetMapping("/go")
    public String go(@RequestParam String cmd) throws Exception {
        new Worker(cmd).run();
        return "ok";
    }
}

class Worker {
    Worker(String cmd) throws Exception {
        Runtime.getRuntime().exec(cmd);
    }

    void run() {}
}
`,
    });
    await index();
    const result = tracer.trace({
      file: 'src/demo/Controller.java',
      line: lineOf('src/demo/Controller.java', 'exec(cmd)'),
      cwe: 'CWE-78',
    });
    // The constructor is the code that runs, so a sink in it is reachable from
    // the route that writes `new Worker(cmd)`. Before the constructor was bound,
    // this line answered `not_analysed` although the route plainly executes it.
    expect(result.state).toBe('exploitable');
    expect(result.path.length).toBeGreaterThan(0);

    // A chained `new Worker(cmd).run()` is two calls, and both must resolve: the
    // creation to the constructor and the outer call to the method. Folding the
    // chain into `new Worker.run` left neither bound.
    const fns = [...graph.fns.values()];
    const callees = new Set(graph.callEdges.map((edge) => edge.callee));
    expect(callees.has(fns.find((fn) => fn.qname === 'Worker.Worker')?.id ?? '')).toBe(true);
    expect(callees.has(fns.find((fn) => fn.qname === 'Worker.run')?.id ?? '')).toBe(true);
  });

  it('treats `main` and its args as an entry path into a process spawn', async () => {
    writeRepo({ 'src/Tool.java': MAIN_APP });
    await index();
    const result = tracer.trace({ file: 'src/Tool.java', line: lineOf('src/Tool.java', 'new ProcessBuilder'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.sink?.kind).toBe('command_exec');
    expect(graph.entries.some((entry) => entry.kind === 'cli')).toBe(true);
  });

  it('reaches a constant-argument sink without claiming a taint path', async () => {
    writeRepo({ 'src/OrderController.java': SPRING_CONTROLLER });
    await index();
    const result = tracer.trace({ file: 'src/OrderController.java', line: lineOf('src/OrderController.java', "exec(\"ls -la\")"), cwe: 'CWE-78' });
    expect(result.state).toBe('reachable');
    expect(result.evidence).toBe('callgraph');
  });

  it('denies a method no entry point reaches', async () => {
    writeRepo({
      'src/Hash.java': CRYPTO,
      'src/OrderController.java': SPRING_CONTROLLER,
      'src/Unused.java': `public class Unused {
    public Object probe() throws Exception {
        return java.security.MessageDigest.getInstance("MD5");
    }
}
`,
    });
    await index();
    const result = tracer.trace({ file: 'src/Unused.java', line: lineOf('src/Unused.java', 'getInstance'), cwe: 'CWE-327' });
    expect(result.state).toBe('unreachable');
    expect(result.path).toHaveLength(0);
  });

  it('never lets a graph path reach the contract as exploitable', async () => {
    writeRepo({ 'src/OrderController.java': SPRING_CONTROLLER });
    await index();
    const trace = tracer.trace({ file: 'src/OrderController.java', line: lineOf('src/OrderController.java', 'stmt.executeQuery'), cwe: 'CWE-89' });
    expect(trace.state).toBe('exploitable');
    // The graph's strongest word is a taint path. The contract's `exploitable`
    // needs an executed check, so the adapter marks this reachable-with-sink and
    // the resolver settles it at `reachable`.
    const answer = reachabilityFromTrace(trace, 'analysis_test');
    expect(answer.status).toBe('analysed');
    if (answer.status === 'analysed') {
      expect(answer.reachable).toBe(true);
      expect(answer.sinkConfirmed).toBe(true);
      expect(answer.path.length).toBeGreaterThan(0);
    }
  });
});

/**
 * Three cases a reviewer found by reading the diff, kept as tests so the
 * reasoning cannot silently regress.
 */
describe.skipIf(!HAS_SQLITE)('Java reachability across the awkward shapes', () => {
  it('binds a call to a helper in another package through its import, not by file name', async () => {
    // Two classes called Helper, and the handler imports the second one. A
    // simple-name match would bind whichever file was indexed first, which is
    // an edge in one direction and a lost edge in the other.
    writeRepo({
      'src/demo/Controller.java': `package demo;

import org.springframework.web.bind.annotation.*;
import demo.helpers.Helper;

@RestController
public class Controller {
    @GetMapping("/go")
    public String go(@RequestParam String cmd) {
        return Helper.run(cmd);
    }
}
`,
      'src/demo/helpers/Helper.java': `package demo.helpers;

public class Helper {
    public static String run(String cmd) {
        Runtime.getRuntime().exec(cmd);
        return "ok";
    }
}
`,
      'src/demo/Helper.java': `package demo;

public class Helper {
    public static String run(String cmd) {
        return "not the one that was imported";
    }
}
`,
    });
    await index();
    const imported = tracer.trace({ file: 'src/demo/helpers/Helper.java', line: lineOf('src/demo/helpers/Helper.java', 'Runtime.getRuntime'), cwe: 'CWE-78' });
    // The handler calls it, so a denial here would be a claim about our
    // coverage dressed up as a claim about the code. The edge is the proof:
    // the value crosses the import and reaches the sink.
    expect(imported.state).toBe('exploitable');
    expect(imported.path[0]?.function).toBe('Controller.go');

    const sibling = tracer.trace({ file: 'src/demo/Helper.java', line: lineOf('src/demo/Helper.java', 'public static String run'), cwe: 'CWE-78' });
    expect(sibling.state).not.toBe('exploitable');
  });

  it('binds a same-package call that has no import at all', async () => {
    writeRepo({
      'src/demo/Controller.java': `package demo;

import org.springframework.web.bind.annotation.*;

@RestController
public class Controller {
    @GetMapping("/go")
    public String go(@RequestParam String cmd) {
        return Helper.run(cmd);
    }
}
`,
      'src/demo/Helper.java': `package demo;

public class Helper {
    public static String run(String cmd) {
        Runtime.getRuntime().exec(cmd);
        return "ok";
    }
}
`,
    });
    await index();
    const result = tracer.trace({ file: 'src/demo/Helper.java', line: lineOf('src/demo/Helper.java', 'Runtime.getRuntime'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
  });

  it('does not bind an import the repository does not define', async () => {
    writeRepo({
      'src/demo/Controller.java': `package demo;

import org.springframework.web.bind.annotation.*;
import com.vendor.util.Helper;

@RestController
public class Controller {
    @GetMapping("/go")
    public String go(@RequestParam String cmd) {
        return Helper.run(cmd);
    }
}
`,
      // A repo file whose last two package segments happen to match the
      // external import. Binding it would invent a path we never walked.
      'src/app/util/Helper.java': `package app.util;

public class Helper {
    public static String run(String cmd) {
        Runtime.getRuntime().exec(cmd);
        return "not the one that was imported";
    }
}
`,
    });
    await index();
    const result = tracer.trace({ file: 'src/app/util/Helper.java', line: lineOf('src/app/util/Helper.java', 'Runtime.getRuntime'), cwe: 'CWE-78' });
    // The resolver declining to bind an external import must not turn into an
    // absence claim: Controller calls Helper.run on `com.vendor.util.Helper`, and
    // an unresolved site that names `run` as a candidate means the absence of a
    // path is not established. This is what a wrong binding fails on — bind that
    // import to this file and the answer becomes `exploitable`.
    expect(result.state).toBe('not_analysed');
    expect(result.reason).toMatch(/could not be resolved/);
    expect(result.reason).toMatch(/Controller\.java:\d+/);

    // And the document carries one of the contract's six states, with the tracer's
    // reason as its support — `unknown`, not a seventh state invented for this case.
    const reachability = reachabilityFromTrace(result, 'java-test-analysis');
    expect(reachability.status).toBe('inconclusive');
    const verdict = j0Verdict(reachability);
    expect(verdict.verdict).toBe('unknown');
    expect(verdict.evidence?.some((entry) => entry.ref.includes('could not be resolved'))).toBe(true);
  });

  it('binds a nested type to the file of the class that holds it', async () => {
    writeRepo({
      'src/demo/Controller.java': `package demo;

import org.springframework.web.bind.annotation.*;
import demo.Outer.Inner;

@RestController
public class Controller {
    @GetMapping("/go")
    public String go(@RequestParam String cmd) {
        return Inner.run(cmd);
    }
}
`,
      'src/demo/Outer.java': `package demo;

public class Outer {
    public static class Inner {
        public static String run(String cmd) {
            Runtime.getRuntime().exec(cmd);
            return "ok";
        }
    }
}
`,
    });
    await index();
    const result = tracer.trace({ file: 'src/demo/Outer.java', line: lineOf('src/demo/Outer.java', 'Runtime.getRuntime'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
  });

  it('does not let a nested class shadow a sibling top-level type', async () => {
    writeRepo({
      'src/demo/Controller.java': `package demo;

import org.springframework.web.bind.annotation.*;

@RestController
public class Controller {
    @GetMapping("/go")
    public String go(@RequestParam String cmd) {
        return Helper.run(cmd);
    }
}
`,
      // `Base.java` sorts before `Helper.java` and holds a nested `Helper`.
      'src/demo/Base.java': `package demo;

public class Base {
    public static class Helper {
        public static String run(String cmd) {
            return "the nested one";
        }
    }
}
`,
      'src/demo/Helper.java': `package demo;

public class Helper {
    public static String run(String cmd) {
        Runtime.getRuntime().exec(cmd);
        return "the top-level one";
    }
}
`,
    });
    await index();
    const result = tracer.trace({ file: 'src/demo/Helper.java', line: lineOf('src/demo/Helper.java', 'Runtime.getRuntime'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
  });

  it('records a call that appears in an if condition', async () => {
    writeRepo({
      'src/demo/Guard.java': `package demo;

import org.springframework.web.bind.annotation.*;

@RestController
public class Guard {
    private boolean launch(String cmd) {
        Runtime.getRuntime().exec(cmd);
        return true;
    }

    @GetMapping("/guard")
    public String guard(@RequestParam String cmd) {
        if (launch(cmd)) {
            return "ran";
        }
        return "no";
    }
}
`,
    });
    await index();
    const result = tracer.trace({ file: 'src/demo/Guard.java', line: lineOf('src/demo/Guard.java', 'Runtime.getRuntime'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
  });
});

/**
 * The JVM model the Java pack shares with Kotlin and Scala, checked from Java's
 * side: `parse/jvm.ts` decides these, so a change there has to show up in all
 * three languages or not at all.
 */
describe.skipIf(!HAS_SQLITE)('the JVM model shared with Kotlin and Scala', () => {
  it('reads a Jakarta REST verb and its @Path as one route', async () => {
    writeRepo({
      'src/demo/ItemResource.java': `package demo;

import jakarta.ws.rs.*;
import jakarta.ws.rs.core.MediaType;

@Path("/items")
public class ItemResource {
    @GET
    @Path("/run")
    public String run(@QueryParam("cmd") String cmd) throws Exception {
        Runtime.getRuntime().exec(cmd);
        return "ok";
    }
}
`,
    });
    await index();
    // Spring puts the path in the mapping annotation; Jakarta REST carries it in
    // a separate `@Path`, and a route without it would be a handler with the
    // class prefix alone.
    expect(graph.entries.map((entry) => entry.detail)).toContain('jaxrs GET /items/run');
    const result = tracer.trace({ file: 'src/demo/ItemResource.java', line: lineOf('src/demo/ItemResource.java', 'exec(cmd)'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
  });

  it('does not read a `@GET` from a library that is not Jakarta REST as a route', async () => {
    writeRepo({
      'src/demo/Plain.java': `package demo;

public class Plain {
    @GET
    public String notARoute() {
        return "no";
    }
}
`,
    });
    await index();
    // `@GET` is four characters and any library may define it. An entry point we
    // invent is a finding that reads `reachable` on evidence we never read.
    expect(graph.entries.filter((entry) => entry.file === 'src/demo/Plain.java')).toHaveLength(0);
  });
});

describe.skipIf(!HAS_SQLITE)('an index written before the record shape changed', () => {
  it('is reparsed rather than reused, so the package index is not empty', async () => {
    writeRepo({
      'src/demo/Controller.java': `package demo;

import org.springframework.web.bind.annotation.*;

@RestController
public class Controller {
    @GetMapping("/go")
    public String go(@RequestParam String cmd) {
        return Helper.run(cmd);
    }
}
`,
      'src/demo/Helper.java': `package demo;

public class Helper {
    public static String run(String cmd) {
        Runtime.getRuntime().exec(cmd);
        return "ok";
    }
}
`,
    });
    const dbPath = path.join(root, '.arniko', 'graph.db');
    await buildIndex({ root, dbPath, full: true });

    // A database written before the record shape changed: the rows are there and
    // match by SHA, and the meta row the new field depends on does not exist at
    // all — which is the case the fix is about.
    // `node:sqlite` is a builtin Vite does not resolve, so it is required the
    // way the store requires it.
    const { DatabaseSync } = createRequire(import.meta.url)('node:sqlite') as typeof import('node:sqlite');
    const legacy = new DatabaseSync(dbPath);
    try {
      legacy.prepare("DELETE FROM meta WHERE key = 'record_version'").run();
    } finally {
      legacy.close();
    }

    const rebuild = await buildIndex({ root, dbPath });
    expect(rebuild.incremental).toBe(false);
    expect(rebuild.reparsed).toBe(2);
  });
});
