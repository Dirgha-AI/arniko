/**
 * Java language boundary (SEM-LANG-011).
 *
 * The claim this file checks is the declared Java boundary: the identity maps
 * `.java` to the Java grammar and extractor, the maturity record names what the
 * corpus proves and what it does not claim, and the corpus holds class and
 * method spans, Spring and servlet entries, a cross-file call bound through an
 * import, a constant-argument sink reported reachable, an unreachable method
 * and a parse failure.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { buildIndex, walkRepository } from '../../../src/graph/indexer.js';
import { identityForFile, languageIdentity } from '../../../src/graph/language-identity.js';
import { languageReport, languageStatus } from '../../../src/graph/language-maturity.js';
import { parseJavaFile } from '../../../src/graph/parse/java.js';
import { GraphStore, sqliteAvailable } from '../../../src/graph/store.js';
import { Tracer } from '../../../src/graph/trace.js';
import type { Graph } from '../../../src/graph/types.js';

const HAS_SQLITE = sqliteAvailable();
const dirs: string[] = [];

function workspace(files: Record<string, string>): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-java-'));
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

const CONTROLLER = `package demo;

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

const MAIN_APP = `public class Tool {
    public static void main(String[] args) throws Exception {
        new ProcessBuilder(args[0]).start();
    }
}
`;

const HELPER = `package demo.helpers;

public class Helper {
    public static String run(String cmd) {
        Runtime.getRuntime().exec(cmd);
        return "ok";
    }
}
`;

const DECOY = `package demo;

public class Helper {
    public static String run(String cmd) {
        Runtime.getRuntime().exec(cmd);
        return "not the one that was imported";
    }
}
`;

const CALLER = `package demo;

import org.springframework.web.bind.annotation.*;
import demo.helpers.Helper;

@RestController
public class Controller {
    @GetMapping("/go")
    public String go(@RequestParam String cmd) {
        return Helper.run(cmd);
    }
}
`;

const UNUSED = `public class Unused {
    public Object probe() throws Exception {
        return java.security.MessageDigest.getInstance("MD5");
    }
}
`;

describe('the Java identity and maturity declaration', () => {
  it('maps .java to the Java grammar and extractor', () => {
    const identity = languageIdentity('java');
    expect(identity?.id).toBe('java');
    expect(identity?.lang).toBe('java');
    expect(identity?.reader).toBe('extractor');
    expect(identity?.grammar).toBe('tree-sitter-java');
    expect(identity?.extensions).toEqual(['.java']);
    expect(identityForFile('src/OrderController.java')?.id).toBe('java');
    expect(identityForFile('src/App.kt')?.id).toBe('kotlin');
  });

  it('declares the proven capabilities and the limits named in the boundary', () => {
    const status = languageStatus('java');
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
    expect(limits).toContain('import');
    expect(limits).toContain('constant-argument sink');
    expect(limits).toContain('Reflection');
    expect(status?.maturity?.conformance).toContain('tests/graph/languages/java.test.ts');
    expect(languageReport().languages.find((language) => language.id === 'java')?.maturity).toBe('declared');
  });
});

describe('the Java extractor corpus', () => {
  it('reads a Spring controller as routes with class, method and sink spans', async () => {
    const parsed = await parseJavaFile('src/OrderController.java', CONTROLLER);
    expect(parsed.parseError).toBeUndefined();
    const controller = parsed.classes.find((decl) => decl.name === 'OrderController');
    expect(controller?.startLine).toBe(lineIn(CONTROLLER, '@RestController'));
    expect(controller?.endLine).toBe(CONTROLLER.split('\n').length - 1);
    const list = parsed.functions.find((fn) => fn.qname === 'OrderController.list');
    expect(list?.kind).toBe('method');
    expect(list?.className).toBe('OrderController');
    expect(list?.startLine).toBe(lineIn(CONTROLLER, '@GetMapping'));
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
    expect(parsed.imports.map((entry) => entry.source)).toEqual(
      expect.arrayContaining(['org.springframework.web.bind.annotation', 'java.io', 'java.sql']),
    );
  });

  it('reports malformed Java as a parse error, never as an empty parse', async () => {
    const parsed = await parseJavaFile('src/Broken.java', 'public class Broken {\n    void run( {\n}\n');
    expect(parsed.parseError).toBeDefined();
  });
});

describe.skipIf(!HAS_SQLITE)('Java in the graph', () => {
  it('counts a .java file as modelled and proves a handler taint path to the SQL sink', async () => {
    const root = workspace({ 'src/OrderController.java': CONTROLLER });
    const walk = walkRepository(root);
    expect(walk.modelled.map((file) => `${file.path}:${file.lang}`)).toEqual(['src/OrderController.java:java']);
    const { graph, tracer } = await index(root);
    expect(graph.entries.map((entry) => entry.detail)).toEqual(
      expect.arrayContaining(['spring GET /orders', 'spring POST /run']),
    );
    const result = tracer.trace({
      file: 'src/OrderController.java',
      line: lineIn(CONTROLLER, 'stmt.executeQuery'),
      cwe: 'CWE-89',
    });
    expect(result.state).toBe('exploitable');
    expect(result.evidence).toBe('taint');
    expect(result.path[0]?.via).toBe('entry');
  });

  it('reports a constant-argument sink reachable and an uncalled method unreachable', async () => {
    const root = workspace({ 'src/OrderController.java': CONTROLLER, 'src/Unused.java': UNUSED });
    const { tracer } = await index(root);
    const safe = tracer.trace({
      file: 'src/OrderController.java',
      line: lineIn(CONTROLLER, 'exec("ls -la")'),
      cwe: 'CWE-78',
    });
    expect(safe.state).toBe('reachable');
    expect(safe.evidence).toBe('callgraph');
    const unused = tracer.trace({
      file: 'src/Unused.java',
      line: lineIn(UNUSED, 'getInstance'),
      cwe: 'CWE-327',
    });
    expect(unused.state).toBe('unreachable');
    expect(unused.path).toHaveLength(0);
  });

  it('treats main and its args as an entry path into a process spawn', async () => {
    const root = workspace({ 'src/Tool.java': MAIN_APP });
    const { graph, tracer } = await index(root);
    expect(graph.entries.some((entry) => entry.kind === 'cli')).toBe(true);
    const result = tracer.trace({
      file: 'src/Tool.java',
      line: lineIn(MAIN_APP, 'new ProcessBuilder'),
      cwe: 'CWE-78',
    });
    expect(result.state).toBe('exploitable');
    expect(result.sink?.kind).toBe('command_exec');
  });

  it('binds a call through its import, not through a same-named class in another package', async () => {
    const root = workspace({
      'src/demo/Controller.java': CALLER,
      'src/demo/helpers/Helper.java': HELPER,
      'src/demo/Helper.java': DECOY,
    });
    const { graph, tracer } = await index(root);
    expect(graph.stats.byLang['java']).toBe(3);
    const imported = tracer.trace({
      file: 'src/demo/helpers/Helper.java',
      line: lineIn(HELPER, 'Runtime.getRuntime'),
      cwe: 'CWE-78',
    });
    expect(imported.state).toBe('exploitable');
    expect(imported.path[0]?.function).toBe('Controller.go');
    const decoy = tracer.trace({
      file: 'src/demo/Helper.java',
      line: lineIn(DECOY, 'Runtime.getRuntime'),
      cwe: 'CWE-78',
    });
    expect(decoy.state).toBe('unreachable');
  });
});
