/**
 * Python language boundary (SEM-LANG-020).
 *
 * The claim this file checks is the declared Python boundary: the identity maps
 * `.py` to the Python grammar and extractor, the maturity record names what the
 * corpus proves and what it does not claim, and the corpus holds class and
 * function spans, a Flask route, a cross-file import proven to a shell, a
 * `sys.argv` source, a method answered reachable, an uncalled function
 * answered unreachable, a tree with no entry point answered unknown and a
 * parse failure.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { buildIndex, walkRepository } from '../../../src/graph/indexer.js';
import { identityForFile, languageIdentity } from '../../../src/graph/language-identity.js';
import { languageReport, languageStatus } from '../../../src/graph/language-maturity.js';
import { parsePyFile } from '../../../src/graph/parse/python.js';
import { GraphStore, sqliteAvailable } from '../../../src/graph/store.js';
import { Tracer } from '../../../src/graph/trace.js';
import type { Graph } from '../../../src/graph/types.js';

const HAS_SQLITE = sqliteAvailable();
const dirs: string[] = [];

function workspace(files: Record<string, string>): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-py-'));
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

const APP = `from flask import Flask, request
import subprocess

app = Flask(__name__)

class Handler:
    def handle(self, cmd):
        subprocess.run(cmd, shell=True)

def helper(cmd):
    subprocess.run(cmd, shell=True)

@app.route("/run")
def run_route():
    cmd = request.args.get("cmd")
    subprocess.run(cmd, shell=True)
    return "ok"
`;

const CALLER = `from flask import Flask, request
from runner import run

app = Flask(__name__)

@app.route("/run")
def run_route():
    cmd = request.args.get("cmd")
    run(cmd)
    return "ok"
`;

const RUNNER = `import os

def run(cmd):
    os.system(cmd)
`;

const ARGV = `import subprocess, sys

def main():
    cmd = sys.argv[1]
    subprocess.run(cmd, shell=True)

if __name__ == "__main__":
    main()
`;

const NO_ENTRY = `import subprocess

def helper(cmd):
    subprocess.run(cmd, shell=True)
`;

const SAFE = `from flask import Flask

app = Flask(__name__)

def run_safe():
    subprocess.run("uptime", shell=True)

@app.route("/run")
def run_route():
    run_safe()
    return "ok"
`;

describe('the Python identity and maturity declaration', () => {
  it('maps .py to the Python grammar and extractor', () => {
    const identity = languageIdentity('python');
    expect(identity?.id).toBe('python');
    expect(identity?.lang).toBe('py');
    expect(identity?.reader).toBe('extractor');
    expect(identity?.grammar).toBe('tree-sitter-python');
    expect(identity?.extensions).toEqual(['.py']);
    expect(languageIdentity('py')?.id).toBe('python');
    expect(languageIdentity('python3')?.id).toBe('python');
    expect(identityForFile('app.py')?.id).toBe('python');
    expect(identityForFile('src/App.java')?.id).toBe('java');
  });

  it('declares the proven capabilities and the limits named in the boundary', () => {
    const status = languageStatus('python');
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
    expect(limits).toContain('sys.argv');
    expect(limits).toContain('unreachable');
    expect(limits).toContain('no entry point');
    expect(limits).toContain('dynamic receiver');
    expect(status?.maturity?.conformance).toContain('tests/graph/languages/python.test.ts');
    expect(languageReport().languages.find((language) => language.id === 'python')?.maturity).toBe('declared');
  });
});

describe('the Python extractor corpus', () => {
  it('reads a Flask route, a class method and a function with exact spans', async () => {
    const parsed = await parsePyFile('app.py', APP);
    expect(parsed.parseError).toBeUndefined();
    const handler = parsed.classes.find((decl) => decl.name === 'Handler');
    expect(handler?.startLine).toBe(lineIn(APP, 'class Handler'));
    expect(handler?.endLine).toBe(lineIn(APP, 'subprocess.run(cmd, shell=True)'));
    const method = parsed.functions.find((fn) => fn.qname === 'Handler.handle');
    expect(method?.kind).toBe('method');
    expect(method?.className).toBe('Handler');
    expect(method?.startLine).toBe(lineIn(APP, 'def handle'));
    expect(method?.endLine).toBe(lineIn(APP, 'subprocess.run(cmd, shell=True)'));
    const helper = parsed.functions.find((fn) => fn.qname === 'helper');
    expect(helper?.kind).toBe('function');
    expect(helper?.startLine).toBe(lineIn(APP, 'def helper'));
    expect(helper?.endLine).toBe(lineIn(APP, 'def helper') + 1);
    const route = parsed.functions.find((fn) => fn.qname === 'run_route');
    expect(route?.startLine).toBe(lineIn(APP, 'def run_route'));
    expect(route?.endLine).toBe(APP.split('\n').indexOf('    return "ok"') + 1);
    expect(parsed.routes.map((entry) => `${entry.framework} ${entry.path}`)).toEqual(['flask /run']);
    expect(parsed.routes[0]?.line).toBe(lineIn(APP, 'def run_route'));
    expect(parsed.imports.map((entry) => entry.source)).toEqual(['flask', 'subprocess']);
    const command = parsed.sinks.filter((sink) => sink.kind === 'command_exec');
    expect(command.map((sink) => sink.line)).toEqual([
      lineIn(APP, 'subprocess.run(cmd, shell=True)'),
      lineIn(APP, 'subprocess.run(cmd, shell=True)', 2),
      lineIn(APP, 'subprocess.run(cmd, shell=True)', 3),
    ]);
  });

  it('reports malformed Python as a parse error, never as an empty parse', async () => {
    const parsed = await parsePyFile('bad.py', 'def broken(:\n    pass\n');
    expect(parsed.parseError).toBe('syntax errors present');
  });
});

describe.skipIf(!HAS_SQLITE)('Python in the graph', () => {
  it('counts a .py file as modelled and proves a Flask route to a shell', async () => {
    const root = workspace({ 'app.py': APP });
    const walk = walkRepository(root);
    expect(walk.modelled.map((file) => `${file.path}:${file.lang}`)).toEqual(['app.py:py']);
    const { graph, tracer } = await index(root);
    expect(graph.entries.map((entry) => entry.detail)).toEqual(['flask ROUTE /run']);
    const result = tracer.trace({ file: 'app.py', line: lineIn(APP, 'subprocess.run(cmd, shell=True)', 3), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.evidence).toBe('taint');
    expect(result.path.map((hop) => `${hop.file}:${hop.function}`)).toEqual([
      'app.py:run_route',
      'app.py:run_route',
      'app.py:run_route',
    ]);
  });

  it('reports a constant-argument sink reachable and an uncalled method and function unreachable', async () => {
    const safe = await index(workspace({ 'app.py': SAFE }));
    const literal = safe.tracer.trace({ file: 'app.py', line: lineIn(SAFE, 'subprocess.run'), cwe: 'CWE-78' });
    expect(literal.state).toBe('reachable');
    expect(literal.evidence).toBe('callgraph');
    expect(literal.path.map((hop) => `${hop.file}:${hop.function}`)).toEqual(['app.py:run_route', 'app.py:run_safe']);
    const root = workspace({ 'app.py': APP });
    const { tracer } = await index(root);
    const method = tracer.trace({ file: 'app.py', line: lineIn(APP, 'subprocess.run(cmd, shell=True)'), cwe: 'CWE-78' });
    expect(method.state).toBe('unreachable');
    expect(method.reason).toContain('Handler.handle');
    const helper = tracer.trace({ file: 'app.py', line: lineIn(APP, 'subprocess.run(cmd, shell=True)', 2), cwe: 'CWE-78' });
    expect(helper.state).toBe('unreachable');
    expect(helper.reason).toContain('helper');
    expect(helper.path).toHaveLength(0);
  });

  it('binds an explicit import across files and proves the path', async () => {
    const root = workspace({ 'app.py': CALLER, 'runner.py': RUNNER });
    const { graph, tracer } = await index(root);
    expect(graph.stats.byLang['py']).toBe(2);
    const result = tracer.trace({ file: 'runner.py', line: lineIn(RUNNER, 'os.system'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.path.map((hop) => `${hop.file}:${hop.function}`)).toEqual([
      'app.py:run_route',
      'app.py:run_route',
      'runner.py:run',
      'runner.py:run',
    ]);
  });

  it('proves a sys.argv path and answers not_analysed when the tree has no entry point', async () => {
    const argvRoot = workspace({ 'tool.py': ARGV });
    const argv = await index(argvRoot);
    expect(argv.graph.entries.map((entry) => `${entry.file}:${entry.kind}`)).toEqual(['tool.py:cli']);
    const result = argv.tracer.trace({ file: 'tool.py', line: lineIn(ARGV, 'subprocess.run'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.reason).toContain('sys.argv');
    expect(result.path.map((hop) => `${hop.file}:${hop.function}`)).toEqual(['tool.py:__module', 'tool.py:main']);
    const alone = await index(workspace({ 'alone.py': NO_ENTRY }));
    const unknown = alone.tracer.trace({ file: 'alone.py', line: lineIn(NO_ENTRY, 'subprocess.run'), cwe: 'CWE-78' });
    expect(unknown.state).toBe('not_analysed');
    expect(unknown.reason.startsWith('unknown:')).toBe(true);
    expect(unknown.reason).toContain('no entry point');
  });
});
