/**
 * Python chains and constructors in the code graph.
 *
 * Two shapes the 32-repository study met in real code:
 *
 * - a call whose receiver is itself a call: `open(sys.argv[1]).read()`,
 *   `dict(*a, **ka).items()`, `result[0].lstrip().startswith(...)`. The parser
 *   used to drop the call node from the chain, so the resolver saw a bare
 *   `read`/`items`/`startswith` and could not tell a library value from a
 *   repository object;
 * - `cls(...)` inside a `@classmethod`, which builds an instance of the class
 *   itself the way `Cache(...)` does — a constructor, not a call through a
 *   value that could reach any function in the repository.
 */

import { afterEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { parsePyFile } from '../../src/graph/parse/python.js';
import { buildIndex } from '../../src/graph/indexer.js';
import { GraphStore, sqliteAvailable } from '../../src/graph/store.js';
import { Tracer } from '../../src/graph/trace.js';
import type { Graph } from '../../src/graph/types.js';

const HAS_SQLITE = sqliteAvailable();
const roots: string[] = [];

afterEach(() => {
  while (roots.length > 0) fs.rmSync(roots.pop() as string, { recursive: true, force: true });
});

function lineIn(source: string, needle: string): number {
  const index = source.split('\n').findIndex((entry) => entry.includes(needle));
  if (index === -1) throw new Error(`no line containing ${needle}`);
  return index + 1;
}

async function indexFiles(files: Record<string, string>): Promise<{ graph: Graph; tracer: Tracer }> {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-py-chain-'));
  roots.push(root);
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(root, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content);
  }
  const dbPath = path.join(root, '.arniko', 'graph.db');
  fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  await buildIndex({ root, dbPath, full: true });
  const store = new GraphStore(dbPath);
  let graph: Graph;
  try {
    graph = store.loadGraph(root);
  } finally {
    store.close();
  }
  return { graph, tracer: new Tracer(graph) };
}

describe('a Python call whose receiver is a call', () => {
  const SOURCE = `import sys

def load():
    return open(sys.argv[1]).read()

def items(a, ka):
    return dict(*a, **ka).items()

def check(result):
    return result[0].lstrip().startswith("x")
`;

  it('keeps the call in the chain, with its arguments elided', async () => {
    const parsed = await parsePyFile('app/util.py', SOURCE);
    const byLine = new Map(parsed.calls.map((call) => [call.line, call]));
    expect(byLine.get(lineIn(SOURCE, 'open(sys.argv[1])'))?.calleeText).toBe('open(…).read');
    expect(byLine.get(lineIn(SOURCE, 'dict(*a'))?.calleeText).toBe('dict(…).items');
    expect(byLine.get(lineIn(SOURCE, 'lstrip()'))?.calleeText).toBe('result[...].lstrip(…).startswith');
  });

  it('names the call as the root and the method as the property', async () => {
    const parsed = await parsePyFile('app/util.py', SOURCE);
    const read = parsed.calls.find((call) => call.calleeText === 'open(…).read');
    expect(read?.root).toBe('open(…)');
    expect(read?.prop).toBe('read');
  });
});

describe.skipIf(!HAS_SQLITE)('a Python classmethod that builds an instance with `cls()`', () => {
  it('treats `cls()` as a constructor, not an open call through a value', async () => {
    const source = `from flask import Flask
import os

app = Flask(__name__)


class Cache:
    def __init__(self):
        pass

    @classmethod
    def make(cls):
        return cls()


@app.route("/x")
def index():
    return "ok"


def dead():
    Cache.make()
    os.system("ls")
`;
    const { graph, tracer } = await indexFiles({ 'app/cache.py': source });
    const make = [...graph.fns.values()].find((fn) => fn.file === 'app/cache.py' && fn.name === 'make');
    expect(make).toBeDefined();
    expect(graph.callEdges.some((edge) => edge.callee === make?.id)).toBe(true);
    const result = tracer.trace({ file: 'app/cache.py', line: lineIn(source, 'os.system'), cwe: 'CWE-78' });
    expect(result.state).toBe('unreachable');
  });
});
