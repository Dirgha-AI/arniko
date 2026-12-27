/**
 * C function-pointer fields in the code graph.
 *
 * A struct field that holds a function pointer is a call site the graph can
 * place only when some assignment in the repository points it at a function:
 *
 * - `ops->read = my_read; ops->read(cmd)` runs `my_read`, so the call gets an
 *   edge to it and a value passed through the field reaches its sink;
 * - `ops->write(cmd)` where no assignment ever points `write` at a repository
 *   function can only run library code. Reading it as an open call through a
 *   value made every absence claim in the file `unknown`.
 */

import { afterEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildIndex } from '../../src/graph/indexer.js';
import { GraphStore, sqliteAvailable } from '../../src/graph/store.js';
import { Tracer } from '../../src/graph/trace.js';
import type { FuncRec, Graph } from '../../src/graph/types.js';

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
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-c-field-'));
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

function fnNamed(graph: Graph, file: string, name: string): FuncRec {
  const fn = [...graph.fns.values()].find((entry) => entry.file === file && entry.name === name);
  if (!fn) throw new Error(`no function ${name} in ${file}`);
  return fn;
}

describe.skipIf(!HAS_SQLITE)('a C function-pointer field', () => {
  it('follows the field to the function an assignment points it at', async () => {
    const source = `#include <stdlib.h>

struct ops { int (*read)(char *); int (*write)(char *); };

static int my_read(char *cmd) { return system(cmd); }

int run(struct ops *ops, char *cmd) {
    ops->read = my_read;
    return ops->read(cmd);
}

int main(int argc, char **argv) {
    struct ops ops;
    return run(&ops, argv[1]);
}
`;
    const { graph, tracer } = await indexFiles({ 'src/main.c': source });
    const read = fnNamed(graph, 'src/main.c', 'my_read');
    expect(graph.callEdges.some((edge) => edge.callee === read.id)).toBe(true);
    const result = tracer.trace({ file: 'src/main.c', line: lineIn(source, 'system(cmd)'), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
  });

  it('treats a field no assignment points at a repository function as library code', async () => {
    const source = `#include <stdlib.h>

struct ops { int (*write)(char *); };

int dead(struct ops *ops, char *cmd) {
    ops->write(cmd);
    return system(cmd);
}

int main(void) { return 0; }
`;
    const { tracer } = await indexFiles({ 'src/main.c': source });
    const result = tracer.trace({ file: 'src/main.c', line: lineIn(source, 'system(cmd)'), cwe: 'CWE-78' });
    expect(result.state).toBe('unreachable');
  });
});
