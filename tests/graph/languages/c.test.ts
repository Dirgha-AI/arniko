/**
 * C language boundary (SEM-LANG-003).
 *
 * The claim this file checks is the declared C boundary: the identity maps
 * `.c` to the C grammar and extractor, the maturity record names what the
 * corpus proves and what it does not claim, and the corpus holds grammar and
 * source and span identity plus explicit states: a parse failure, an
 * unresolved static call across files, and a proven cross-file call.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { buildIndex, walkRepository } from '../../../src/graph/indexer.js';
import { identityForFile, languageIdentity } from '../../../src/graph/language-identity.js';
import { languageReport, languageStatus } from '../../../src/graph/language-maturity.js';
import { parseCFile } from '../../../src/graph/parse/c.js';
import { GraphStore, sqliteAvailable } from '../../../src/graph/store.js';
import { Tracer } from '../../../src/graph/trace.js';
import type { Graph } from '../../../src/graph/types.js';

const HAS_SQLITE = sqliteAvailable();
const dirs: string[] = [];

function workspace(files: Record<string, string>): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-c-'));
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

const C_SOURCE = `#include <stdio.h>
#include <string.h>

static void copy(const char *src) {
  char buf[16];
  strcpy(buf, src);
  printf(buf);
}

int main(int argc, char **argv) {
  copy(argv[1]);
  return 0;
}
`;

const CALLER = `#include <stdlib.h>
void run_it(const char *cmd) {
  system(cmd);
}
`;

const CALLEE = `void run_it(const char *cmd);
int main(int argc, char **argv) {
  run_it(argv[1]);
  return 0;
}
`;

describe('the C identity and maturity declaration', () => {
  it('maps .c to the C grammar and extractor', () => {
    const identity = languageIdentity('c');
    expect(identity?.id).toBe('c');
    expect(identity?.lang).toBe('c');
    expect(identity?.reader).toBe('extractor');
    expect(identity?.grammar).toBe('tree-sitter-c');
    expect(identity?.extensions).toEqual(['.c']);
    expect(identityForFile('src/main.c')?.id).toBe('c');
    expect(identityForFile('include/lib.h')?.id).toBe('cpp');
  });

  it('declares the proven capabilities and the limits named in the boundary', () => {
    const status = languageStatus('c');
    expect(status?.maturity?.state).toBe('declared');
    expect(status?.maturity?.lifecycle).toBe('extractor');
    expect(status?.maturity?.capabilities).toEqual({
      parse: true,
      functions: true,
      classes: false,
      calls: true,
      imports: true,
      entries: true,
      sinks: true,
      sources: false,
      taint: true,
      crossFile: true,
    });
    const limits = status?.maturity?.limits.join(' ') ?? '';
    expect(limits).toContain('two grammars');
    expect(limits).toContain('static');
    expect(limits).toContain('Preprocessor macros');
    expect(status?.maturity?.conformance).toContain('tests/graph/languages/c.test.ts');
    expect(languageReport().languages.find((language) => language.id === 'c')?.maturity).toBe('declared');
  });
});

describe('the C extractor corpus', () => {
  it('reads functions, calls, sinks and includes with exact spans', async () => {
    const parsed = await parseCFile('main.c', C_SOURCE);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.classes).toEqual([]);
    const copy = parsed.functions.find((fn) => fn.qname === 'copy');
    expect(copy?.kind).toBe('function');
    expect(copy?.startLine).toBe(lineIn(C_SOURCE, 'static void copy'));
    expect(copy?.endLine).toBe(lineIn(C_SOURCE, '}'));
    const main = parsed.functions.find((fn) => fn.qname === 'main');
    expect(main?.exported).toBe(true);
    expect(main?.startLine).toBe(lineIn(C_SOURCE, 'int main'));
    expect(main?.endLine).toBe(C_SOURCE.split('\n').length - 1);
    expect(parsed.calls.map((call) => call.calleeText)).toEqual(expect.arrayContaining(['strcpy', 'printf', 'copy']));
    const buffer = parsed.sinks.find((sink) => sink.kind === 'buffer_overflow');
    expect(buffer?.cwe).toBe('CWE-787');
    expect(buffer?.line).toBe(lineIn(C_SOURCE, 'strcpy('));
    const format = parsed.sinks.find((sink) => sink.kind === 'format_string');
    expect(format?.cwe).toBe('CWE-134');
    expect(format?.line).toBe(lineIn(C_SOURCE, 'printf('));
    expect(parsed.imports.map((entry) => entry.source)).toEqual(['<stdio.h>', '<string.h>']);
  });

  it('reports malformed C as a parse error, never as an empty parse', async () => {
    const parsed = await parseCFile('bad.c', 'int main( { return 0; }\n');
    expect(parsed.parseError).toBeDefined();
  });
});

describe.skipIf(!HAS_SQLITE)('C in the graph', () => {
  it('counts a .c file as modelled and proves a taint path from main to strcpy', async () => {
    const root = workspace({ 'main.c': C_SOURCE });
    const walk = walkRepository(root);
    expect(walk.modelled.map((file) => `${file.path}:${file.lang}`)).toEqual(['main.c:c']);
    const { graph, tracer } = await index(root);
    const entry = graph.entries.find((item) => item.file === 'main.c');
    expect(entry?.kind).toBe('cli');
    expect(entry?.paramsTainted).toBe(true);
    const result = tracer.trace({ file: 'main.c', line: lineIn(C_SOURCE, 'strcpy('), cwe: 'CWE-120' });
    expect(result.state).toBe('exploitable');
    expect(result.evidence).toBe('taint');
  });

  it('binds a call to a function defined in a sibling .c file and proves the path', async () => {
    const root = workspace({ 'a.c': CALLER, 'b.c': CALLEE });
    const { tracer } = await index(root);
    const result = tracer.trace({ file: 'a.c', line: lineIn(CALLER, 'system('), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.path.map((hop) => `${hop.file}:${hop.function}`)).toEqual([
      'b.c:main',
      'a.c:run_it',
      'a.c:run_it',
    ]);
  });

  it('answers not_analysed with an unknown reason when only a static function holds the sink', async () => {
    const root = workspace({
      'a.c': `#include <stdlib.h>\nstatic void secret(const char *cmd) {\n  system(cmd);\n}\n`,
      'b.c': `void secret(const char *cmd);\nint main(int argc, char **argv) {\n  secret(argv[1]);\n  return 0;\n}\n`,
    });
    const { tracer } = await index(root);
    const result = tracer.trace({
      file: 'a.c',
      line: lineIn(`#include <stdlib.h>\nstatic void secret(const char *cmd) {\n  system(cmd);\n}\n`, 'system('),
      cwe: 'CWE-78',
    });
    expect(result.state).toBe('not_analysed');
    expect(result.reason.startsWith('unknown:')).toBe(true);
    expect(result.reason).toContain('secret');
  });
});
