/**
 * C++ language boundary (SEM-LANG-004).
 *
 * The claim this file checks is the declared C++ boundary: the identity maps
 * C++ sources and headers to the C++ grammar and extractor, the maturity
 * record names what the corpus proves and what it does not claim, and the
 * corpus holds class and method spans, a header read with the C++ grammar,
 * cross-file binding through a declared type and an explicit parse failure.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { buildIndex, walkRepository } from '../../../src/graph/indexer.js';
import { identityForFile, languageIdentity } from '../../../src/graph/language-identity.js';
import { languageReport, languageStatus } from '../../../src/graph/language-maturity.js';
import { parseCHeaderFile, parseCppFile } from '../../../src/graph/parse/c.js';
import { GraphStore, sqliteAvailable } from '../../../src/graph/store.js';
import { Tracer } from '../../../src/graph/trace.js';
import type { Graph } from '../../../src/graph/types.js';

const HAS_SQLITE = sqliteAvailable();
const dirs: string[] = [];

function workspace(files: Record<string, string>): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-cpp-'));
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

const CPP_SOURCE = `#include <cstdlib>
#include <cstring>

class Reader {
public:
  void read(const char *src) {
    char buf[16];
    strcpy(buf, src);
  }
};

int main(int argc, char **argv) {
  Reader r;
  r.read(argv[1]);
  return 0;
}
`;

const HEADER = `#pragma once
class Reader {
public:
  void read(const char *src);
};
`;

const READER_CPP = `#include "reader.h"
#include <cstring>
void Reader::read(const char *src) {
  char buf[16];
  strcpy(buf, src);
}
`;

const MAIN_CPP = `#include "reader.h"
int main(int argc, char **argv) {
  Reader r;
  r.read(argv[1]);
  return 0;
}
`;

describe('the C++ identity and maturity declaration', () => {
  it('maps C++ sources and headers to the C++ grammar and extractor', () => {
    const identity = languageIdentity('cpp');
    expect(identity?.id).toBe('cpp');
    expect(identity?.lang).toBe('cpp');
    expect(identity?.reader).toBe('extractor');
    expect(identity?.grammar).toBe('tree-sitter-cpp');
    expect(identity?.extensions).toEqual(expect.arrayContaining(['.cc', '.cpp', '.h', '.hpp']));
    expect(languageIdentity('c++')?.id).toBe('cpp');
    expect(identityForFile('src/reader.cpp')?.id).toBe('cpp');
    expect(identityForFile('include/widget.h')?.id).toBe('cpp');
    expect(identityForFile('src/main.c')?.id).toBe('c');
  });

  it('declares the proven capabilities and the limits named in the boundary', () => {
    const status = languageStatus('cpp');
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
      sources: false,
      taint: true,
      crossFile: true,
    });
    const limits = status?.maturity?.limits.join(' ') ?? '';
    expect(limits).toContain('header');
    expect(limits).toContain('Templates and macros');
    expect(limits).toContain('unresolved');
    expect(status?.maturity?.conformance).toContain('tests/graph/languages/cpp.test.ts');
    expect(languageReport().languages.find((language) => language.id === 'cpp')?.maturity).toBe('declared');
  });
});

describe('the C++ extractor corpus', () => {
  it('reads a class, its method and the main start with exact spans', async () => {
    const parsed = await parseCppFile('reader.cpp', CPP_SOURCE);
    expect(parsed.parseError).toBeUndefined();
    const reader = parsed.classes.find((decl) => decl.name === 'Reader');
    expect(reader?.startLine).toBe(lineIn(CPP_SOURCE, 'class Reader'));
    expect(reader?.endLine).toBe(lineIn(CPP_SOURCE, '};'));
    const read = parsed.functions.find((fn) => fn.qname === 'Reader.read');
    expect(read?.kind).toBe('method');
    expect(read?.className).toBe('Reader');
    expect(read?.startLine).toBe(lineIn(CPP_SOURCE, 'void read'));
    expect(read?.endLine).toBe(lineIn(CPP_SOURCE, '}'));
    const main = parsed.functions.find((fn) => fn.qname === 'main');
    expect(main?.startLine).toBe(lineIn(CPP_SOURCE, 'int main'));
    expect(main?.endLine).toBe(CPP_SOURCE.split('\n').length - 1);
    expect(parsed.calls.map((call) => call.calleeText)).toEqual(expect.arrayContaining(['strcpy', 'r.read']));
    const sink = parsed.sinks.find((entry) => entry.kind === 'buffer_overflow');
    expect(sink?.cwe).toBe('CWE-787');
    expect(sink?.line).toBe(lineIn(CPP_SOURCE, 'strcpy('));
    expect(parsed.imports.map((entry) => entry.source)).toEqual(['<cstdlib>', '<cstring>']);
  });

  it('reads a header with the C++ grammar as a class', async () => {
    const parsed = await parseCHeaderFile('widget.h', 'class Widget {\npublic:\n  void run();\n};\n');
    expect(parsed.parseError).toBeUndefined();
    const widget = parsed.classes.find((decl) => decl.name === 'Widget');
    expect(widget?.startLine).toBe(1);
    expect(widget?.endLine).toBe(4);
  });

  it('reports malformed C++ as a parse error, never as an empty parse', async () => {
    const parsed = await parseCppFile('bad.cpp', 'class { ;\n');
    expect(parsed.parseError).toBeDefined();
  });
});

describe.skipIf(!HAS_SQLITE)('C++ in the graph', () => {
  it('binds a method through its declared type across files and proves the path', async () => {
    const root = workspace({ 'reader.h': HEADER, 'reader.cpp': READER_CPP, 'main.cpp': MAIN_CPP });
    const walk = walkRepository(root);
    expect(walk.modelled.map((file) => `${file.path}:${file.lang}`).sort()).toEqual([
      'main.cpp:cpp',
      'reader.cpp:cpp',
      'reader.h:cpp',
    ]);
    const { graph, tracer } = await index(root);
    expect(graph.stats.byLang['cpp']).toBe(3);
    const entry = graph.entries.find((item) => item.file === 'main.cpp');
    expect(entry?.kind).toBe('cli');
    expect(entry?.paramsTainted).toBe(true);
    const result = tracer.trace({ file: 'reader.cpp', line: lineIn(READER_CPP, 'strcpy('), cwe: 'CWE-120' });
    expect(result.state).toBe('exploitable');
    expect(result.evidence).toBe('taint');
    expect(result.path.map((hop) => `${hop.file}:${hop.function}`)).toEqual([
      'main.cpp:main',
      'reader.cpp:Reader::read',
    ]);
  });
});
