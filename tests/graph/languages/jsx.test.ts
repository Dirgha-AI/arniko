/**
 * JSX language boundary (SEM-LANG-042).
 *
 * The claim this file checks is the declared JSX boundary: `.jsx` has its own
 * identity and is read by the JavaScript grammar and extractor, never silently
 * folded into the JavaScript identity. The corpus proves grammar and source
 * and span identity, a cross-file call from an explicit import, and the
 * explicit states: a tree with no entry point is `not_analysed`, and malformed
 * JSX is a parse failure, never an empty file.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { buildIndex, walkRepository } from '../../../src/graph/indexer.js';
import { identityForFile, languageIdentity } from '../../../src/graph/language-identity.js';
import { languageReport, languageStatus } from '../../../src/graph/language-maturity.js';
import { parseTsFile } from '../../../src/graph/parse/typescript.js';
import { GraphStore, sqliteAvailable } from '../../../src/graph/store.js';
import { Tracer } from '../../../src/graph/trace.js';
import type { Graph } from '../../../src/graph/types.js';

const HAS_SQLITE = sqliteAvailable();
const dirs: string[] = [];

function workspace(files: Record<string, string>): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-jsx-'));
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

async function index(root: string): Promise<{ graph: Graph; tracer: Tracer; census: Awaited<ReturnType<typeof buildIndex>> }> {
  const dbPath = path.join(root, '.arniko', 'graph.db');
  fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  const result = await buildIndex({ root, dbPath, full: true });
  const store = new GraphStore(dbPath);
  try {
    const graph = store.loadGraph(root);
    return { graph, tracer: new Tracer(graph), census: result };
  } finally {
    store.close();
  }
}

afterEach(() => {
  while (dirs.length > 0) fs.rmSync(dirs.pop()!, { recursive: true, force: true });
});

const PANEL = `import { exec } from 'node:child_process';
import React from 'react';

export function Panel({ query }) {
  const run = () => exec(\`ls \${query}\`);
  return <div className="panel">{query}<button onClick={run}>Run</button></div>;
}
`;

const LEGACY = `import React from 'react';

export class Legacy extends React.Component {
  render() {
    return <div className="legacy">hi</div>;
  }
}
`;

const HANDLER = `import { exec } from 'node:child_process';

export default function handler(req, res) {
  exec(\`ls \${req.query.cmd}\`);
  res.end('ok');
}
`;

const ROUTE = `import express from 'express';
import { runJsx } from './run.jsx';

const app = express();

app.post('/run', (req, res) => {
  runJsx(req.query.cmd);
  res.send('ok');
});
`;

const RUN = `import { exec } from 'node:child_process';

export function runJsx(cmd) {
  exec(\`ls \${cmd}\`);
  return <div>{cmd}</div>;
}
`;

describe('the JSX identity and maturity declaration', () => {
  it('gives .jsx its own identity while binding it to the JavaScript grammar', () => {
    const identity = languageIdentity('jsx');
    expect(identity?.id).toBe('jsx');
    expect(identity?.lang).toBe('js');
    expect(identity?.reader).toBe('extractor');
    expect(identity?.grammar).toBe('tree-sitter-javascript');
    expect(identity?.extensions).toEqual(['.jsx']);
    expect(identityForFile('src/Panel.jsx')?.id).toBe('jsx');
    expect(identityForFile('src/app.js')?.id).toBe('javascript');
    expect(identityForFile('src/app.tsx')?.id).toBe('typescript');
    expect(languageIdentity('javascript')?.extensions).toEqual(['.js', '.mjs', '.cjs']);
  });

  it('declares the proven capabilities and the limits, including the cross-file boundary', () => {
    const status = languageStatus('jsx');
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
    expect(limits).toContain('never silently folded into JavaScript');
    expect(limits).toContain('explicit import of a `.jsx` module');
    expect(status?.maturity?.conformance).toContain('tests/graph/languages/jsx.test.ts');
    expect(languageReport().languages.find((language) => language.id === 'jsx')?.maturity).toBe('declared');
  });
});

describe('the JSX extractor corpus', () => {
  it('reads a component with exact function, call, sink and import spans', async () => {
    const parsed = await parseTsFile('Panel.jsx', PANEL, 'js');
    expect(parsed.parseError).toBeUndefined();
    const panel = parsed.functions.find((fn) => fn.qname === 'Panel');
    expect(panel?.startLine).toBe(lineIn(PANEL, 'export function Panel'));
    expect(panel?.endLine).toBe(lineIn(PANEL, '</div>;') + 1);
    expect(panel?.exported).toBe(true);
    expect(parsed.functions.find((fn) => fn.qname === 'Panel.run')?.startLine).toBe(lineIn(PANEL, 'exec('));
    expect(parsed.calls.map((call) => call.calleeText)).toContain('exec');
    const sink = parsed.sinks.find((entry) => entry.kind === 'command_exec');
    expect(sink?.cwe).toBe('CWE-78');
    expect(sink?.line).toBe(lineIn(PANEL, 'exec('));
    expect(sink?.dynamic).toBe(true);
    expect(parsed.imports.map((entry) => entry.source).sort()).toEqual(['node:child_process', 'react']);
  });

  it('reads a class component and its render method with their spans', async () => {
    const parsed = await parseTsFile('Legacy.jsx', LEGACY, 'js');
    expect(parsed.parseError).toBeUndefined();
    const legacy = parsed.classes.find((decl) => decl.name === 'Legacy');
    expect(legacy?.bases).toEqual(['React.Component']);
    expect(legacy?.startLine).toBe(lineIn(LEGACY, 'export class Legacy'));
    expect(legacy?.endLine).toBe(LEGACY.split('\n').length - 1);
    const render = parsed.functions.find((fn) => fn.qname === 'Legacy.render');
    expect(render?.kind).toBe('method');
    expect(render?.className).toBe('Legacy');
    expect(render?.startLine).toBe(lineIn(LEGACY, 'render()'));
    expect(render?.endLine).toBe(lineIn(LEGACY, 'return <div') + 1);
  });

  it('reports malformed JSX as a parse error, never as an empty parse', async () => {
    const parsed = await parseTsFile('Broken.jsx', 'export function Broken() { return <div><span></div>; }\n', 'js');
    expect(parsed.parseError).toBeDefined();
  });
});

describe.skipIf(!HAS_SQLITE)('JSX in the graph', () => {
  it('counts a .jsx file as modelled under the JavaScript binding', () => {
    const root = workspace({ 'Panel.jsx': PANEL });
    const walk = walkRepository(root);
    expect(walk.modelled.map((file) => `${file.path}:${file.lang}`)).toEqual(['Panel.jsx:js']);
    expect(walk.unanalysed).toEqual([]);
  });

  it('proves a taint path from a Next.js JSX route handler to a command sink', async () => {
    const root = workspace({ 'pages/api/run.jsx': HANDLER });
    const { graph, tracer } = await index(root);
    const entry = graph.entries.find((item) => item.file === 'pages/api/run.jsx');
    expect(entry?.kind).toBe('http');
    expect(entry?.detail).toBe('nextjs handler /api/run');
    expect(entry?.paramsTainted).toBe(true);
    const result = tracer.trace({ file: 'pages/api/run.jsx', line: lineIn(HANDLER, 'exec('), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.evidence).toBe('taint');
    expect(result.sink?.kind).toBe('command_exec');
  });

  it('binds a cross-file call into a .jsx module from an explicit import', async () => {
    const root = workspace({ 'app.js': ROUTE, 'run.jsx': RUN });
    const { tracer } = await index(root);
    const result = tracer.trace({ file: 'run.jsx', line: lineIn(RUN, 'exec('), cwe: 'CWE-78' });
    expect(result.state).toBe('exploitable');
    expect(result.path.map((hop) => `${hop.file}:${hop.function}`)).toEqual([
      'app.js:POST /run',
      'run.jsx:runJsx',
      'run.jsx:runJsx',
    ]);
  });

  it('answers not_analysed with an unknown reason when a JSX tree has no entry point', async () => {
    const root = workspace({ 'Panel.jsx': PANEL });
    const { graph, tracer } = await index(root);
    expect(graph.entries).toEqual([]);
    const result = tracer.trace({ file: 'Panel.jsx', line: lineIn(PANEL, 'exec('), cwe: 'CWE-78' });
    expect(result.state).toBe('not_analysed');
    expect(result.reason.startsWith('unknown:')).toBe(true);
    expect(result.reason).toContain('no entry point');
  });

  it('reports malformed JSX as a parse failure in the census, not as an indexed file', async () => {
    const root = workspace({
      'app.js': `import express from 'express';\nconst app = express();\napp.get('/ok', (req, res) => res.send('ok'));\n`,
      'pages/api/broken.jsx': 'export function Broken() { return <div><span></div>; }\n',
    });
    const { census } = await index(root);
    expect(census.stats.parseErrors).toBe(1);
    expect(census.census.notAnalysed).toContainEqual({
      reason: 'parse_failure',
      files: ['pages/api/broken.jsx'],
      count: 1,
    });
  });
});
