/**
 * HTML in the code graph.
 *
 * The claim this file checks is narrower than a language extractor's: an HTML
 * document is markup, not a program. It is read by a native grammar and counted
 * as analysed, but it contributes no function, call, assignment, source, sink
 * or entry, so the graph has nothing to prove or exclude through it. A document
 * the grammar rejects is a parse error, never an empty and apparently clean
 * file.
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildIndex, walkRepository } from '../../../src/graph/indexer.js';
import { LANG_EXTENSIONS, langOf } from '../../../src/graph/languages.js';
import { parseHtmlFile } from '../../../src/graph/parse/html.js';
import type { Graph } from '../../../src/graph/types.js';
import { GraphStore, sqliteAvailable } from '../../../src/graph/store.js';

const HAS_SQLITE = sqliteAvailable();

const PAGE = `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <script src="https://cdn.example.com/app.js"></script>
  </head>
  <body>
    <main id="app"><p>Hello</p></main>
    <script>console.log("inline")</script>
  </body>
</html>
`;
const BROKEN = '<div class=>\n<p>unfinished\n';

let root = '';

beforeEach(() => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-html-'));
  fs.writeFileSync(path.join(root, 'page.html'), PAGE);
  fs.writeFileSync(path.join(root, 'broken.html'), BROKEN);
  fs.writeFileSync(path.join(root, 'partial.htm'), '<p>hi</p>\n');
  fs.writeFileSync(path.join(root, 'strict.xhtml'), '<html><body /></html>\n');
});

afterEach(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

describe('the HTML extractor', () => {
  it('reads a document as markup without inventing code', async () => {
    const parsed = await parseHtmlFile('page.html', PAGE);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.lang).toBe('html');
    expect(parsed.lines).toBe(PAGE.split('\n').length);
    expect(parsed.functions).toEqual([]);
    expect(parsed.calls).toEqual([]);
    expect(parsed.assigns).toEqual([]);
    expect(parsed.returns).toEqual([]);
    expect(parsed.sinks).toEqual([]);
    expect(parsed.control).toEqual([]);
    expect(parsed.routes).toEqual([]);
    expect(parsed.sources).toEqual([]);
    expect(parsed.console).toEqual([]);
    expect(parsed.callbacks).toEqual([]);
  });

  it('reports a syntax error instead of an empty parse', async () => {
    const parsed = await parseHtmlFile('broken.html', BROKEN);
    expect(parsed.parseError).toBeDefined();
    expect(parsed.functions).toEqual([]);
    expect(parsed.sinks).toEqual([]);
  });

  it('accepts a fragment and still records no code', async () => {
    const parsed = await parseHtmlFile('partial.htm', '<p>hi</p>\n');
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.functions).toEqual([]);
    expect(parsed.sinks).toEqual([]);
  });
});

describe('HTML is registered as a native language', () => {
  it('maps `.html` and `.htm` to the html grammar and lists both extensions', () => {
    expect(langOf('public/index.html')).toBe('html');
    expect(langOf('PAGE.HTML')).toBe('html');
    expect(langOf('legacy/page.htm')).toBe('html');
    expect(langOf('strict.xhtml')).toBeNull();
    expect(LANG_EXTENSIONS.html).toEqual(['.html', '.htm']);
  });

  it('files HTML under modelled and leaves XHTML outside the denominator', () => {
    const walk = walkRepository(root);
    expect(walk.modelled.map((file) => file.path).sort()).toEqual(['broken.html', 'page.html', 'partial.htm']);
    expect(walk.unanalysed.filter((entry) => entry.reason === 'language_not_modelled')).toEqual([]);
  });
});

describe.skipIf(!HAS_SQLITE)('HTML in the graph', () => {
  it('indexes a document and reports a broken one as a parse failure', async () => {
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
    expect(graph.stats.byLang.html).toBe(3);
    expect(graph.stats.functions).toBe(0);
    expect(graph.stats.parseErrors).toBe(1);
    expect([...(graph.parseFailures ?? [])]).toContain('broken.html');
    expect([...(graph.parseFailures ?? [])]).not.toContain('page.html');
  });
});
