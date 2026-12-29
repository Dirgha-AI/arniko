/**
 * XML in the code graph.
 *
 * The claim this file checks is the same narrow one the JSON suite makes: an
 * XML document is data, not a program. It is read by a native grammar and
 * counted as analysed, but it contributes no function, call, assignment, source,
 * sink or entry, so the graph has nothing to prove or exclude through it. A
 * document the grammar rejects is a parse error, never an empty and apparently
 * clean file.
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildIndex, walkRepository } from '../../../src/graph/indexer.js';
import { LANG_EXTENSIONS, langOf } from '../../../src/graph/languages.js';
import { parseXmlFile } from '../../../src/graph/parse/xml.js';
import type { Graph } from '../../../src/graph/types.js';
import { GraphStore, sqliteAvailable } from '../../../src/graph/store.js';

const HAS_SQLITE = sqliteAvailable();
const FIXTURE = path.join(__dirname, '..', '..', 'fixtures', 'graph', 'xml');
const read = (name: string): string => fs.readFileSync(path.join(FIXTURE, name), 'utf8');
const APP = read('app.xml');
const BROKEN = read('broken.xml');

describe('the XML extractor', () => {
  it('reads a document as data without inventing code', async () => {
    const parsed = await parseXmlFile('app.xml', APP);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.lang).toBe('xml');
    expect(parsed.lines).toBe(APP.split('\n').length);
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
    const parsed = await parseXmlFile('broken.xml', BROKEN);
    expect(parsed.parseError).toBeDefined();
    expect(parsed.functions).toEqual([]);
  });

  it('accepts a comment and CDATA as document content and still records no code', async () => {
    const parsed = await parseXmlFile(
      'notes.xml',
      '<?xml version="1.0"?>\n<notes><!-- comment --><body><![CDATA[if (x) run()]]></body></notes>\n',
    );
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.functions).toEqual([]);
    expect(parsed.calls).toEqual([]);
    expect(parsed.sinks).toEqual([]);
  });
});

describe('XML is registered as a native language', () => {
  it('maps `.xml` to the xml grammar and lists the extension once', () => {
    expect(langOf('config/app.xml')).toBe('xml');
    expect(langOf('CONFIG.XML')).toBe('xml');
    expect(LANG_EXTENSIONS.xml).toEqual(['.xml']);
  });

  it('leaves other XML dialects outside the modelled set', () => {
    expect(langOf('schema/app.xsd')).toBeNull();
    expect(langOf('style/page.xsl')).toBeNull();
    expect(langOf('icon.svg')).toBeNull();
  });

  it('files `.xml` under modelled rather than language_not_modelled', () => {
    const walk = walkRepository(FIXTURE);
    expect(walk.modelled.map((file) => file.path).sort()).toEqual(['app.xml', 'broken.xml']);
    expect(walk.unanalysed.filter((entry) => entry.reason === 'language_not_modelled')).toEqual([]);
  });
});

describe.skipIf(!HAS_SQLITE)('XML in the graph', () => {
  let root = '';

  beforeEach(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-xml-'));
    for (const name of ['app.xml', 'broken.xml']) {
      fs.copyFileSync(path.join(FIXTURE, name), path.join(root, name));
    }
  });

  afterEach(() => {
    fs.rmSync(root, { recursive: true, force: true });
  });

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
    expect(graph.stats.byLang.xml).toBe(2);
    expect(graph.stats.functions).toBe(0);
    expect(graph.stats.parseErrors).toBe(1);
    expect([...(graph.parseFailures ?? [])]).toContain('broken.xml');
    expect([...(graph.parseFailures ?? [])]).not.toContain('app.xml');
  });
});
