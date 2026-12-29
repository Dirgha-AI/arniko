/** SEM-LANG-044: Sui declaration evidence through the shared Move core reader. */
import os from 'node:os';
import fs from 'node:fs';
import path from 'node:path';
import { beforeAll, describe, expect, it } from 'vitest';
import { assembleGraph, resolveBindings } from '../../../src/graph/build.js';
import { buildIndex } from '../../../src/graph/indexer.js';
import { parseMoveFile } from '../../../src/graph/parse/move.js';
import { GraphStore } from '../../../src/graph/store.js';
import type { Graph, ParsedFile } from '../../../src/graph/types.js';

const ROOT = path.join(__dirname, '..', '..', 'fixtures', 'graph', 'move-sui');
const FILE = 'sources/vault.move';
const SOURCE = fs.readFileSync(path.join(ROOT, FILE), 'utf8');
const line = (needle: string, source = SOURCE): number => {
  const result = source.split('\n').findIndex((row) => row.includes(needle));
  if (result < 0) throw new Error(`missing Sui Move fixture anchor ${needle}`);
  return result + 1;
};

describe('SEM-LANG-044 Sui declaration evidence', () => {
  let file: ParsedFile;
  let graph: Graph;

  beforeAll(async () => {
    file = await parseMoveFile(FILE, SOURCE);
    const files = new Map([[file.path, file]]);
    const { resolver, callBinding } = resolveBindings('.', files);
    graph = assembleGraph('.', files, 0, resolver, callBinding);
  });

  it('reads public structs and literal abilities without assigning a new language', () => {
    expect(file.parseError).toBeUndefined();
    expect(file.lang).toBe('move');
    expect(file.classes).toEqual([
      {
        name: '0x2::vault::Vault',
        file: FILE,
        startLine: line('public struct Vault'),
        endLine: 9,
        bases: [],
        abilities: ['key', 'store'],
      },
    ]);
    const object = file.classes[0];
    expect(object).toBeDefined();
    expect(object?.abilities).toEqual(['key', 'store']);
  });

  it('retains canonical package visibility without making the helper global', () => {
    const helper = file.functions.find((fn) => fn.name === 'helper');
    expect(helper?.decorators).toEqual(['public(package)']);
    expect(helper?.exported).toBe(false);
    expect(graph.entries.map((entry) => entry.fnId)).not.toContain(helper?.id);
  });

  it('keeps exact Sui imports and UID parameter text', () => {
    expect(file.imports).toContainEqual({
      source: 'sui::object',
      names: [
        { imported: 'Self', local: 'Self' },
        { imported: 'UID', local: 'UID' },
      ],
      line: line('use sui::object'),
    });
    expect(file.imports).toContainEqual({
      source: 'sui::tx_context',
      names: [
        { imported: 'Self', local: 'Self' },
        { imported: 'TxContext', local: 'TxContext' },
      ],
      line: line('use sui::tx_context'),
    });
    expect(file.functions.find((fn) => fn.name === 'create')?.params[0]?.type).toBe('& mut TxContext');
  });

  it('retains local and standard-library calls with source anchors but no nonlocal inference', () => {
    expect(file.calls.find((call) => call.calleeText === 'object::new')).toMatchObject({
      file: FILE,
      line: line('Vault { id:'),
      root: 'object',
      prop: 'new',
    });
    expect(file.calls.find((call) => call.calleeText === 'transfer::public_transfer')).toMatchObject({
      file: FILE,
      line: line('transfer::public_transfer(vault'),
      root: 'transfer',
      prop: 'public_transfer',
    });
    expect(graph.callEdges.map((edge) => edge.callee)).toEqual([
      `${FILE}:0x2::vault::helper:${line('public(package) fun helper')}`,
    ]);
    expect(graph.callEdges.every((edge) => edge.file === FILE)).toBe(true);
  });

  it('keeps only transaction entries, with untainted parameters and no invented source or sink', () => {
    const helper = file.functions.find((fn) => fn.name === 'helper');
    expect(file.console.filter((entry) => entry.kind === 'script')).toHaveLength(2);
    expect(graph.entries).toHaveLength(2);
    expect(graph.entries.map((entry) => entry.fnId)).not.toContain(helper?.id);
    expect(graph.entries.every((entry) => entry.kind === 'cli' && entry.paramsTainted === false)).toBe(true);
    expect(file.sources).toEqual([]);
    expect(file.sinks).toEqual([]);
  });

  it('retains generic struct abilities in source order and omits the field without has', async () => {
    const parsed = await parseMoveFile(
      'abilities.move',
      'module 0x2::abilities { public struct Box<T> has drop, copy { value: T } struct Plain { value: u64 } }',
    );
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.classes.map((item) => item.abilities)).toEqual([['drop', 'copy'], undefined]);
    expect('abilities' in (parsed.classes[1] ?? {})).toBe(false);
  });

  it.each([
    'public struct Vault has { id: UID }',
    'public struct Vault has key, { id: UID }',
    'public struct Vault has owner { id: UID }',
    'public struct Vault has key, key { id: UID }',
  ])('rejects malformed or unsupported ability evidence: %s', async (declaration) => {
    const parsed = await parseMoveFile('bad-abilities.move', `module 0x2::bad { ${declaration} }`);
    expect(parsed.parseError).toMatch(/abilit/i);
    expect(parsed.classes).toEqual([]);
  });
});

describe('SEM-LANG-044 Sui cache invalidation', () => {
  it('rejects a malformed function instead of fabricating a struct', async () => {
    const parsed = await parseMoveFile(
      'bad-function.move',
      'module 0x2::bad { public fun struct Ghost() {} }',
    );
    expect(parsed.parseError).toMatch(/invalid parameters for struct/);
    expect(parsed.functions).toEqual([]);
    expect(parsed.classes).toEqual([]);
  });

  it.each([
    { stale: 'parser', parser: '30', record: 'current' },
    { stale: 'record shape', parser: 'current', record: '8' },
  ])('reparses an unchanged source after the $stale version changes', async ({ parser, record }) => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'move-sui-stale-index-'));
    const store = new GraphStore(path.join(root, 'graph.sqlite'));
    try {
      fs.writeFileSync(path.join(root, 'vault.move'), SOURCE);
      await buildIndex({ root, dbPath: path.join(root, 'graph.sqlite') });
      const currentParser = store.getMeta('parser_version');
      const currentRecord = store.getMeta('record_version');
      if (!currentParser || !currentRecord) throw new Error('index cache versions were not recorded');

      const stale = await parseMoveFile('vault.move', SOURCE);
      for (const cls of stale.classes) delete cls.abilities;
      const helper = stale.functions.find((fn) => fn.name === 'helper');
      if (helper) helper.decorators = [];
      store.writeFile(stale, store.files().get('vault.move')?.sha ?? '', Buffer.byteLength(SOURCE));
      store.setMeta('parser_version', parser === 'current' ? currentParser : parser);
      store.setMeta('record_version', record === 'current' ? currentRecord : record);
      expect(store.loadParsed().get('vault.move')?.classes[0]?.abilities).toBeUndefined();

      expect((await buildIndex({ root, dbPath: path.join(root, 'graph.sqlite') })).reparsed).toBe(1);
      expect(store.getMeta('parser_version')).toBe('31');
      expect(store.getMeta('record_version')).toBe('9');
      const restored = store.loadParsed().get('vault.move');
      expect(restored?.classes[0]?.abilities).toEqual(['key', 'store']);
      expect(restored?.functions.find((fn) => fn.name === 'helper')?.decorators).toEqual(['public(package)']);
      expect(restored?.functions.find((fn) => fn.name === 'helper')?.exported).toBe(false);
    } finally {
      store.close();
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
});
