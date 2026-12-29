/** SEM-LANG-043: Aptos conformance through the shared Move core reader. */
import os from 'node:os';
import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { assembleGraph, resolveBindings } from '../../../src/graph/build.js';
import { LANG_EXTENSIONS, langOf } from '../../../src/graph/languages.js';
import { identityForFile } from '../../../src/graph/language-identity.js';
import { languageStatus } from '../../../src/graph/language-maturity.js';
import { buildIndex, walkRepository } from '../../../src/graph/indexer.js';
import { GraphStore } from '../../../src/graph/store.js';
import { parseMoveFile } from '../../../src/graph/parse/move.js';
import { Tracer } from '../../../src/graph/trace.js';
import type { FuncRec, Graph, ParsedFile } from '../../../src/graph/types.js';

const ROOT = path.join(__dirname, '..', '..', 'fixtures', 'graph', 'move-aptos');
const FILE = 'sources/audit_log.move';
const SOURCE = fs.readFileSync(path.join(ROOT, FILE), 'utf8');
const line = (needle: string, source = SOURCE): number => {
  const result = source.split('\n').findIndex((row) => row.includes(needle));
  if (result < 0) throw new Error(`missing Move fixture anchor ${needle}`);
  return result + 1;
};
const found = (items: FuncRec[], name: string): FuncRec => {
  const fn = items.find((item) => item.name === name);
  if (!fn) throw new Error(`missing declaration ${name}`);
  return fn;
};
const graphOf = async (files: Array<[string, string | ParsedFile]>): Promise<Graph> => {
  const parsed = new Map<string, ParsedFile>();
  for (const [file, source] of files) {
    parsed.set(file, typeof source === 'string' ? await parseMoveFile(file, source) : source);
  }
  expect([...parsed.values()].every((file) => !file.parseError)).toBe(true);
  const { resolver, callBinding } = resolveBindings('.', parsed);
  return assembleGraph('.', parsed, 0, resolver, callBinding);
};

describe('SEM-LANG-043 native Move registration', () => {
  it.each([
    { row: 'SEM-LANG-043', file: 'sources/audit_log.move' },
    { row: 'SEM-LANG-044', file: 'sources/object.move' },
  ])('shares one identity for Aptos and Sui: $row', ({ file }) => {
    expect(langOf(file)).toBe('move');
    expect(LANG_EXTENSIONS.move).toEqual(['.move']);
    expect(identityForFile(file)?.id).toBe('move');
    expect(identityForFile(file)?.extensions).toEqual(['.move']);
    expect(langOf('not-move.sol')).toBe('sol');
  });

  it('declares only conformance-backed capabilities, not a maturity tier', () => {
    const status = languageStatus('move');
    if (!status?.maturity) throw new Error('missing Move maturity record');
    const maturity = status.maturity;
    expect(maturity.state).toBe('declared');
    expect(maturity.capabilities).toEqual({
      parse: true,
      functions: true,
      classes: true,
      calls: true,
      imports: true,
      entries: true,
      sources: false,
      sinks: false,
      taint: false,
      crossFile: false,
    });
    expect(maturity.limits.join(' ')).toContain('nonlocal dataflow');
    expect(maturity.limits.join(' ')).not.toMatch(/\b(?:GA|Beta)\b/);
    expect(status.identity.grammar).toBe('native:src/graph/parse/move.ts');
  });

  it('indexes .move instead of reporting language_not_modelled', () => {
    const walk = walkRepository(ROOT);
    expect(walk.modelled.map((file) => file.path)).toEqual([FILE]);
    expect(walk.unanalysed).toEqual([]);
  });

  it('counts indexed and malformed Move files through the real graph builder', async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-move-index-'));
    try {
      fs.writeFileSync(
        path.join(root, 'good.move'),
        'module 0x1::good { public entry fun run(value: u64) { helper(value); } fun helper(value: u64) {} }',
      );
      fs.writeFileSync(path.join(root, 'bad.move'), 'module 0x1::bad { fun broken() { ');
      const result = await buildIndex({
        root,
        dbPath: path.join(root, 'graph.db'),
        full: true,
      });
      expect(result.census.seen).toBe(2);
      expect(result.census.indexed).toBe(1);
      expect(result.census.notAnalysed).toContainEqual({
        reason: 'parse_failure',
        files: ['bad.move'],
        count: 1,
      });
      expect(result.census.notAnalysed.some((group) => group.reason === 'language_not_modelled')).toBe(false);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
});

describe('SEM-LANG-043 Aptos declarations, spans and dataflow', () => {
  it('records declarations, qualified imports and value references', async () => {
    const parsed = await parseMoveFile(FILE, SOURCE);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.lang).toBe('move');
    expect(parsed.functions.map((fn) => fn.name)).toEqual([
      'publish',
      'audit',
      'automated_payment_script',
      'generic_limit',
      'unrelated_emitter',
    ]);
    const publish = found(parsed.functions, 'publish');
    expect(publish.id).toBe(`${FILE}:0xCAFE::audit_log::publish:${line('public entry fun')}`);
    expect(publish.params.map((param) => param.name)).toEqual(['account', 'payload', 'epoch']);
    expect(publish.startLine).toBe(line('public entry fun'));
    expect(publish.endLine).toBe(23);
    expect(publish.exported).toBe(true);
    expect(found(parsed.functions, 'audit').exported).toBe(false);
    expect(found(parsed.functions, 'automated_payment_script').exported).toBe(true);
    expect(parsed.classes.map((cls) => cls.name)).toEqual(['0xCAFE::audit_log::LedgerEntry']);
    expect(parsed.imports).toContainEqual({
      source: 'aptos_framework::event',
      names: [{ imported: 'event', local: 'event' }],
      line: line('use aptos_framework::event'),
    });
    expect(parsed.imports.find((imp) => imp.source === 'aptos_std::string_utils')?.names).toEqual([
      { imported: 'Self', local: 'formatting' },
      { imported: 'format1', local: 'format1' },
    ]);
    const message = parsed.assigns.find(
      (assign) => assign.func === publish.id && assign.target === 'message',
    );
    expect(message?.line).toBe(line('let message:'));
    expect(message?.value.refs).toEqual([`${publish.id}::payload`]);
    expect(parsed.assigns.some((assign) => assign.target === 'MAX_SIZE')).toBe(true);
  });

  it('records event calls with values, but no invented security sink', async () => {
    const parsed = await parseMoveFile(FILE, SOURCE);
    const emit = parsed.calls.find(
      (call) => call.line === line('event::emit(LedgerEntry') && call.calleeText === 'event::emit',
    );
    expect(emit?.args[0]).toEqual({
      refs: [expect.stringMatching(/::epoch$/), expect.stringMatching(/::message$/)],
      calls: [],
    });
    const nested = parsed.calls.find(
      (call) => call.line === line('event::emit(pledge') && call.calleeText === 'event::emit',
    );
    expect(nested?.args[0]?.calls).toEqual(['pledge']);
    expect(parsed.calls.some((call) => call.calleeText === 'project::emit')).toBe(true);
    expect(parsed.sinks).toEqual([]);
    expect(languageStatus('move')?.maturity?.capabilities.sinks).toBe(false);
  });

  it('records aborts, byte literals and comparisons without inventing references', async () => {
    const parsed = await parseMoveFile(FILE, SOURCE);
    expect(parsed.returns.map((item) => item.line)).toEqual([
      line('abort 100'),
      line('return size'),
      line('abort 0'),
    ]);
    expect(parsed.assigns.find((assign) => assign.target === 'text')?.value.refs).toEqual([
      expect.stringMatching(/::payload$/),
    ]);
    const cmp = await parseMoveFile(
      'cmp.move',
      'module 0x1::cmp { fun before(value: u64): bool { value < 7 } }',
    );
    expect(cmp.parseError).toBeUndefined();
  });

  it('reads native declarations and calls nested in statements and conditions', async () => {
    const parsed = await parseMoveFile(
      'nested.move',
      `module 0x1::nested {
      native public fun supplied(value: u64): u64;
      fun check(value: u64): bool { value > 0 }
      fun produce(value: u64): u64 { value }
      fun audit(value: u64) {}
      public entry fun run(value: u64) {
        if (check(value)) { let result = produce(value); audit(result); }
        supplied(value);
      }
    }`,
    );
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.functions.map((fn) => fn.name)).toEqual(['supplied', 'check', 'produce', 'audit', 'run']);
    expect(
      parsed.calls.filter((call) => call.caller.endsWith('::run:6')).map((call) => call.calleeText),
    ).toEqual(['check', 'produce', 'audit', 'supplied']);
  });

  it('anchors each operation independently on one line', async () => {
    const text =
      'module 0x1::inline {\nfun helper(value: u64): u64 { return value; }\npublic entry fun run(value: u64) { helper(value); event::emit(value); }\n}\n';
    const parsed = await parseMoveFile('inline.move', text);
    expect(parsed.parseError).toBeUndefined();
    const calls = parsed.calls.filter((call) => call.line === 3);
    expect(calls.map((call) => call.calleeText)).toEqual(['helper', 'event::emit']);
    expect(calls.map((call) => call.id)).toEqual(['inline.move:0@3', 'inline.move:1@3']);
    expect(calls[1]?.args[0]?.refs).toEqual([`${found(parsed.functions, 'run').id}::value`]);
    const sourceLine = text.split('\n')[2] ?? '';
    expect(sourceLine.indexOf('helper')).toBeGreaterThan(sourceLine.indexOf('run'));
    expect(parsed.functions.map((fn) => fn.startLine)).toEqual([2, 3]);
    expect(await parseMoveFile('inline.move', text)).toEqual(parsed);
  });
});

describe('SEM-LANG-043 honest graph boundaries', () => {
  it('binds local calls, seeds declared entry parameters and retains unresolved names', async () => {
    const graph = await graphOf([[FILE, SOURCE]]);
    const audit = graph.fns.get(`${FILE}:0xCAFE::audit_log::audit:${line('fun audit')}`);
    expect(graph.callEdges.some((edge) => edge.callee === audit?.id)).toBe(true);
    expect(graph.callEdges.every((edge) => edge.file === FILE)).toBe(true);
    expect(graph.entries).toHaveLength(2);
    expect(
      graph.entries.every(
        (entry) =>
          entry.kind === 'cli' &&
          entry.paramsTainted === false &&
          entry.detail.startsWith('Move transaction entry'),
      ),
    ).toBe(true);
    expect(
      graph.valueEdges.some((edge) => edge.src.includes('::payload') && edge.dst.includes('::message')),
    ).toBe(true);
    const result = new Tracer(graph).trace({
      file: FILE,
      line: line('audit(size)'),
      cwe: 'CWE-73',
    });
    expect(result.state).toBe('reachable');
    expect(result.evidence).toBe('callgraph');
    expect(result.reason).toContain('reachable from an entry');
  });

  it('does not invent a cross-file binding from a unique or duplicate name', async () => {
    const entry = 'module 0x1::entry { public entry fun run(value: u64) { helper(value); } }';
    const helper = 'module 0x1::other { fun helper(value: u64) { event::emit(value); } }';
    const graph = await graphOf([
      ['entry.move', entry],
      ['other.move', helper],
    ]);
    expect(graph.callEdges).toEqual([]);
    const result = new Tracer(graph).trace({
      file: 'other.move',
      line: 1,
      cwe: 'CWE-73',
    });
    expect(result.state).not.toBe('unreachable');
    expect(result.state).toBe('not_modelled');
    expect(result.reason).toContain('not modelled:');
    const second = await graphOf([
      ['entry.move', entry],
      ['other.move', helper],
      ['second.move', 'module 0x1::second { fun helper(value: u64) {} }'],
    ]);
    expect(second.callEdges).toEqual([]);
  });

  it('models dialect-unknown Move core without assigning a dialect', async () => {
    const source = 'module 0x1::plain { const N: u64 = 7; public fun identity(value: u64): u64 { value } }';
    const parsed = await parseMoveFile('plain.move', source);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.functions.map((fn) => fn.name)).toEqual(['identity']);
    expect(parsed.imports).toEqual([]);
    expect(parsed.sinks).toEqual([]);
    expect(identityForFile('plain.move')?.id).toBe('move');
  });

  it.each([
    'module 0x1::broken { public entry fun run(value: u64) { event::emit(value); ',
    'module 0x1::broken { fun run() { let value = b"unterminated; } }',
    'module 0x1::broken { /* unterminated',
    'module 0x1::broken { fun run() { event::emit(value]); } }',
  ])('returns a typed parse error rather than an apparently successful empty file', async (source) => {
    const parsed = await parseMoveFile('broken.move', source);
    expect(parsed.parseError).toMatch(/unclosed|unterminated|unexpected/);
    expect(parsed.lines).toBeGreaterThan(0);
    expect(parsed.sinks).toEqual([]);
  });

  it.each(['const N: u64;', 'const N u64 = 7;', 'const : u64 = 7;'])(
    'rejects a malformed constant declaration: %s',
    async (declaration) => {
      const parsed = await parseMoveFile('constants.move', `module 0x1::types { ${declaration} }`);
      expect(parsed.parseError).toMatch(/constant/);
      expect(parsed.assigns).toEqual([]);
    },
  );

  it('does not silently treat a top-level script as an empty module', async () => {
    expect((await parseMoveFile('script.move', 'script { fun main() { } }')).parseError).toBeDefined();
    expect(
      (await parseMoveFile('generic.move', 'module 0x1::bad { fun bad<T(value: T) {} }')).parseError,
    ).toMatch(/unclosed generic/);
  });

  it.each([': u64', 'x:', 'x: u64,'])('rejects malformed parameters %s', async (parameters) => {
    const parsed = await parseMoveFile(
      'parameters.move',
      `module 0x1::bad { public fun run(${parameters}) { return } }`,
    );
    expect(parsed.parseError).toMatch(/parameter/);
    expect(parsed.functions).toEqual([]);
  });

  it('does not bind another Move module or cross-file helper by a bare name', async () => {
    const first = await parseMoveFile(
      'modules.move',
      `module 0x1::a { fun run() { helper() } }`,
    );
    const adjacent = await parseMoveFile('adjacent.move', 'module 0x1::b { fun helper() {} }');
    const same = await graphOf([['modules.move', await parseMoveFile(
      'modules.move',
      'module 0x1::a { fun helper() {} fun run() { helper() } } module 0x1::b { fun helper() {} }',
    )]]);
    expect(same.callEdges.map((edge) => edge.callee)).toEqual(['modules.move:0x1::a::helper:1']);
    for (const second of [
      await parseMoveFile('other.move', 'module 0x1::other { fun helper() {} }'),
      adjacent,
    ]) {
      const graph = await graphOf([
        ['modules.move', first],
        ['other.move', second],
      ]);
      expect(graph.callEdges).toEqual([]);
    }
  });

  it('retains generic and parenthesized calls and a plain-use alias', async () => {
    const parsed = await parseMoveFile(
      'calls.move',
      `module 0x1::calls {
        use 0x1::ledger as l;
        fun helper<T>(value: T): T { value }
        fun run(value: u64): u64 {
          let result = (helper<u64>(value));
          result
        }
      }`,
    );
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.imports).toEqual([
      { source: '0x1::ledger', names: [{ imported: 'ledger', local: 'l' }], line: 2 },
    ]);
    expect(parsed.calls.map((call) => call.calleeText)).toEqual(['helper<u64>']);
    expect(parsed.calls[0]?.line).toBe(5);
    expect(parsed.calls[0]?.id.endsWith('@5')).toBe(true);
    const graph = await graphOf([['calls.move', parsed]]);
    expect(graph.callEdges.map((edge) => edge.callee)).toEqual(['calls.move:0x1::calls::helper:3']);
  });

  it('retains generic parameter types with multiple and nested type arguments', async () => {
    const parsed = await parseMoveFile(
      'generic-params.move',
      'module 0x1::types { fun use(pair: Holder<u64, address>, nested: Outer<Inner<u64, bool>, address>) {} }',
    );
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.functions[0]?.params.map((param) => param.type)).toEqual([
      'Holder < u64 , address >',
      'Outer < Inner < u64 , bool > , address >',
    ]);
  });

  it('reparses Move corrections and rewrites derived rows for an unchanged source', async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'move-stale-index-'));
    const store = new GraphStore(path.join(root, 'graph.sqlite'));
    try {
      const bytes = 'module 0x1::a { entry fun run() { helper<u64>() } fun helper<T>() {} }';
      fs.writeFileSync(path.join(root, 'a.move'), bytes);
      await buildIndex({ root, dbPath: path.join(root, 'graph.sqlite') });
      const stale = await parseMoveFile('a.move', bytes);
      stale.calls = [];
      stale.console = [];
      store.writeFile(stale, store.files().get('a.move')?.sha ?? '', Buffer.byteLength(bytes));
      // This is the parser metadata of the prior Move revision. The cache does
      // not know that unchanged bytes need its corrected calls and entry kind.
      store.setMeta('parser_version', '27');
      store.setMeta('resolver_signature', 'resolver-v23|unique|');
      store.writeDerived({ ...store.loadGraph(root), callEdges: [], entries: [] }, new Set(['a.move']));
      const before = store.loadGraph(root);
      expect(before.callEdges).toEqual([]);
      expect(before.entries).toEqual([]);
      expect((await buildIndex({ root, dbPath: path.join(root, 'graph.sqlite') })).reparsed).toBe(1);
      const graph = store.loadGraph(root);
      expect(graph.callEdges.map((edge) => edge.callee)).toEqual([
        `a.move:0x1::a::helper:${line('fun helper', bytes)}`,
      ]);
      expect(graph.entries.map((entry) => ({ kind: entry.kind, tainted: entry.paramsTainted }))).toEqual([
        { kind: 'cli', tainted: false },
      ]);
      expect(store.loadParsed().get('a.move')?.calls.map((call) => call.calleeText)).toEqual(['helper<u64>']);
    } finally {
      store.close();
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
});
