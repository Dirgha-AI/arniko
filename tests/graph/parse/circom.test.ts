import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { buildIndex, walkRepository } from '../../../src/graph/indexer.js';
import { identityForFile } from '../../../src/graph/language-identity.js';
import { resolveBindings } from '../../../src/graph/build.js';
import { LANGUAGE_MATURITY } from '../../../src/graph/language-maturity.js';
import { getParser, isSourceFile, langOf } from '../../../src/graph/languages.js';
import { parseCircomFile, CircomExtractor } from '../../../src/graph/parse/circom.js';

const fixture = readFileSync(resolve(__dirname, '../../fixtures/graph/circom/main.circom'), 'utf8');

describe('Circom native extractor', () => {
  it('registers a qualified structural language with unsupported deeper analyses', async () => {
    expect(langOf('circuit.circom')).toBe('circom');
    expect(langOf('not-circuit.circom.txt')).toBeNull();
    expect(isSourceFile('circuit.circom')).toBe(true);
    expect(walkRepository(resolve(__dirname, '../../fixtures/graph/circom')).modelled.map(({ path }) => path)).toEqual(['main.circom']);
    await expect(getParser('circom')).rejects.toThrow('deterministic native extractor');
    expect(identityForFile('circuit.circom')).toMatchObject({ lang: 'circom', grammar: 'deterministic:circom' });
    expect(LANGUAGE_MATURITY['circom']?.capabilities).toMatchObject({
      parse: true, functions: true, calls: true, imports: true,
      entries: false, sinks: false, sources: false, taint: false, crossFile: false,
    });
  });

  it('indexes the real native path with no parse failure or entry claim', async () => {
    const root = mkdtempSync(resolve(tmpdir(), 'arniko-circom-'));
    try {
      writeFileSync(resolve(root, 'main.circom'), fixture);
      writeFileSync(resolve(root, 'broken.circom'), 'template Broken() {');
      const result = await buildIndex({ root, dbPath: resolve(root, '.arniko/graph.db'), full: true });
      expect(result.stats.byLang['circom']).toBe(2);
      expect(result.stats.entries).toBe(0);
      expect(result.census.notAnalysed).toEqual([{ reason: 'parse_failure', files: ['broken.circom'], count: 1 }]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('records declaration identity, includes, functions and constructions', async () => {
    const parsed = await parseCircomFile('main.circom', fixture);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.lang).toBe('circom');
    expect(parsed.imports).toEqual([{ source: 'bits.circom', names: [], line: 2 }]);
    expect(parsed.functions.filter(({ kind }) => kind === 'function').map(({ qname, kind, startLine, endLine }) => ({ qname, kind, startLine, endLine }))).toEqual([
      { qname: 'twice', kind: 'function', startLine: 5, endLine: 7 },
      { qname: 'Witness', kind: 'function', startLine: 9, endLine: 21 },
    ]);
    expect(parsed.functions.filter(({ kind }) => kind === 'function').map(({ id }) => id)).toEqual(['main.circom#twice', 'main.circom#Witness']);
    expect(parsed.functions.find(({ name }) => name === 'Witness')?.params).toEqual([{ name: 'N', index: 0, line: 9 }]);
    expect(parsed.calls.map(({ calleeText, line, args }) => ({ calleeText, line, args }))).toEqual([
      { calleeText: 'Check', line: 12, args: [{ refs: ['main.circom#Witness::N'], calls: [] }] },
      { calleeText: 'twice', line: 15, args: [{ refs: ['main.circom#Witness::values[...]', 'main.circom#Witness::i'], calls: [] }] },
      { calleeText: 'Witness', line: 23, args: [{ refs: [], calls: [] }] },
    ]);
    expect(parsed.calls.every((call) => call.prop === null && call.dynamic === false)).toBe(true);
    expect(new Set(parsed.calls.map((call) => call.id)).size).toBe(3);
    expect(parsed.sinks).toEqual([]);
    expect(parsed.sources).toEqual([]);
    expect(parsed.routes).toEqual([]);
  });

  it('records signal declarations, constraint assignments and exact control spans', async () => {
    const parsed = await parseCircomFile('main.circom', fixture);
    const input = parsed.assigns.find((assignment) => assignment.target === 'values[N]');
    const constraint = parsed.assigns.find((assignment) => assignment.line === 15);
    expect(input).toMatchObject({ target: 'values[N]', value: { refs: [], calls: [] }, line: 10 });
    expect(constraint).toMatchObject({
      target: 'result',
      value: { refs: ['main.circom#Witness::values[...]', 'main.circom#Witness::i', 'main.circom#Witness::check.out'] },
      line: 15,
    });
    expect(constraint?.value.calls).toEqual([parsed.calls.find(({ calleeText }) => calleeText === 'twice')?.id]);
    expect(parsed.returns).toEqual([{ func: 'main.circom#twice', value: { refs: ['main.circom#twice::x'], calls: [] }, line: 6 }]);
    expect(parsed.control).toEqual([
      { func: 'main.circom#Witness', fromLine: 14, toLine: 16, kind: 'loop' },
      { func: 'main.circom#Witness', fromLine: 17, toLine: 19, kind: 'branch' },
    ]);
  });

  it('leaves an ambiguous construction unresolved instead of inventing a path', async () => {
    const root = '/project';
    const owner = await parseCircomFile('main.circom', 'template Main() { component x = Pick(); }');
    const first = await parseCircomFile('one.circom', 'template Pick() { signal output out; }');
    const second = await parseCircomFile('two.circom', 'template Pick() { signal output out; }');
    for (const file of [owner, first, second]) file.sha = file.path;
    const { resolver } = resolveBindings(root, new Map([owner, first, second].map((file) => [file.path, file])));
    expect(resolver.unresolved).toHaveLength(1);
    expect(resolver.unresolved[0]?.call.calleeText).toBe('Pick');
    expect(resolver.unresolved[0]?.candidates).toEqual(['one.circom#Pick', 'two.circom#Pick']);
  });

  it('pins callee and argument source spans without adding record fields', () => {
    const reader = new CircomExtractor('main.circom', fixture);
    const parsed = reader.parse();
    const twice = parsed.calls.find((call) => call.calleeText === 'twice');
    expect(twice).toBeDefined();
    const spans = reader.callSourceSpans(twice!.id);
    const start = fixture.indexOf('twice(values');
    const first = fixture.indexOf('values[i]', start);
    const argument = 'values[i] + /* exact argument text */ 0';
    expect(spans).toEqual({
      callee: { start, end: start + 'twice'.length },
      args: [{ start: first, end: first + argument.length }],
    });
    expect(spans!.args.map(({ start, end }) => fixture.slice(start, end))).toEqual([argument]);
  });

  it('keeps each nested call once and retains its argument call identity', async () => {
    const parsed = await parseCircomFile('spans.circom', [
      'template Outer() {',
      '  /* component = NotReal(); */ var x = inner(1, add(2, 3)); // <-- ignored',
      '  x <== x;',
      '}',
    ].join('\n'));
    expect(parsed.calls.map((call) => [call.calleeText, call.line])).toEqual([
      ['add', 2],
      ['inner', 2],
    ]);
    const addId = parsed.calls.find((call) => call.calleeText === 'add')?.id;
    expect(parsed.calls.find((call) => call.calleeText === 'inner')?.args).toEqual([
      { refs: [], calls: [] },
      { refs: [], calls: [addId] },
    ]);
    expect(parsed.calls.map((call) => call.caller)).toEqual(['spans.circom#Outer', 'spans.circom#Outer']);
  });

  it('reports a source line for malformed input and never throws on fuzz fragments', async () => {
    for (const broken of ['template Broken() {', 'template Broken() }', 'include "unterminated', 'template Empty() { @@@; }']) {
      const parsed = await parseCircomFile('broken.circom', broken);
      expect(parsed.parseError).toMatch(/circom parse error at line \d+/);
      expect(parsed.functions).toEqual([]);
      expect(parsed.path).toBe('broken.circom');
    }
    for (const source of ['', ' ', '\u0000', '{[(', '<-- <== === ==>', '"\n"', '/* never closed', 'var [a] = ;']) {
      const parsed = await parseCircomFile('fragment.circom', source.repeat(13));
      expect(parsed.path).toBe('fragment.circom');
      expect(parsed.lang).toBe('circom');
      expect(parsed.parseError).toMatch(/circom parse error/);
    }
    expect(await parseCircomFile('again.circom', fixture)).toEqual(await parseCircomFile('again.circom', fixture));
  });
});
