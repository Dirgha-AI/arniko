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
    expect(parsed.functions.filter(({ kind }) => kind === 'function').map(({ id }) => id)).toEqual(['main.circom#function twice:5', 'main.circom#template Witness:9']);
    expect(parsed.functions.find(({ name }) => name === 'Witness')?.params).toEqual([{ name: 'N', index: 0, line: 9 }]);
    expect(parsed.calls.map(({ calleeText, line, args }) => ({ calleeText, line, args }))).toEqual([
      { calleeText: 'Check', line: 12, args: [{ refs: ['main.circom#template Witness:9::N'], calls: [] }] },
      { calleeText: 'twice', line: 15, args: [{ refs: ['main.circom#template Witness:9::values[...]', 'main.circom#template Witness:9::i'], calls: [] }] },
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
      value: { refs: ['main.circom#template Witness:9::values[...]', 'main.circom#template Witness:9::i', 'main.circom#template Witness:9::check.out'] },
      line: 15,
    });
    expect(constraint?.value.calls).toEqual([parsed.calls.find(({ calleeText }) => calleeText === 'twice')?.id]);
    expect(parsed.returns).toEqual([{ func: 'main.circom#function twice:5', value: { refs: ['main.circom#function twice:5::x'], calls: [] }, line: 6 }]);
    expect(parsed.control).toEqual([
      { func: 'main.circom#template Witness:9', fromLine: 14, toLine: 16, kind: 'loop' },
      { func: 'main.circom#template Witness:9', fromLine: 17, toLine: 19, kind: 'branch' },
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
    expect(resolver.unresolved[0]?.candidates).toEqual(['one.circom#template Pick:1', 'two.circom#template Pick:1']);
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
    expect(parsed.calls.map((call) => call.caller)).toEqual(['spans.circom#template Outer:1', 'spans.circom#template Outer:1']);
  });

  it('gives same-file definitions distinct identities and refuses their ambiguous call', async () => {
    const file = await parseCircomFile('same.circom', 'template Main() {\n  component c = Pick();\n}\ntemplate Pick(){signal input in;}\ntemplate Pick(n){signal output out;}');
    file.sha = file.path;
    expect(file.parseError).toBeUndefined();
    const { resolver } = resolveBindings('/project', new Map([[file.path, file]]));
    expect(resolver.unresolved).toHaveLength(1);
    expect(resolver.unresolved[0]?.candidates).toEqual(['same.circom#template Pick:4', 'same.circom#template Pick:5']);
    expect(resolver.resolveAll().has(file.calls[0]?.id ?? '')).toBe(false);
  });

  it('supports internal signals, reverse constraints and hexadecimal literals', async () => {
    const file = await parseCircomFile('values.circom', 'template M() { signal input in; signal output out; signal x; x <-- in; out <== x; in ==> out; }\nfunction f(a) { var b; a --> b; return 0x10 + b; }');
    expect(file.parseError).toBeUndefined();
    expect(file.assigns).toHaveLength(8);
    expect(file.assigns[3]).toMatchObject({ target: 'x', value: { refs: ['values.circom#template M:1::in'], calls: [] } });
    expect(file.assigns[4]).toMatchObject({ target: 'out', value: { refs: ['values.circom#template M:1::x'], calls: [] } });
    expect(file.assigns[5]).toMatchObject({ target: 'out', value: { refs: ['values.circom#template M:1::in'], calls: [] } });
    expect(file.assigns[7]).toMatchObject({ target: 'b', value: { refs: ['values.circom#function f:2::a'], calls: [] } });
    expect(file.returns).toEqual([{ func: 'values.circom#function f:2', value: { refs: ['values.circom#function f:2::b'], calls: [] }, line: 2 }]);
  });

  it('rejects malformed expressions without leaving partial records', async () => {
    for (const source of [
      'template M() { var value = ; }',
      'function f() { return 1 2; }',
      'template M() { signal input in; signal output out; out <== in[]; }',
      'function f() { return 0x10ghost; }',
      'function f() { return 42backup; }',
      'template M() { signal input in; signal output out; out <== in.run(); }',
      'template M() { signal input in; signal output out; out <== in[0].run(); }',
    ]) {
      const parsed = await parseCircomFile('malformed.circom', source);
      expect(parsed.parseError, source).toMatch(/circom parse error at line \d+/);
      expect(parsed.functions, source).toEqual([]);
      expect(parsed.assigns, source).toEqual([]);
      expect(parsed.calls, source).toEqual([]);
    }
    const invalid = await parseCircomFile('function-signal.circom', 'function f() { signal out; return 0; }');
    expect(invalid.parseError).toContain('signal declaration is only valid in a template');
    expect(invalid.functions).toEqual([]);
    expect(invalid.assigns).toEqual([]);
  });

  it('keeps every array dimension and its index references', async () => {
    const parsed = await parseCircomFile('arrays.circom', 'template Read(row, column) {\n  signal output out;\n  out <== values[row][column];\n}');
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.assigns.at(-1)?.value.refs).toEqual([
      'arrays.circom#template Read:1::values[...][...]',
      'arrays.circom#template Read:1::row',
      'arrays.circom#template Read:1::column',
    ]);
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
