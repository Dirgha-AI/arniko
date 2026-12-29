/** Jsonnet's native, intentionally bounded configuration-language reader. */
import { describe, expect, it } from 'vitest';
import { parseJsonnetFile } from '../../../src/graph/parse/jsonnet.js';
import { langOf } from '../../../src/graph/languages.js';
import { walkRepository } from '../../../src/graph/indexer.js';
import { isProcessSource, isSourceCall } from '../../../src/graph/sources.js';
import { buildIndex } from '../../../src/graph/indexer.js';
import { GraphStore, sqliteAvailable } from '../../../src/graph/store.js';
import { Tracer } from '../../../src/graph/trace.js';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const SOURCE = `// A library expression is not JSON or YAML.
local base = import "lib.libsonnet";
local lib = {
  local helper = "yes",
  helper: helper,
};
local render(name, message="hello") = {
  text: "héllo %(name)s: %(message)s" % { name: name, message: message },
  hidden:: [name, /* valid comment */ message],
};
local result = render("世界");
{
  output: result.text,
  child: base.helper("job"),
  literal: importstr "payload.txt",
}
`;

function lineOf(source: string, needle: string): number {
  const line = source.split('\n').findIndex((row) => row.includes(needle));
  if (line < 0) throw new Error(`missing fixture line: ${needle}`);
  return line + 1;
}

describe('native Jsonnet extraction', () => {
  it('recognises both documented extensions without aliasing JSON or YAML', async () => {
    expect(langOf('config.jsonnet')).toBe('jsonnet');
    expect(langOf('library.libsonnet')).toBe('jsonnet');
    expect(langOf('config.json')).toBe('json');
    expect(langOf('config.yaml')).toBe('yaml');
    const parsed = await parseJsonnetFile('library.libsonnet', SOURCE);
    expect(parsed.lang).toBe('jsonnet');
  });

  it('preserves functions, scopes, calls, fields, strings and literal imports', async () => {
    const parsed = await parseJsonnetFile('app.jsonnet', SOURCE);
    expect(parsed.parseError).toBeUndefined();
    const fn = parsed.functions.find((entry) => entry.name === 'render');
    expect(fn?.params.map((param) => param.name)).toEqual(['name', 'message']);
    expect(parsed.imports.map((entry) => [entry.source, entry.kind])).toEqual([
      ['lib.libsonnet', 'code'], ['payload.txt', 'importstr'],
    ]);
    const render = parsed.calls.find((entry) => entry.calleeText === 'render');
    expect(render?.args[0]?.refs).toEqual([]);
    expect(parsed.assigns.find((entry) => entry.target === 'result')?.value.calls).toEqual([render?.id]);
    const helper = parsed.calls.find((entry) => entry.calleeText === 'base.helper');
    expect(helper?.root).toBe('base');
    expect(helper?.prop).toBe('helper');
    expect(helper?.args[0]?.refs).toEqual([]);
    const interpolated = parsed.calls.find((entry) => entry.calleeText === '%');
    expect(interpolated?.args[1]?.refs).toContain(`${fn?.id}::message`);
    expect(parsed.returns.some((entry) => entry.value.refs?.includes(`${fn?.id}::name`))).toBe(true);
    const input = parsed.sinks.find((entry) => entry.kind === 'fs_read');
    expect(input?.args.refs).toEqual([]);
    expect(input?.dynamic).toBe(false);
    expect(parsed.console.map((entry) => entry.detail)).toEqual(['jsonnet config evaluation']);
    expect(parsed.functions.some((entry) => entry.name === 'render') && fn?.startLine).toBe(lineOf(SOURCE, 'local render'));
  });

  it.each([
    ['dynamic import', 'local f = import input; { value: f }', 'literal string'],
    ['importbin', 'local f = importbin "bytes.bin"; f', 'importbin'],
    ['indexed value call', 'local lib = import "lib.libsonnet"; lib["helper"]()', 'indexed values'],
    ['computed field', 'local k = "value"; { [k]: 1 }', 'computed'],
    ['object comprehension', '{ value: 1 for k in ["a"] }', 'unsupported'],
    ['object assertion', '{ assert true, value: 1 }', 'assert'],
    ['runtime assertion', 'assert true; { value: 1 }', 'assert'],
    ['error expression', 'error "not modelled"', 'error'],
    ['tailstrict call', 'local f(x) = x; f(1) tailstrict', 'tailstrict'],
    ['computed access call', 'local f(x) = x; f["name"](1)', 'indexed values'],
    ['host lookup', 'self.value', 'self'],
    ['parent lookup', 'super.value', 'super'],
    ['parent traversal', 'local file = import "../secret.libsonnet"; file', 'relative'],
    ['computed import', 'local file = importstr "%(file).txt"; file', 'literal'],
    ['empty input', '# no program\n', 'empty'],
    ['broken expression', 'local f(x) = { value: x', 'expected'],
    ['unterminated string', '"open', 'unterminated string'],
    ['unterminated text block', '|||\n  open\n', 'unterminated text block'],
  ])('reports %s rather than silently accepting or dropping its body', async (_name, source, diagnostic) => {
    const parsed = await parseJsonnetFile('broken.jsonnet', source);
    expect(parsed.parseError).toContain(diagnostic);
    expect(parsed.functions).toEqual([]);
    expect(parsed.calls).toEqual([]);
    expect(parsed.imports).toEqual([]);
    expect(parsed.sinks).toEqual([]);
    expect(parsed.sources).toEqual([]);
    expect(parsed.console).toEqual([]);
  });

  it('reads an object local without consuming the next field', async () => {
    const parsed = await parseJsonnetFile('app.jsonnet', '{ local x = 1, value: x }');
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.assigns.map((entry) => entry.target)).toEqual(['x']);
    expect(parsed.returns[0]?.value.refs).toContain('app.jsonnet:__module:1::x');
  });

  it('reads anonymous functions with defaults and named arguments', async () => {
    const parsed = await parseJsonnetFile('app.jsonnet', 'local f = function(x=1) x; f(x=2)');
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.functions.find((entry) => entry.name === '__lambda_1')?.params.map((param) => param.name)).toEqual(['x']);
    expect(parsed.calls[0]?.kwargs?.[0]?.name).toBe('x');
  });

  it('keeps repeated local declarations ambiguous across chained local expressions', async () => {
    const parsed = await parseJsonnetFile('repeated.jsonnet', 'local helper(x) = x; local helper(y) = y; helper(1)');
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.functions.filter((fn) => fn.name === 'helper')).toHaveLength(2);
    expect(parsed.calls.find((call) => call.calleeText === 'helper')?.localTarget).toBeNull();
  });

  it('nests function IDs without colliding equal names or scopes', async () => {
    const parsed = await parseJsonnetFile(
      'shadow.jsonnet',
      'local run(x) = function(x) [x, function(x) x]; run(1)(2)(3)',
    );
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.functions.map((fn) => fn.id)).toHaveLength(new Set(parsed.functions.map((fn) => fn.id)).size);
    expect(parsed.functions.filter((fn) => fn.name.startsWith('__lambda_')).map((fn) => fn.id)).toEqual([
      'shadow.jsonnet:__lambda_1:1:23',
      'shadow.jsonnet:__lambda_1:1:39',
    ]);
    const nested = parsed.functions.find((fn) => fn.id === 'shadow.jsonnet:__lambda_1:1:39');
    expect(parsed.returns.find((entry) => entry.func === nested?.id)?.value.refs).toContain(`${nested?.id}::x`);
  });

  it.each(["'x\\q'", '"\\uD800x"', '"bad\\q%(x)s"'])(
    'rejects a string escape it cannot decode rather than claiming a literal: %s',
    async (source) => {
      const parsed = await parseJsonnetFile('literal.jsonnet', source);
      expect(parsed.parseError).toContain('escape');
      expect(parsed.functions).toEqual([]);
    },
  );

  it('accepts a valid text block and rejects invalid indentation', async () => {
    const valid = await parseJsonnetFile('text.jsonnet', '|||\n  hello %(name)s\n|||');
    expect(valid.parseError).toBeUndefined();
    const invalid = await parseJsonnetFile('text.jsonnet', '|||\nnot indented\n|||');
    expect(invalid.parseError).toContain('text block');
    expect(invalid.functions).toEqual([]);
  });

  it('bounds expression nesting and token counts without a process failure', async () => {
    const nested = await parseJsonnetFile('nested.jsonnet', `${'('.repeat(160)}1${')'.repeat(160)}`);
    expect(nested.parseError).toContain('limit');
    expect(nested.calls).toEqual([]);
    const wide = await parseJsonnetFile('wide.jsonnet', `[${'0,'.repeat(50_001)}0]`);
    expect(wide.parseError).toContain('limit');
    expect(wide.functions).toEqual([]);
  });

  it('does not inherit JavaScript or Jsonnet host-input conventions', async () => {
    const parsed = await parseJsonnetFile(
      'sources.jsonnet',
      'local f(request) = request; { argv: process.argv[1], env: std.getenv("HOME"), input: std.extVar("input"), value: f(input), percent: "%" }',
    );
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.sources).toEqual([]);
    expect(parsed.calls.filter((call) => call.source)).toEqual([]);
    expect(parsed.sinks).toEqual([]);
    expect(parsed.calls.some((call) => call.calleeText === '%')).toBe(false);
    expect(parsed.calls.find((call) => call.calleeText === 'std.getenv')?.source).toBeUndefined();
    expect(isProcessSource('jsonnet', 'process.argv.slice')).toBe(false);
    expect(isProcessSource('jsonnet', 'sys.stdin')).toBe(false);
    expect(isSourceCall('jsonnet', 'process.argv.slice')).toBe(false);
    expect(isSourceCall('jsonnet', 'sys.stdin')).toBe(false);
    expect(isProcessSource('jsonnet', 'std.extVar')).toBe(false);
    expect(isSourceCall('jsonnet', 'std.extVar')).toBe(false);
  });

  it('distinguishes outermost object fields from nested and object-local functions', async () => {
    const parsed = await parseJsonnetFile(
      'fields.libsonnet',
      '{ local hidden() = 0, visible(): 1, nested: { visible(): 2 }, "quoted"(): 3 }',
    );
    expect(parsed.parseError).toBeUndefined();
    const direct = parsed.functions.filter((fn) => fn.jsonnetField);
    expect(direct.map((fn) => fn.name).sort()).toEqual(['quoted', 'visible']);
    expect(parsed.functions.filter((fn) => !fn.jsonnetField && fn.kind !== 'module').map((fn) => fn.name).sort()).toEqual(['hidden', 'visible']);
    const buried = await parseJsonnetFile('array.libsonnet', '[{ visible(): 1 }]');
    expect(buried.functions.every((fn) => !fn.jsonnetField)).toBe(true);
  });

  it('does not read stdin or native extension implementations', async () => {
    const dynamic = await parseJsonnetFile('native.jsonnet', 'local f = std.native("run"); f(input)');
    expect(dynamic.parseError).toContain('std.native');
    expect(dynamic.calls).toEqual([]);
  });

  it('walks both extensions as modelled and leaves a different extension skipped', () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-jsonnet-'));
    try {
      fs.writeFileSync(path.join(root, 'app.jsonnet'), SOURCE);
      fs.writeFileSync(path.join(root, 'lib.libsonnet'), '{ helper(x): x }');
      fs.writeFileSync(path.join(root, 'notes.txt'), 'not source');
      const walked = walkRepository(root);
      expect(walked.modelled.map((file) => file.path).sort()).toEqual(['app.jsonnet', 'lib.libsonnet']);
      expect(walked.unanalysed).toEqual([]);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
});

/** Cases first added by the upstream native reader, with its evidence narrowed by ADR 0063. */
const UPSTREAM_DIR = path.join(__dirname, '..', '..', 'fixtures', 'graph', 'jsonnet');
const UPSTREAM_APP = fs.readFileSync(path.join(UPSTREAM_DIR, 'app.jsonnet'), 'utf8');

describe('the upstream Jsonnet conformance corpus', () => {
  it('reads a local function, object fields, imports and calls', async () => {
    const parsed = await parseJsonnetFile('app.jsonnet', UPSTREAM_APP);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.lang).toBe('jsonnet');
    expect(parsed.imports.map((entry) => entry.source)).toEqual(['lib.libsonnet', 'static.txt']);
    const fn = parsed.functions.find((entry) => entry.qname === 'format');
    expect(fn?.params.map((param) => param.name)).toEqual(['cmd']);
    expect(fn?.kind).toBe('function');
    expect(parsed.assigns.find((entry) => entry.target === 'lib')?.value.calls).toEqual([]);
    // An object field's call is executable evidence; it is not a JS-style local `run` assignment.
    expect(parsed.assigns.find((entry) => entry.target === 'run')).toBeUndefined();
    const call = parsed.calls.find((entry) => entry.calleeText === 'format');
    expect(call?.caller).toBe('app.jsonnet:__module:1');
    expect(call?.args[0]?.calls).toHaveLength(1);
  });

  it('recognises deserialization without declaring extVar a hostile source', async () => {
    const parsed = await parseJsonnetFile('app.jsonnet', UPSTREAM_APP);
    const extVarCalls = parsed.calls.filter((call) => call.calleeText === 'std.extVar');
    expect(extVarCalls).toHaveLength(2);
    expect(extVarCalls.every((call) => call.source !== true && [call.root, call.prop].join('.') === 'std.extVar')).toBe(true);
    expect(parsed.sources).toEqual([]);
    const parseJson = parsed.sinks.find((sink) => sink.text === 'std.parseJson');
    expect(parseJson).toMatchObject({ kind: 'deserialization', cwe: 'CWE-502', dynamic: true });
    expect(parseJson?.args.calls).toHaveLength(1);
    const extVarLine = lineOf(UPSTREAM_APP, "std.extVar('payload')");
    expect(parseJson?.line).toBe(extVarLine);
    const reads = parsed.sinks.filter((sink) => sink.kind === 'fs_read');
    expect(reads).toHaveLength(1);
    expect(reads.every((sink) => !sink.dynamic)).toBe(true);
  });

  it('reports the upstream syntax error without retaining partial functions', async () => {
    const parsed = await parseJsonnetFile('broken.jsonnet', '{ a: [1, 2 ');
    expect(parsed.parseError).toBeDefined();
    expect(parsed.functions).toEqual([]);
    expect(parsed.calls).toEqual([]);
  });

  it('rejects rather than treating an empty or only-comment expression as analyzed', async () => {
    expect((await parseJsonnetFile('empty.jsonnet', '')).parseError).toBeDefined();
    expect((await parseJsonnetFile('comment.jsonnet', '// comment\n# other comment')).parseError).toBeDefined();
  });
});

describe.skipIf(!sqliteAvailable())('the upstream fixture in the bounded graph', () => {
  it('supports the fixture without inventing an extVar-to-sink taint path', async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-jsonnet-upstream-'));
    try {
      for (const name of ['app.jsonnet', 'lib.libsonnet']) {
        fs.copyFileSync(path.join(UPSTREAM_DIR, name), path.join(root, name));
      }
      fs.writeFileSync(path.join(root, 'static.txt'), 'not executable code');
      const dbPath = path.join(root, '.arniko', 'graph.db');
      await buildIndex({ root, dbPath, full: true });
      const store = new GraphStore(dbPath);
      try {
        const graph = store.loadGraph(root);
        const tracer = new Tracer(graph);
        const deserialization = tracer.trace({
          file: 'app.jsonnet', line: lineOf(UPSTREAM_APP, "std.extVar('payload')"), cwe: 'CWE-502',
        });
        expect(deserialization).toMatchObject({ state: 'reachable', evidence: 'callgraph' });
        expect(deserialization.state).not.toBe('exploitable');
        expect(deserialization.sink?.kind).toBe('deserialization');
        const literal = tracer.trace({
          file: 'app.jsonnet', line: lineOf(UPSTREAM_APP, "importstr 'static.txt'"), cwe: 'CWE-73',
        });
        expect(literal).toMatchObject({ state: 'reachable', evidence: 'callgraph' });
      } finally { store.close(); }
    } finally { fs.rmSync(root, { recursive: true, force: true }); }
  });
});
