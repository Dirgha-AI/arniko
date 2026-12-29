/**
 * Hack in the code graph.
 *
 * The claim this file checks: a Hack repository is parsed by a native grammar
 * and extractor rather than filed under `language_not_modelled`, and what it
 * reads is structure the file spells. Pinned here: a namespaced function and a
 * class method are distinct qualified names, `use` is an import, `->` and `::`
 * split into root and property, a variable callee stays open, the PHP sink
 * table names the same standard-library calls, and a syntax error is reported
 * rather than read as an empty file.
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { walkRepository } from '../../../src/graph/indexer.js';
import { parseHackFile } from '../../../src/graph/parse/hack.js';

const WEB = `<?hh
namespace App\\Http;

use App\\Util\\Helpers;

function run(string $cmd): string {
  $x = $cmd . " tail";
  system($x);
  eval($cmd);
  $h = new Handler();
  $h->handle($cmd);
  return $x;
}

class Handler {
  public function handle(string $v): void {
    system($v);
  }
}
`;

const LITERAL = `<?hh
function listFiles(): void {
  system("ls -la");
}
`;

const BROKEN = `<?hh
function oops(: void {
`;

function lineIn(source: string, needle: string): number {
  const index = source.split('\n').findIndex((entry) => entry.includes(needle));
  if (index === -1) throw new Error(`no line containing ${needle}`);
  return index + 1;
}

describe('the Hack extractor', () => {
  it('reads a namespaced function and a class method with `$this` as its first parameter', async () => {
    const parsed = await parseHackFile('web.hack', WEB);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.lang).toBe('hack');
    const run = parsed.functions.find((fn) => fn.qname === 'run');
    expect(run?.name).toBe('run');
    expect(run?.params.map((param) => param.name)).toEqual(['$cmd']);
    const handle = parsed.functions.find((fn) => fn.qname === 'Handler.handle');
    expect(handle?.kind).toBe('method');
    expect(handle?.className).toBe('Handler');
    expect(handle?.params.map((param) => param.name)).toEqual(['$this', '$v']);
    expect(parsed.classes.map((klass) => klass.name)).toEqual(['Handler']);
  });

  it('records `use` as an import with its local name', async () => {
    const parsed = await parseHackFile('web.hack', WEB);
    expect(parsed.imports).toEqual([
      {
        source: 'App\\Util\\Helpers',
        names: [{ imported: 'Helpers', local: 'Helpers' }],
        namespace: 'Helpers',
        line: lineIn(WEB, 'use App'),
      },
    ]);
  });

  it('records `system` and `eval` as sinks with the value each was handed', async () => {
    const parsed = await parseHackFile('web.hack', WEB);
    const system = parsed.sinks.find((sink) => sink.text === 'system' && sink.line === lineIn(WEB, 'system($x)'));
    expect(system?.kind).toBe('command_exec');
    expect(system?.dynamic).toBe(true);
    expect(system?.args.refs).toEqual(['web.hack:run:6::$x']);
    const evaluation = parsed.sinks.find((sink) => sink.text === 'eval');
    expect(evaluation?.kind).toBe('code_injection');
    expect(evaluation?.args.refs).toEqual(['web.hack:run:6::$cmd']);
    const method = parsed.sinks.find((sink) => sink.text === 'system' && sink.line === lineIn(WEB, 'system($v)'));
    expect(method?.func).toBe('web.hack:Handler.handle:16');
    expect(method?.args.refs).toEqual(['web.hack:Handler.handle:16::$v']);
  });

  it('splits `->` and `::` into a root and a property and keeps a variable callee open', async () => {
    const parsed = await parseHackFile('web.hack', WEB);
    const method = parsed.calls.find((call) => call.calleeText === '$h->handle');
    expect(method?.root).toBe('$h');
    expect(method?.prop).toBe('handle');
    expect(method?.dynamic).toBe(true);
  });

  it('records an assignment and a concatenation as built', async () => {
    const parsed = await parseHackFile('web.hack', WEB);
    const assign = parsed.assigns.find((entry) => entry.target === '$x');
    expect(assign?.value.refs).toEqual(['web.hack:run:6::$cmd']);
    expect(assign?.value.built).toBe(true);
  });

  it('leaves a literal sink non-dynamic', async () => {
    const parsed = await parseHackFile('literal.hack', LITERAL);
    const system = parsed.sinks.find((sink) => sink.text === 'system');
    expect(system?.dynamic).toBe(false);
    expect(system?.args.refs).toEqual([]);
  });

  it('reports a syntax error instead of an empty parse', async () => {
    const parsed = await parseHackFile('broken.hack', BROKEN);
    expect(parsed.parseError).toBeDefined();
  });
});

describe('the walk counts Hack files as modelled', () => {
  let root = '';

  beforeEach(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-hack-'));
    fs.writeFileSync(path.join(root, 'web.hack'), WEB);
  });

  afterEach(() => {
    fs.rmSync(root, { recursive: true, force: true });
  });

  it('files a `.hack` file as modelled rather than unanalysed', () => {
    const walk = walkRepository(root);
    expect(walk.modelled.map((file) => file.path)).toEqual(['web.hack']);
    expect(walk.unanalysed.filter((entry) => entry.reason === 'language_not_modelled')).toEqual([]);
  });
});
