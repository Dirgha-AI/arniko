/**
 * Dart in the code graph.
 *
 * Pinned here: a class method and its constructor are qualified names, `this`
 * is a method parameter, `Process.run` is a command sink whose value is the
 * argument list, `File(p).writeAsString` writes and `File(p).readAsString`
 * reads even though the constructor call is chained, `stdin.readLineSync` is a
 * stdin source, an `import … as` names its alias, `main`'s parameters are the
 * command line, and a syntax error is reported rather than read as empty.
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { walkRepository } from '../../../src/graph/indexer.js';
import { parseDartFile } from '../../../src/graph/parse/dart.js';

const CLI = `import 'dart:io';

class Runner {
  final String name;
  Runner(this.name);

  int run(String cmd) {
    return cmd.length;
  }
}

void main(List<String> args) {
  Process.run('sh', ['-c', args[1]]);
}
`;

const FILES = `import 'dart:io' as io;

Future<void> write(String p, String body) async {
  await io.File(p).writeAsString(body);
  var text = await io.File(p).readAsString();
  var line = stdin.readLineSync();
  print(text + line);
}
`;

const BROKEN = 'class A { void f( { }\n';

function lineIn(source: string, needle: string): number {
  const index = source.split('\n').findIndex((entry) => entry.includes(needle));
  if (index === -1) throw new Error(`no line containing ${needle}`);
  return index + 1;
}

let root = '';

beforeEach(() => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-dart-'));
  fs.writeFileSync(path.join(root, 'cli.dart'), CLI);
  fs.writeFileSync(path.join(root, 'files.dart'), FILES);
});

afterEach(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

describe('the Dart extractor', () => {
  it('reads a method, a constructor and `this` as a parameter', async () => {
    const parsed = await parseDartFile('cli.dart', CLI);
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.lang).toBe('dart');
    const run = parsed.functions.find((fn) => fn.qname === 'Runner.run');
    expect(run?.kind).toBe('method');
    expect(run?.params.map((param) => param.name)).toEqual(['this', 'cmd']);
    const ctor = parsed.functions.find((fn) => fn.qname === 'Runner.Runner');
    expect(ctor?.kind).toBe('constructor');
    expect(parsed.console.some((entry) => entry.handlerId === `cli.dart:main:${lineIn(CLI, 'void main')}`)).toBe(true);
  });

  it('records `Process.run` as a command sink with the argument list as its value', async () => {
    const parsed = await parseDartFile('cli.dart', CLI);
    const call = parsed.calls.find((entry) => entry.calleeText === 'Process.run');
    expect(call?.root).toBe('Process');
    expect(call?.prop).toBe('run');
    const sink = parsed.sinks.find((entry) => entry.text === 'Process.run');
    expect(sink?.kind).toBe('command_exec');
    expect(sink?.line).toBe(lineIn(CLI, "Process.run('sh'"));
    expect(sink?.dynamic).toBe(true);
    expect(sink?.args.refs).toEqual([`cli.dart:main:${lineIn(CLI, 'void main')}::args`]);
  });

  it('reads a chained `File(p).writeAsString` as a write and `readAsString` as a read', async () => {
    const parsed = await parseDartFile('files.dart', FILES);
    const write = parsed.sinks.find((entry) => entry.kind === 'fs_write');
    expect(write?.args.refs).toEqual(['files.dart:write:3::body']);
    const read = parsed.sinks.find((entry) => entry.kind === 'fs_read');
    expect(read?.args.refs).toEqual(['files.dart:write:3::p']);
  });

  it('reads `stdin.readLineSync` as a stdin source and records the import alias', async () => {
    const parsed = await parseDartFile('files.dart', FILES);
    expect(parsed.calls.find((entry) => entry.calleeText === 'stdin.readLineSync')?.source).toBe(true);
    expect(parsed.sources.some((entry) => entry.root === 'stdin.readLineSync')).toBe(true);
    expect(parsed.imports).toEqual([
      { source: 'dart:io', names: [{ imported: 'default', local: 'io' }], namespace: 'io', line: 1 },
    ]);
  });

  it('reports a syntax error instead of an empty parse', async () => {
    const parsed = await parseDartFile('broken.dart', BROKEN);
    expect(parsed.parseError).toBeDefined();
  });

  it('files a `.dart` file as modelled', () => {
    const walk = walkRepository(root);
    expect(walk.modelled.map((file) => file.path).sort()).toEqual(['cli.dart', 'files.dart']);
    expect(walk.unanalysed.filter((entry) => entry.reason === 'language_not_modelled')).toEqual([]);
  });
});
