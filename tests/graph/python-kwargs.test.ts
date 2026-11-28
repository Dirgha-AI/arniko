/**
 * A keyword argument is half the call, and the graph used to keep only the other
 * half.
 *
 * `yaml.load` is two behaviours behind one name: with `Loader=SafeLoader` it
 * parses a document, with `Loader=Loader` it builds arbitrary Python objects
 * from it. The parser kept the value and dropped the name, so the sink matcher
 * judged the callee alone and called a safe-loader parse a deserialisation sink.
 * That is a false sink in the graph, which is the expensive kind: it makes a
 * `present` finding read as an unreachable one further down.
 *
 * The tests below go through the real Python parser, not a fixture of the
 * records, because the defect was in reading the tree.
 */

import { describe, expect, it } from 'vitest';
import { parsePyFile } from '../../src/graph/parse/python.js';

const SOURCE = `
import subprocess
import yaml

def handler(request):
    doc = request.form.get("doc")
    cmd = request.args.get("cmd")
    subprocess.run(cmd, shell=True, capture_output=True)
    subprocess.run([cmd], shell=False)
    yaml.load(doc, Loader=yaml.SafeLoader)
    yaml.load(doc, Loader=yaml.Loader)
    yaml.load(doc)
`;

async function parsed() {
  return parsePyFile('app/views.py', SOURCE);
}

describe('keyword arguments reach the call record', () => {
  it('names each keyword and keeps a chain value as written', async () => {
    const file = await parsed();
    const runs = file.calls.filter((call) => call.calleeText === 'subprocess.run');
    expect(runs).toHaveLength(2);
    // A literal is not a chain, so it carries no name: `literal` says which it
    // is, and a consumer that needs the value of a boolean keyword reads
    // `literal` and asks the source text.
    expect(runs[0]?.kwargs).toEqual([
      { name: 'shell', value: null, literal: true },
      { name: 'capture_output', value: null, literal: true },
    ]);
    expect(runs[1]?.kwargs).toEqual([{ name: 'shell', value: null, literal: true }]);
  });

  it('records a dotted loader as the chain it is', async () => {
    const file = await parsed();
    const loads = file.calls.filter((call) => call.calleeText === 'yaml.load');
    expect(loads.map((call) => call.kwargs?.[0]?.value)).toEqual(['yaml.SafeLoader', 'yaml.Loader', undefined]);
  });
});

describe('a loader that cannot build objects is not a deserialisation sink', () => {
  it('drops the safe-loader call and keeps the unsafe one', async () => {
    const file = await parsed();
    const loads = file.calls.filter((call) => call.calleeText === 'yaml.load');
    const sinkLines = new Set(file.sinks.filter((sink) => sink.kind === 'deserialization').map((sink) => sink.line));
    expect(sinkLines.has(loads[0]!.line), 'SafeLoader was reported as a deserialisation sink').toBe(false);
    expect(sinkLines.has(loads[1]!.line), 'Loader was not reported').toBe(true);
    // A call with no Loader at all is unknown, and unknown is not safe.
    expect(sinkLines.has(loads[2]!.line), 'a bare yaml.load was treated as safe').toBe(true);
  });

  it('leaves a command sink alone: the keyword does not decide that one', async () => {
    const file = await parsed();
    const command = file.sinks.filter((sink) => sink.kind === 'command_exec');
    expect(command).toHaveLength(2);
  });
});
