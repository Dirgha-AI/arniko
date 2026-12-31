import { describe, expect, it } from 'vitest';
import { parseArgs, type FlagSpec } from '../src/cli/args.js';

const spec: FlagSpec[] = [
  { name: 'json', kind: 'boolean' },
  { name: 'out', kind: 'value' },
  { name: 'scan', kind: 'value' },
  { name: 'finding', kind: 'repeatable' },
  { name: 't', kind: 'value', short: 't' },
];

describe('schema-driven argument parsing', () => {
  it('a boolean never consumes the token after it', () => {
    const parsed = parseArgs(['--json', 'report.json'], spec);
    expect(parsed.flags).toEqual({ json: true });
    expect(parsed.positional).toEqual(['report.json']);
    expect(parsed.errors).toEqual([]);
  });

  it('a value option takes the next token, or the text after =', () => {
    expect(parseArgs(['--out', 'report.md'], spec).flags).toEqual({ out: 'report.md' });
    expect(parseArgs(['--out=report.md'], spec).flags).toEqual({ out: 'report.md' });
    expect(parseArgs(['--scan', '-'], spec).flags).toEqual({ scan: '-' });
  });

  it('a value option with no value is an error, not true', () => {
    const missing = parseArgs(['--out'], spec);
    expect(missing.flags).toEqual({});
    expect(missing.errors).toEqual(["option '--out' requires a value"]);

    const followedByOption = parseArgs(['--out', '--json'], spec);
    expect(followedByOption.flags).toEqual({ json: true });
    expect(followedByOption.errors).toEqual(["option '--out' requires a value"]);
  });

  it('a repeatable option collects every occurrence', () => {
    const parsed = parseArgs(['--finding', 'a.ts:1', '--finding=b.ts:2'], spec);
    expect(parsed.flags).toEqual({ finding: ['a.ts:1', 'b.ts:2'] });
    expect(parsed.errors).toEqual([]);
  });

  it('an unknown option is reported as written and consumes nothing', () => {
    const parsed = parseArgs(['--targt', 'src', '-x'], spec);
    expect(parsed.unknown).toEqual(['--targt', '-x']);
    expect(parsed.positional).toEqual(['src']);
    expect(parsed.flags).toEqual({});
  });

  it('reads short aliases and stops options at --', () => {
    expect(parseArgs(['-t', 'checkout'], spec).flags).toEqual({ t: 'checkout' });
    const afterTerminator = parseArgs(['--json', '--', '--out'], spec);
    expect(afterTerminator.flags).toEqual({ json: true });
    expect(afterTerminator.positional).toEqual(['--out']);
  });

  it('an explicit boolean value is honoured', () => {
    expect(parseArgs(['--json=false'], spec).flags).toEqual({ json: false });
    expect(parseArgs(['--json=true'], spec).flags).toEqual({ json: true });
  });
});
