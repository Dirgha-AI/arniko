import { describe, expect, it } from 'vitest';
import { canonicalizeRuleMetadata } from '../../src/extensions/metadata.js';
import { parseRuleCollection } from '../../src/extensions/rules.js';

function collection(metadata?: string): string {
  return `version: arniko.rules/1
rules:
  - id: local.metadata-boundary
    severity: low
    message: A matched line.
    languages: [javascript]
    match:
      any:
        - kind: text
          pattern: unsafe()
${metadata ?? ''}`;
}

describe('rule collection metadata (SEM-RULE-030)', () => {
  it('retains nested scalars, arrays, null and compressed dotted keys in key order', () => {
    const loaded = parseRuleCollection(collection(`    metadata:
      zeta: 1
      policy.conservative: true
      nested:
        values: [one, 2, false, null]
      alpha:
        z: last
        a: first
`), 'nested.rules.yaml');
    expect(loaded.issues).toEqual([]);
    expect(Object.keys(loaded.collection?.rules[0]?.metadata ?? {})).toEqual(['alpha', 'nested', 'policy.conservative', 'zeta']);
    expect(loaded.collection?.rules[0]?.metadata).toEqual({
      zeta: 1,
      'policy.conservative': true,
      nested: { values: ['one', 2, false, null] },
      alpha: { z: 'last', a: 'first' },
    });
  });

  it.each([
    ['non-finite YAML', 'score: .inf', 'numbers must be finite'],
    ['overflowing YAML', 'score: 1e1000', 'numbers must be finite'],
    ['null root', '', 'metadata must be a plain object'],
    ['derived key', '__proto__: {}', "key '__proto__' is refused"],
  ])('refuses %s with its source and exact path', (_name, value, cause) => {
    const body = value === '' ? '    metadata: null\n' : `    metadata:\n      ${value}\n`;
    const loaded = parseRuleCollection(collection(body), 'invalid.rules.yaml');
    expect(loaded.collection).toBeNull();
    expect(loaded.issues).toEqual([expect.objectContaining({ source: 'invalid.rules.yaml' })]);
    expect(loaded.issues[0]?.path).toContain('rules.0.metadata');
    expect(loaded.issues[0]?.message).toContain(cause);
  });

  it('accepts the documented depth boundary but rejects a deeper container', () => {
    let value: unknown = 'leaf';
    for (let containers = 0; containers < 16; containers++) value = { next: value };
    expect(canonicalizeRuleMetadata(value).issues).toEqual([]);
    expect(canonicalizeRuleMetadata({ next: value }).issues[0]).toEqual(expect.objectContaining({
      path: `metadata${'.next'.repeat(16)}`,
      message: expect.stringContaining('nested containers'),
    }));
  });

  it('copies only plain data and refuses cycles, symbol keys and accessors without invoking them', () => {
    const cycle: { self?: unknown } = {};
    cycle.self = cycle;
    const symbol: Record<symbol, boolean> = { [Symbol('tag')]: true };
    let invoked = false;
    const hostile = { get value() { invoked = true; return 'unsafe'; } };
    for (const input of [cycle, { values: [cycle] }, symbol, hostile]) {
      expect(canonicalizeRuleMetadata(input).issues).toHaveLength(1);
    }
    expect(invoked).toBe(false);
  });

  it('includes the root container in the total entry allowance', () => {
    const over = { empty: [], ...Object.fromEntries(Array.from({ length: 1023 }, (_, index) => [`extra-${index}`, null])) };
    expect(canonicalizeRuleMetadata(over).issues[0]?.message).toContain('total entries');
  });

  it('charges nested containers towards the entry allowance without double-charging array slots', () => {
    const atLimit = { values: Array.from({ length: 1021 }, () => null) };
    const overLimit = { values: Array.from({ length: 1022 }, () => null) };
    expect(canonicalizeRuleMetadata(atLimit).issues).toEqual([]);
    expect(canonicalizeRuleMetadata(overLimit).issues[0]?.message).toContain('total entries and containers');
    expect(canonicalizeRuleMetadata({ empty: [] }).metadata?.empty).toEqual([]);
  });

  it('rejects an array that repeats a shared container past both global limits', () => {
    const shared: never[] = [];
    const aliased = { values: Array.from({ length: 17 }, () => shared) };
    expect(canonicalizeRuleMetadata(aliased).issues[0]?.message).toContain('16 retained containers');
  });

  it('preserves descriptor sets even when a Proxy reports unusual string-key order', () => {
    const input = new Proxy({ second: 2, first: 1 }, { ownKeys: (target) => Reflect.ownKeys(target).reverse() });
    expect(canonicalizeRuleMetadata(input)).toEqual({ metadata: { first: 1, second: 2 }, issues: [] });
  });

  it('bounds the total entries rather than merely each object', () => {
    const valid = Array.from({ length: 1021 }, (_, index) => `key-${index}`);
    expect(canonicalizeRuleMetadata({ values: valid }).issues).toEqual([]);
    expect(canonicalizeRuleMetadata({ ...valid, values: valid }).issues[0]?.message).toContain('total entries');
  });

  it('rejects a property that is not an ECMAScript array index instead of dropping it', () => {
    const values: string[] = [];
    values['4294967295'] = 'out-of-bounds';
    expect(canonicalizeRuleMetadata({ values }).issues).toEqual([
      expect.objectContaining({ path: 'metadata.values' }),
    ]);
  });

  it('counts all retained containers, not only ancestry depth', () => {
    const atLimit = Object.fromEntries(Array.from({ length: 15 }, (_, index) => [`key-${index}`, {}]));
    const overLimit = Object.fromEntries(Array.from({ length: 16 }, (_, index) => [`key-${index}`, {}]));
    expect(canonicalizeRuleMetadata(atLimit).issues).toEqual([]);
    expect(canonicalizeRuleMetadata(overLimit).issues[0]?.message).toContain('16 retained containers');
  });

  it('rejects a hostile descriptor snapshot rather than accepting a partial copy', () => {
    let calls = 0;
    const input = new Proxy({ keep: 1, drop: 2 }, {
      ownKeys() {
        calls += 1;
        return calls === 1 ? ['keep', 'drop'] : ['keep'];
      },
    });
    expect(canonicalizeRuleMetadata(input)).toEqual({
      metadata: undefined,
      issues: [expect.objectContaining({ path: 'metadata' })],
    });
  });

  it('distinguishes dotted literal keys from nested keys on exact failure paths', () => {
    const dotted = parseRuleCollection(collection('    metadata:\n      a.b: .inf\n'), 'dotted.rules.yaml');
    const nested = parseRuleCollection(collection('    metadata:\n      a:\n        b: .inf\n'), 'nested.rules.yaml');
    expect(dotted.issues[0]?.path).toBe('rules.0.metadata["a.b"]');
    expect(nested.issues[0]?.path).toBe('rules.0.metadata.a.b');
    expect(dotted.issues[0]?.path).not.toBe(nested.issues[0]?.path);
  });

  it('keeps the nested path when hostile object inspection throws', () => {
    const hostile = Proxy.revocable({ value: 1 }, {});
    hostile.revoke();
    expect(canonicalizeRuleMetadata({ 'a.b': hostile.proxy }).issues[0]?.path).toBe('metadata["a.b"]');
  });
});
