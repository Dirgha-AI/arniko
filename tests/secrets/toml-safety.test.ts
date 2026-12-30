import { describe, expect, it } from 'vitest';
import { parseTomlSubset, TomlParseError } from '../../src/secrets/toml.js';

describe('the TOML subset parser refuses prototype-polluting keys', () => {
  it('rejects __proto__, constructor and prototype table headers', () => {
    expect(() => parseTomlSubset('[__proto__]\npolluted = true\n')).toThrow(TomlParseError);
    expect(() => parseTomlSubset('[constructor]\nx = 1\n')).toThrow(TomlParseError);
    expect(() => parseTomlSubset('[prototype]\nx = 1\n')).toThrow(TomlParseError);
    expect(({} as Record<string, unknown>)['polluted']).toBeUndefined();
  });

  it('rejects dangerous keys in dotted paths and inline tables', () => {
    expect(() => parseTomlSubset('__proto__.polluted = true\n')).toThrow(TomlParseError);
    expect(() => parseTomlSubset('"__proto__".polluted = true\n')).toThrow(TomlParseError);
    expect(() => parseTomlSubset('x = { __proto__ = 1 }\n')).toThrow(TomlParseError);
    expect(({} as Record<string, unknown>)['polluted']).toBeUndefined();
  });

  it('still parses ordinary nested tables', () => {
    const parsed = parseTomlSubset('[a.b]\nx = 1\n');
    const nested = parsed['a'] as Record<string, Record<string, unknown>>;
    expect(nested['b']?.['x']).toBe(1);
  });
});
