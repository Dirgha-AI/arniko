import { describe, expect, it } from 'vitest';
import { escapeJs } from '../../src/verify/templates/shared.js';

describe('escapeJs', () => {
  it('escapes carriage returns and Unicode line separators', () => {
    const input = "a\rb\u2028c\u2029d'e\\f\ng";
    const escaped = escapeJs(input);
    expect(escaped).not.toContain('\r');
    expect(escaped).not.toContain('\u2028');
    expect(escaped).not.toContain('\u2029');
    expect(Function(`return '${escaped}';`)()).toBe(input);
  });
});
