/**
 * SPDX parsing and normalization, as a matrix.
 *
 * Each case is a raw string a real manifest writes and the canonical answer
 * this reader must give. The malformed cases assert the message names the
 * problem and its offset, because "invalid expression" with no location is the
 * error that makes an operator guess.
 */

import { describe, expect, it } from 'vitest';
import {
  alternativeFamily,
  bestAlternativeFamily,
  familyOf,
  normalizeLicenseId,
  parseSpdxExpression,
  renderAlternative,
} from '../../src/compliance/license/spdx.js';

describe('normalization', () => {
  it.each([
    ['MIT', 'MIT'],
    ['mit', 'MIT'],
    ['MIT License', 'MIT'],
    ['MIT/X11', 'MIT'],
    ['Apache 2.0', 'Apache-2.0'],
    ['Apache-2', 'Apache-2.0'],
    ['apache license 2.0', 'Apache-2.0'],
    ['isc license', 'ISC'],
    ['MPL 2.0', 'MPL-2.0'],
    ['GPLv3', 'GPL-3.0-only'],
    ['LGPLv3', 'LGPL-3.0-only'],
    ['AGPLv3', 'AGPL-3.0-only'],
    ['unlicensed', 'LicenseRef-Proprietary'],
    ['LicenseRef-Custom', 'LicenseRef-Custom'],
    ['licenseref-custom', 'LicenseRef-custom'],
    ['DocumentRef-doc:LicenseRef-custom', 'DocumentRef-doc:LicenseRef-custom'],
  ])('%s normalizes to %s', (raw, expected) => {
    expect(normalizeLicenseId(raw).id).toBe(expected);
  });

  it.each([
    ['GPL-2.0', 'GPL-2.0-only'],
    ['GPL-2.0+', 'GPL-2.0-or-later'],
    ['GPL-3.0', 'GPL-3.0-only'],
    ['LGPL-2.1', 'LGPL-2.1-only'],
    ['AGPL-3.0', 'AGPL-3.0-only'],
  ])('%s is deprecated and becomes %s', (raw, expected) => {
    const normalized = normalizeLicenseId(raw);
    expect(normalized.id).toBe(expected);
    expect(normalized.deprecated).toBe(true);
  });

  it('canonical ids are not marked deprecated', () => {
    expect(normalizeLicenseId('GPL-3.0-only').deprecated).toBe(false);
    expect(normalizeLicenseId('MIT').deprecated).toBe(false);
  });

  it.each([
    ['MIT', 'permissive'],
    ['Apache-2.0', 'permissive'],
    ['MPL-2.0', 'weak-copyleft'],
    ['LGPL-3.0-or-later', 'weak-copyleft'],
    ['GPL-3.0-only', 'copyleft'],
    ['AGPL-3.0-only', 'copyleft'],
    ['SSPL-1.0', 'copyleft'],
    ['EUPL-1.2', 'copyleft'],
    ['OSL-3.0', 'copyleft'],
    ['Foobar-1.0', 'unknown'],
    ['LicenseRef-Custom', 'unknown'],
  ])('%s is in the %s family', (id, family) => {
    expect(familyOf(id)).toBe(family);
  });
});

describe('expressions', () => {
  it('normalizes ids without changing the structure', () => {
    const parsed = parseSpdxExpression('mit OR apache-2.0 AND mpl-2.0');
    expect(parsed.valid).toBe(true);
    expect(parsed.normalized).toBe('MIT OR Apache-2.0 AND MPL-2.0');
  });

  it('AND binds tighter than OR', () => {
    const parsed = parseSpdxExpression('MIT OR Apache-2.0 AND MPL-2.0');
    expect(parsed.alternatives.map(renderAlternative)).toEqual(['MIT', 'Apache-2.0 AND MPL-2.0']);
  });

  it('parentheses change the alternatives, not just the rendering', () => {
    const parsed = parseSpdxExpression('(MIT OR Apache-2.0) AND MPL-2.0');
    expect(parsed.normalized).toBe('(MIT OR Apache-2.0) AND MPL-2.0');
    expect(parsed.alternatives.map(renderAlternative).sort()).toEqual(['Apache-2.0 AND MPL-2.0', 'MIT AND MPL-2.0']);
  });

  it('keeps a WITH exception attached to its term', () => {
    const parsed = parseSpdxExpression('GPL-2.0-only WITH Classpath-exception-2.0');
    expect(parsed.valid).toBe(true);
    expect(parsed.normalized).toBe('GPL-2.0-only WITH Classpath-exception-2.0');
    expect(parsed.terms[0]?.exception).toBe('Classpath-exception-2.0');
  });

  it('reads a deprecated id inside a compound expression', () => {
    const parsed = parseSpdxExpression('GPL-2.0+ AND MIT');
    expect(parsed.valid).toBe(true);
    expect(parsed.normalized).toBe('GPL-2.0-or-later AND MIT');
    expect(parsed.terms.filter((term) => term.deprecated)).toHaveLength(1);
  });

  it('accepts the operators in any case', () => {
    expect(parseSpdxExpression('MIT or Apache-2.0').normalized).toBe('MIT OR Apache-2.0');
    expect(parseSpdxExpression('MIT and Apache-2.0').normalized).toBe('MIT AND Apache-2.0');
  });

  it('reads a LicenseRef as an unknown term, not as a syntax error', () => {
    const parsed = parseSpdxExpression('MIT OR LicenseRef-Proprietary');
    expect(parsed.valid).toBe(true);
    expect(parsed.terms.map((term) => term.id)).toEqual(['MIT', 'LicenseRef-Proprietary']);
  });

  it('deduplicates repeated alternatives', () => {
    const parsed = parseSpdxExpression('MIT OR MIT');
    expect(parsed.alternatives.map(renderAlternative)).toEqual(['MIT']);
  });

  it.each([
    ['Apache-2.0 AND LGPL-3.0-or-later', 'weak-copyleft'],
    ['MIT OR CC0-1.0', 'permissive'],
    ['GPL-2.0-only WITH Classpath-exception-2.0', 'copyleft'],
  ])('reads %s as %s', (expression, family) => {
    const parsed = parseSpdxExpression(expression);
    expect(parsed.valid).toBe(true);
    expect(bestAlternativeFamily(parsed.alternatives)).toBe(family);
  });
});

describe('malformed expressions', () => {
  it.each([
    ['', 'empty'],
    ['   ', 'empty'],
    ['MIT AND', 'license id was expected'],
    ['AND MIT', 'found "AND"'],
    ['MIT OR OR Apache-2.0', 'found "OR"'],
    ['(MIT', 'never closed'],
    ['MIT)', 'no matching'],
    ['MIT Apache-2.0', 'need AND or OR'],
    ['GPL-2.0-only WITH', 'license id was expected'],
    ['(MIT OR GPL-3.0-only) WITH Classpath-exception-2.0', 'compound expression'],
    ['MIT@2.0', 'unexpected character'],
  ])('%j is rejected with a message naming %s', (expression, fragment) => {
    const parsed = parseSpdxExpression(expression);
    expect(parsed.valid).toBe(false);
    expect(parsed.errors.join(' ')).toContain(fragment);
  });

  it('reports the offset of the operator that has no operand', () => {
    const parsed = parseSpdxExpression('MIT AND');
    expect(parsed.errors[0]).toContain('offset');
  });

  it('never throws, whatever the string', () => {
    for (const expression of ['(', ')', 'AND', 'WITH', 'MIT WITH', '((((', '::::']) {
      expect(() => parseSpdxExpression(expression)).not.toThrow();
    }
  });
});

describe('family of an alternative', () => {
  const term = (expression: string) => {
    const parsed = parseSpdxExpression(expression);
    const alternative = parsed.alternatives[0];
    if (!alternative) throw new Error(`no alternative for ${expression}`);
    return alternative;
  };

  it.each([
    ['MIT AND Apache-2.0', 'permissive'],
    ['MIT AND MPL-2.0', 'weak-copyleft'],
    ['MIT AND GPL-3.0-only', 'copyleft'],
    ['MIT AND Foobar-1.0', 'unknown'],
    ['MPL-2.0 AND GPL-3.0-only', 'copyleft'],
  ])('%s is %s', (expression, family) => {
    expect(alternativeFamily(term(expression))).toBe(family);
  });

  it('takes the best alternative, because OR is a choice', () => {
    const parsed = parseSpdxExpression('GPL-3.0-only OR MIT');
    expect(bestAlternativeFamily(parsed.alternatives)).toBe('permissive');
  });

  it('does not let an unknown term hide behind a strong one', () => {
    const parsed = parseSpdxExpression('GPL-3.0-only OR Foobar-1.0');
    expect(bestAlternativeFamily(parsed.alternatives)).toBe('unknown');
  });
});
