import { describe, expect, it } from 'vitest';
import {
  externalDirectiveMatches,
  parseExternalComment,
  type ExternalCommentLanguage,
  type ExternalDirective,
} from '../../src/index.js';
import { parseDirective } from '../../src/contract/inline.js';

describe('external compatibility comment syntax', () => {
  it('exports the parser and its types from the package root', () => {
    const language: ExternalCommentLanguage = 'javascript';
    const directive: ExternalDirective | null = parseExternalComment('// nosemgrep', language);
    expect(directive).toEqual({ error: null, ruleIds: null });
    expect(externalDirectiveMatches(directive, 'any.rule')).toBe(true);
  });

  it('accepts an unqualified JavaScript line comment with surrounding whitespace', () => {
    const directive = parseExternalComment('  // nosemgrep  ', 'javascript');
    expect(directive).toEqual({ error: null, ruleIds: null });
    expect(externalDirectiveMatches(directive, 'any.rule')).toBe(true);
  });

  it('accepts exact multiple rule ids and rejects every other id', () => {
    const directive = parseExternalComment('/* nosemgrep: alpha.one, beta-two/path */', 'javascript');
    expect(directive).toEqual({ error: null, ruleIds: ['alpha.one', 'beta-two/path'] });
    expect(externalDirectiveMatches(directive, 'alpha.one')).toBe(true);
    expect(externalDirectiveMatches(directive, 'beta-two/path')).toBe(true);
    expect(externalDirectiveMatches(directive, 'wrong.rule')).toBe(false);
    expect(externalDirectiveMatches(directive, 'alpha.one.extra')).toBe(false);
    expect(externalDirectiveMatches(directive, 'ALPHA.ONE')).toBe(false);
  });

  it('accepts bounded whitespace and one directive line in a multiline block', () => {
    expect(parseExternalComment('# nosemgrep : alpha.one,beta-two ', 'hash')).toEqual({
      error: null,
      ruleIds: ['alpha.one', 'beta-two'],
    });
    expect(parseExternalComment('/*\n * nosemgrep: alpha.one, beta-two\n */', 'javascript')).toEqual({
      error: null,
      ruleIds: ['alpha.one', 'beta-two'],
    });
    expect(parseExternalComment('/* nosemgrep */', 'javascript')).toEqual({ error: null, ruleIds: null });
  });

  it('does not read strings, prose, wrong comment languages or near-miss tokens', () => {
    const cases: Array<[string, ExternalCommentLanguage]> = [
      ['"// nosemgrep"', 'javascript'],
      ['plain nosemgrep text', 'javascript'],
      ['// mention nosemgrep in prose', 'javascript'],
      ['// nosemgrep_extra', 'javascript'],
      ['// NoSemgrep', 'javascript'],
      ['# nosemgrep', 'javascript'],
      ['// nosemgrep', 'hash'],
      ['/* nosemgrep */ trailing', 'javascript'],
      ['/* prose\n * nosemgrep\n */', 'javascript'],
      ['// nosemgrep\n// nosemgrep', 'javascript'],
      ['-- nosemgrep', 'hash'],
      ['<!-- nosemgrep -->', 'javascript'],
      ['// arniko:ignore -- a fixture', 'javascript'],
    ];
    for (const [comment, language] of cases) {
      expect(parseExternalComment(comment, language), comment).toBeNull();
    }
  });

  it.each([
    '// nosemgrep:',
    '// nosemgrep please',
    '// nosemgrep: alpha.one,',
    '// nosemgrep: ,alpha.one',
    '// nosemgrep: alpha.one beta-two',
    '// nosemgrep: alpha.one,,beta-two',
    '// nosemgrep: alpha.one; beta-two',
    '// nosemgrep: alpha.one, bad$id',
    '// nosemgrep: alpha.one -- reason',
    '// nosemgrep: -leading',
    '/*\n * nosemgrep\n * trailing prose\n */',
  ])('returns a non-matching error for malformed input: %s', (comment) => {
    const directive = parseExternalComment(comment, comment.startsWith('#') ? 'hash' : 'javascript');
    expect(directive).not.toBeNull();
    expect(directive?.error).toEqual(expect.any(String));
    expect(externalDirectiveMatches(directive, 'alpha.one')).toBe(false);
    expect(externalDirectiveMatches(directive, 'anything.else')).toBe(false);
  });

  it('keeps native reason-bearing parsing independent', () => {
    expect(parseExternalComment('// arniko:ignore -- a fixture', 'javascript')).toBeNull();
    expect(parseDirective('// nosemgrep')).toBeNull();
    expect(parseDirective('// arniko:ignore -- a fixture')).toEqual({ applies: 'self', reason: 'a fixture' });
    expect(externalDirectiveMatches(null, 'alpha.one')).toBe(false);
  });

  it('rejects non-string comment input with a TypeError', () => {
    expect(() => parseExternalComment(null as unknown as string, 'javascript')).toThrow(TypeError);
    expect(() => parseExternalComment(42 as unknown as string, 'hash')).toThrow(TypeError);
  });
});
