/**
 * A check document is refused when this build cannot read it.
 *
 * Each case here is a way a check could otherwise become a rule that silently
 * never fires: an unknown version, a misspelt key, a pattern that does not
 * compile, or a value the operator needs and was not given.
 */

import { describe, expect, it } from 'vitest';
import { parseCheckDocument } from '../../src/extensions/spec.js';
import { WILDCARD_DOCUMENT } from './fixtures.js';

const valid = WILDCARD_DOCUMENT;

describe('parsing a check document', () => {
  it('reads a well-formed document', () => {
    const result = parseCheckDocument(valid, 'no-wildcard.check.yaml');
    expect(result.check?.id).toBe('acme/no-wildcard-action');
    expect(result.check?.match.all).toHaveLength(1);
    expect(result.issues).toEqual([]);
  });

  it('refuses a document version this build does not read, and names the version', () => {
    const result = parseCheckDocument(valid.replace('arniko.check/1', 'arniko.check/2'), 'future.check.yaml');
    expect(result.check).toBeNull();
    expect(result.issues).toHaveLength(1);
    expect(result.issues[0]?.path).toBe('version');
    expect(result.issues[0]?.message).toContain('arniko.check/2');
    expect(result.issues[0]?.message).toContain('arniko.check/1');
  });

  it('refuses a misspelt key instead of ignoring it', () => {
    const result = parseCheckDocument(valid.replace('severity: high', 'severty: high'), 'typo.check.yaml');
    expect(result.check).toBeNull();
    expect(result.issues.map((issue) => issue.message).join(' ')).toMatch(/severity|unrecognized/i);
  });

  it('refuses a pattern that does not compile', () => {
    const result = parseCheckDocument(valid.replace('pattern: \'Action\\s*=\\s*"\\*"\'', "pattern: '[unclosed'"), 'bad-regex.check.yaml');
    expect(result.check).toBeNull();
    expect(result.issues.some((issue) => issue.path.includes('pattern'))).toBe(true);
  });

  it('refuses a check with no condition', () => {
    const document = valid.slice(0, valid.indexOf('match:')) + 'match: {}\n';
    const result = parseCheckDocument(document, 'empty.check.yaml');
    expect(result.check).toBeNull();
    expect(result.issues.some((issue) => issue.path.includes('match'))).toBe(true);
  });

  it('refuses an expected finding that names a file the example does not hold', () => {
    const document = valid.replace('      - file: main.tf\n        line: 4', '      - file: other.tf\n        line: 4');
    const result = parseCheckDocument(document, 'wrong-file.check.yaml');
    expect(result.check).toBeNull();
    expect(result.issues.map((issue) => issue.message).join(' ')).toMatch(/other\.tf/);
  });

  it('refuses an example file that climbs out of its fixture', () => {
    const document = valid.replace('      main.tf: |', '      ../escape.tf: |');
    const result = parseCheckDocument(document, 'escape.check.yaml');
    expect(result.check).toBeNull();
    expect(result.issues.map((issue) => issue.message).join(' ')).toMatch(/relative path/);
  });

  it('refuses a document that is not a mapping', () => {
    const result = parseCheckDocument('- just\n- a list\n', 'list.check.yaml');
    expect(result.check).toBeNull();
    expect(result.issues[0]?.message).toMatch(/mapping/);
  });

  it('reports a YAML syntax error rather than throwing', () => {
    const result = parseCheckDocument('version: arniko.check/1\n  bad: [unclosed\n', 'broken.check.yaml');
    expect(result.check).toBeNull();
    expect(result.issues[0]?.message).toMatch(/does not parse/);
  });

  it('refuses a deeply nested JSON document before validation', () => {
    let document: unknown = { version: 'arniko.check/1' };
    for (let i = 0; i < 200; i++) document = { nested: document };
    const result = parseCheckDocument(JSON.stringify(document), 'deep.check.json');
    expect(result.check).toBeNull();
    expect(result.issues[0]?.message).toMatch(/depth/);
  });

  it('dispatches an opengrep-style multiline pattern without complaint', () => {
    const document = valid.replace(
      "      pattern: 'Action\\s*=\\s*\"\\*\"'",
      "      pattern: 'Action\\s*=\\s*\"\\*\"'\n      multiline: true"
    );
    const result = parseCheckDocument(document, 'multiline.check.yaml');
    expect(result.issues).toEqual([]);
  });
});
