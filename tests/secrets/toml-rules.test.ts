/**
 * The compatible TOML rule loader: mapping, validation and detection.
 *
 * The fixture pack is committed under `tests/fixtures/secrets/` and its rules
 * are authored for these tests. A rule that loads must behave like a rule from
 * the shipped pack, including path scoping, explicit capture groups, entropy
 * floors and both OR and AND allowlists. A rule that is malformed must be
 * refused at load, never silently skipped.
 */

import { describe, expect, it } from 'vitest';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compileGitleaksPack, loadGitleaksPack } from '../../src/secrets/tomlRules.js';
import { parseTomlSubset, TomlParseError } from '../../src/secrets/toml.js';
import { detectText } from '../../src/secrets/detect.js';
import { SecretsScanner } from '../../src/secrets/index.js';

const FIXTURE = fileURLToPath(new URL('../fixtures/secrets/gitleaks-compat.toml', import.meta.url));
const TEXT = readFileSync(FIXTURE, 'utf8');
const pack = compileGitleaksPack(TEXT, { locator: 'tests/fixtures/secrets/gitleaks-compat.toml' });

const TOKEN = 'fx_tok_' + 'Q7mZ1pX5tR9wY2nC6vJ4hL8s';
const ASSIGNED = 'API_KEY="kQ7mZ1pX5tR9wY2nC6vJ4hL8"';
const WHOLE = 'fx_whole_' + '0123456789abcdef';
const AND_TOKEN = 'fx_and_' + 'AbCdEfGh12345678';
const AND_DUMMY = 'fx_and_' + 'dummyAbCdEf12345';
const GLOBAL_TOKEN = 'fx_and_' + 'globalexample123';

function hits(text: string, file: string) {
  return detectText(text, file, pack).filter((entry) => entry.suppressed === null);
}

describe('the compatible TOML pack maps into the detector', () => {
  it('loads the committed fixture pack with its ids, fields and citation', () => {
    expect(pack.id).toBe('fixture-toml-pack');
    expect(pack.version).toBe('1.0.0');
    expect(pack.rules).toHaveLength(4);
    expect(pack.digest).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(pack.licence).toBe('LicenseRef-Operator-Supplied');

    const example = pack.rules.find((rule) => rule.id === 'fixture.example-token');
    expect(example).toMatchObject({
      description: 'A fixture token is committed in a config file.',
      entropy: 3.0,
      secretGroup: 1,
      keywords: ['fx_tok_'],
      path: '(?:^|/)config/',
      provider: 'fixture',
    });
    expect(example?.pattern).toBeInstanceOf(RegExp);
    expect(example?.pathPattern).toBeInstanceOf(RegExp);

    const assigned = pack.rules.find((rule) => rule.id === 'fixture.assignment-key');
    expect(assigned?.allowlists).toHaveLength(1);
    expect(assigned?.allowlists[0]).toMatchObject({
      condition: 'OR',
      regexTarget: 'secret',
      stopwords: ['example', 'placeholder'],
    });
    expect(pack.allowlists).toHaveLength(1);
    expect(pack.allowlists[0]?.paths).toHaveLength(1);
  });

  it('honours secretGroup, path scoping and entropy', () => {
    expect(hits(`# ${TOKEN}`, 'config/app.env').map((entry) => entry.match.rule.id)).toEqual([
      'fixture.example-token',
    ]);
    expect(hits(`# ${TOKEN}`, 'src/app.env')).toHaveLength(0);
    expect(hits(`# ${TOKEN}`, 'config/app.env')[0]?.match.secret).toBe(TOKEN);

    // Entropy floor: the right shape, the wrong shape inside.
    const flat = 'fx_tok_' + 'a'.repeat(24);
    expect(hits(flat, 'config/app.env')).toHaveLength(0);
  });

  it('treats an omitted secretGroup as the whole match, as the compatible format does', () => {
    const found = hits(`TOKEN=${WHOLE}\n`, '.env');
    expect(found.map((entry) => entry.match.rule.id)).toEqual(['fixture.whole-match-token']);
    expect(found[0]?.match.secret).toBe(WHOLE);
    // The rule's path scope is enforced too.
    expect(hits(`TOKEN=${WHOLE}\n`, 'src/app.txt')).toHaveLength(0);
  });

  it('suppresses per-rule allowlist paths, regexes and stopwords', () => {
    expect(hits(ASSIGNED, 'src/app.env')).toHaveLength(1);
    expect(hits(ASSIGNED, 'docs/app.env')).toHaveLength(0);
    expect(hits('API_KEY="fx_placeholderQ7mZ1pX5tR9"', 'src/app.env')).toHaveLength(0);
    expect(hits('API_KEY="exampleQ7mZ1pX5tR9wY2nC6vJ4"', 'src/app.env')).toHaveLength(0);
  });

  it('requires every present criterion for an AND allowlist', () => {
    // Both path and stopword match: suppressed.
    expect(hits(`# ${AND_DUMMY}`, 'tests/app.env')).toHaveLength(0);
    // Path matches, stopword does not: reported.
    expect(hits(`# ${AND_TOKEN}`, 'tests/app.env')).toHaveLength(1);
    // Stopword matches, path does not: reported.
    expect(hits(`# ${AND_DUMMY}`, 'src/app.env')).toHaveLength(1);
  });

  it('applies the pack-wide allowlist by path and stopword', () => {
    expect(hits(`# ${TOKEN}`, 'examples/app.env')).toHaveLength(0);
    expect(hits(`# ${GLOBAL_TOKEN}`, 'src/app.env')).toHaveLength(0);
  });

  it('loads the fixture through the scanner when packPath ends in .toml', async () => {
    const root = mkdtempSync(join(tmpdir(), 'arniko-toml-scan-'));
    writeFileSync(join(root, 'app.env'), `# ${AND_TOKEN}\n`);
    const result = await new SecretsScanner({ packPath: FIXTURE }).run({ type: 'codebase', identifier: root });
    expect(result.status).toBe('completed');
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]?.ruleId).toBe('fixture.and-allowlist');
    expect(result.findings[0]?.ruleSource?.licence).toBe('LicenseRef-Operator-Supplied');
    const packs = result.metadata?.['rulePacks'] as Array<{ id: string; version: string }> | undefined;
    const citation = packs?.[0];
    expect(citation).toMatchObject({ id: 'fixture-toml-pack', version: '1.0.0' });
  });

  it('reads the TOML subset including triple-quoted strings, arrays and inline tables', () => {
    const parsed = parseTomlSubset(`
# comment
title = "x # not a comment"
number = 3.5
flag = true
list = [
  'one',
  "two",
]
inline = { a = 1, b = "two" }

[[items]]
name = '''multi
line'''
`);
    expect(parsed['title']).toBe('x # not a comment');
    expect(parsed['number']).toBe(3.5);
    expect(parsed['flag']).toBe(true);
    expect(parsed['list']).toEqual(['one', 'two']);
    expect(parsed['inline']).toEqual({ a: 1, b: 'two' });
    expect((parsed['items'] as Array<{ name: string }>)[0]?.name).toBe('multi\nline');
  });
});

describe('the compatible TOML loader rejects bad rules', () => {
  const base = (rule: string, extra = ''): string => `
${extra}
[[rules]]
${rule}
`;

  it('rejects malformed TOML with a line and column', () => {
    expect(() => parseTomlSubset('[[rules]]\nid = "x"\nregex = "unterminated')).toThrow(TomlParseError);
    expect(() => compileGitleaksPack('[[rules]]\nid = "x"\n')).toThrow(/description|regex/);
  });

  it('rejects a pack with no rules or an unsupported top-level field', () => {
    expect(() => compileGitleaksPack('[[rules]]\nid = "a"\n')).toThrow(/description|regex/);
    expect(() => compileGitleaksPack('title = "x"\n')).toThrow(/no rules/);
    expect(() => compileGitleaksPack('mystery = 1\n[[rules]]\nid = "a"\ndescription = "d"\nregex = "a"')).toThrow(
      /unsupported top-level field 'mystery'/
    );
  });

  it('rejects a rule missing an id, description or regex', () => {
    expect(() => compileGitleaksPack(base('description = "d"\nregex = "a"'))).toThrow(/no id/);
    expect(() => compileGitleaksPack(base('id = "a"\nregex = "a"'))).toThrow(/no description/);
    expect(() => compileGitleaksPack(base('id = "a"\ndescription = "d"'))).toThrow(/no regex/);
  });

  it('rejects duplicate ids and unsupported rule fields', () => {
    expect(() =>
      compileGitleaksPack(`
[[rules]]
id = "dup"
description = "d"
regex = "a"

[[rules]]
id = "dup"
description = "d"
regex = "b"
`)
    ).toThrow(/share the id/);
    expect(() => compileGitleaksPack(base('id = "a"\ndescription = "d"\nregex = "a"\nsecertGroup = 1'))).toThrow(
      /unsupported field 'secertGroup'/
    );
  });

  it('rejects invalid regex, entropy, secretGroup and path expressions', () => {
    expect(() => compileGitleaksPack(base('id = "a"\ndescription = "d"\nregex = "("'))).toThrow(/invalid regex/);
    expect(() => compileGitleaksPack(base('id = "a"\ndescription = "d"\nregex = "a"\nentropy = 9'))).toThrow(
      /invalid entropy/
    );
    expect(() => compileGitleaksPack(base('id = "a"\ndescription = "d"\nregex = "(a)"\nsecretGroup = 2'))).toThrow(
      /secretGroup 2/
    );
    expect(() => compileGitleaksPack(base('id = "a"\ndescription = "d"\nregex = "a"\npath = "("'))).toThrow(
      /invalid path expression/
    );
  });

  it('rejects a malformed or empty allowlist', () => {
    expect(() =>
      compileGitleaksPack(
        base('id = "a"\ndescription = "d"\nregex = "a"\n[rules.allowlist]\ncondition = "XOR"\nstopwords = ["x"]')
      )
    ).toThrow(/condition must be OR or AND/);
    expect(() =>
      compileGitleaksPack(base('id = "a"\ndescription = "d"\nregex = "a"\n[rules.allowlist]\nregexes = ["("]'))
    ).toThrow(/invalid regex expression/);
    expect(() =>
      compileGitleaksPack(base('id = "a"\ndescription = "d"\nregex = "a"\n[rules.allowlist]\ndescription = "empty"'))
    ).toThrow(/names no paths, regexes or stopwords/);
  });

  it('caches a loaded pack by path', () => {
    const first = loadGitleaksPack(FIXTURE);
    const second = loadGitleaksPack(FIXTURE);
    expect(second).toBe(first);
  });
});
