/**
 * Reading a pack: the header it declares, how its fixtures are named, and every
 * fault in the file reported rather than thrown.
 *
 * The header is what makes a pack citable and findable. A file whose header is
 * missing still yields its rules here, so the run can say what it could not
 * cite instead of stopping before it looked.
 */

import { describe, expect, it } from 'vitest';
import { join } from 'node:path';
import {
  fixtureDirectoryName,
  isPackFile,
  readPack,
  readPackHeader,
} from '../../src/rules/pack.js';
import { scratchTree } from './stub-engine.js';

const RULE = `  - id: arniko.path-traversal.python
    languages: [python]
    severity: ERROR
    message: A request value reaches open().
    pattern: open($X)
`;

function packFile(header: string[], extra: string[] = []): string {
  const root = scratchTree({ 'rules/pack.yml': [...header, 'rules:', RULE, ...extra].join('\n') });
  return join(root, 'rules', 'pack.yml');
}

describe('a pack declares what a result cites', () => {
  it('reads the id and version from the header', () => {
    const file = packFile(['# pack: arniko-python-web', '# version: 1.2.3']);
    expect(readPackHeader(file)).toEqual({ id: 'arniko-python-web', version: '1.2.3' });
    expect(readPack(file)).toMatchObject({ id: 'arniko-python-web', version: '1.2.3', problems: [] });
  });

  it('reads the rules, with the languages each one declares', () => {
    const pack = readPack(packFile(['# pack: p', '# version: 1.0.0']));
    expect(pack.rules).toEqual([{ id: 'arniko.path-traversal.python', languages: ['python'] }]);
  });

  it('defaults the fixture root to fixtures/ beside the pack', () => {
    const file = packFile(['# pack: p', '# version: 1.0.0']);
    expect(readPack(file).fixturesRoot).toBe(join(file, '..', 'fixtures'));
  });

  it('resolves a declared fixture root against the pack file, not the working directory', () => {
    const file = packFile(['# pack: p', '# version: 1.0.0', '# fixtures: ../shared-fixtures']);
    expect(readPack(file).fixturesRoot).toBe(join(file, '..', '..', 'shared-fixtures'));
  });

  it('tells a pack from a YAML file that only quotes the header inside a message', () => {
    expect(isPackFile('# pack: p\nrules: []\n')).toBe(true);
    expect(isPackFile('rules:\n  - id: x\n    message: "# pack: not a header"\n')).toBe(false);
  });
});

describe('fixture naming is declared, never deduced', () => {
  it('names a fixture directory by the last segment of the id by default', () => {
    const rule = { id: 'arniko-crypto.ecb-cipher', languages: [] };
    expect(fixtureDirectoryName(rule, 'rule')).toEqual({ name: 'ecb-cipher' });
  });

  it('names it by the second segment when the pack says class', () => {
    const rule = { id: 'arniko.path-traversal.python', languages: [] };
    expect(fixtureDirectoryName(rule, 'class')).toEqual({ name: 'path-traversal' });
  });

  it('refuses to name a directory it cannot derive, rather than falling back', () => {
    expect(fixtureDirectoryName({ id: 'bare', languages: [] }, 'class')).toEqual({
      problem: "the pack names fixtures by class and 'bare' has no second dot-separated segment, so there is no class to name them by",
    });
  });

  it('reads the declared naming and refuses one that is not a name it knows', () => {
    expect(readPack(packFile(['# pack: p', '# version: 1.0.0', '# fixture-name: class'])).fixtureNaming).toBe('class');

    const unknown = readPack(packFile(['# pack: p', '# version: 1.0.0', '# fixture-name: language']));
    expect(unknown.fixtureNaming).toBe('rule');
    expect(unknown.problems.join(' ')).toContain("declares fixture-name 'language'");
  });
});

describe('a pack reports every fault in it', () => {
  it('names the header it is missing, and still reads the rules', () => {
    const pack = readPack(packFile([]));
    expect(pack.id).toBe('');
    expect(pack.rules).toHaveLength(1);
    expect(pack.problems.join(' ')).toContain("declares no pack id. Add '# pack: <id>'");
    expect(pack.problems.join(' ')).toContain("declares no version. Add '# version: <major.minor.patch>'");
  });

  it('refuses a version that is not a semantic version', () => {
    const pack = readPack(packFile(['# pack: p', '# version: latest']));
    expect(pack.problems.join(' ')).toContain("declares version 'latest', which is not a semantic version");
  });

  it('reports a duplicate rule id, because a result cites the id', () => {
    const duplicate = readPack(
      packFile(['# pack: p', '# version: 1.0.0'], [
        '  - id: arniko.path-traversal.python',
        '    languages: [python]',
        '    pattern: open($X)',
      ])
    );
    expect(duplicate.problems.join(' ')).toContain("declares 'arniko.path-traversal.python' 2 times");
  });

  it('reports a rule with no id rather than dropping it', () => {
    const pack = readPack(packFile(['# pack: p', '# version: 1.0.0'], ['  - languages: [python]']));
    expect(pack.problems.join(' ')).toContain('with no id, so no finding could cite it');
  });

  it('reports an empty rules list as nothing to test', () => {
    const root = scratchTree({ 'rules/pack.yml': '# pack: p\n# version: 1.0.0\nrules: []\n' });
    expect(readPack(join(root, 'rules', 'pack.yml')).problems.join(' ')).toContain('declares an empty');
  });

  it('reports YAML that does not parse, with the parser\'s own words', () => {
    const root = scratchTree({ 'rules/pack.yml': '# pack: p\n# version: 1.0.0\nrules:\n  - id: [unclosed\n' });
    const pack = readPack(join(root, 'rules', 'pack.yml'));
    expect(pack.rules).toEqual([]);
    expect(pack.problems.join(' ')).toContain('is not valid YAML');
  });
});
