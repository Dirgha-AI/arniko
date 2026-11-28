/**
 * Collecting a pack's fixtures: which rule each directory belongs to, which
 * kinds are there, and which directory belongs to no rule at all.
 *
 * An empty file is not a fixture. A zero-byte `safe/` file satisfies every
 * assertion written against it and tests nothing, so it is reported as missing
 * instead of passing quietly.
 */

import { describe, expect, it } from 'vitest';
import { join } from 'node:path';
import { collectFixtures } from '../../src/rules/fixtures.js';
import { readPack } from '../../src/rules/pack.js';
import { scratchTree } from './stub-engine.js';

// `example.<class>.<language>` ids, so the class names the fixture directory.
const PACK = `# pack: example
# version: 1.0.0
# fixture-name: class
rules:
  - id: example.path-traversal.python
    languages: [python]
    pattern: open($X)
  - id: example.weak-hash.python
    languages: [python]
    pattern: md5($X)
`;

function rootWith(files: Record<string, string>): string {
  return scratchTree({ 'rules/pack.yml': PACK, ...files });
}

describe('every rule gets its own fixture directory', () => {
  it('collects the three kinds from the directory named for the rule', () => {
    const root = rootWith({
      'rules/fixtures/path-traversal/vulnerable/a.py': 'open(x)\n',
      'rules/fixtures/path-traversal/safe/a.py': 'open(safe(x))\n',
      'rules/fixtures/path-traversal/negative/b.py': '# mentions path traversal\n',
      'rules/fixtures/weak-hash/vulnerable/c.py': 'md5(x)\n',
      'rules/fixtures/weak-hash/safe/c.py': 'sha256(x)\n',
      'rules/fixtures/weak-hash/negative/d.py': '# md5 was removed\n',
    });

    const tree = collectFixtures(readPack(join(root, 'rules', 'pack.yml')));
    expect(tree.problems).toEqual([]);
    expect(tree.orphans).toEqual([]);
    expect(tree.rules.map((rule) => rule.directory)).toEqual(['path-traversal', 'weak-hash']);
    const traversal = tree.rules[0];
    expect(traversal?.byKind.vulnerable).toHaveLength(1);
    expect(traversal?.byKind.safe).toHaveLength(1);
    expect(traversal?.byKind.negative).toHaveLength(1);
    expect(traversal?.missing).toEqual([]);
  });

  it('reports a rule with no fixture directory at all', () => {
    const root = rootWith({
      'rules/fixtures/path-traversal/vulnerable/a.py': 'open(x)\n',
      'rules/fixtures/path-traversal/safe/a.py': 'open(safe(x))\n',
      'rules/fixtures/path-traversal/negative/b.py': 'x = 1\n',
    });
    const tree = collectFixtures(readPack(join(root, 'rules', 'pack.yml')));
    expect(tree.problems.join(' ')).toContain("'example.weak-hash.python' has no fixture under");
  });

  it('treats an empty file as no fixture, because it can satisfy any assertion', () => {
    const root = rootWith({
      'rules/fixtures/path-traversal/vulnerable/a.py': 'open(x)\n',
      'rules/fixtures/path-traversal/safe/a.py': '',
      'rules/fixtures/path-traversal/negative/b.py': 'x = 1\n',
      'rules/fixtures/weak-hash/vulnerable/c.py': 'md5(x)\n',
      'rules/fixtures/weak-hash/safe/c.py': 'sha256(x)\n',
      'rules/fixtures/weak-hash/negative/d.py': 'x = 1\n',
    });
    const tree = collectFixtures(readPack(join(root, 'rules', 'pack.yml')));
    expect(tree.rules[0]?.missing).toEqual(['safe']);
  });

  it('reports a fixture directory that no rule in the pack claims', () => {
    const root = rootWith({
      'rules/fixtures/path-traversal/vulnerable/a.py': 'open(x)\n',
      'rules/fixtures/path-traversal/safe/a.py': 'x\n',
      'rules/fixtures/path-traversal/negative/b.py': 'x\n',
      'rules/fixtures/weak-hash/vulnerable/c.py': 'md5(x)\n',
      'rules/fixtures/weak-hash/safe/c.py': 'x\n',
      'rules/fixtures/weak-hash/negative/d.py': 'x\n',
      'rules/fixtures/retired-rule/vulnerable/e.py': 'x\n',
    });
    const tree = collectFixtures(readPack(join(root, 'rules', 'pack.yml')));
    expect(tree.orphans).toEqual(['retired-rule']);
  });

  it('points at the directory the other naming would have found', () => {
    // The pack names fixtures by the last id segment, so it looks for
    // `fixtures/python`. The class segment names a directory that exists, and
    // saying so is one header line away from a working pack.
    const root = scratchTree({
      'rules/pack.yml': PACK.replace('# fixture-name: class', ''),
      'rules/fixtures/path-traversal/vulnerable/a.py': 'open(x)\n',
      'rules/fixtures/path-traversal/safe/a.py': 'x\n',
      'rules/fixtures/path-traversal/negative/b.py': 'x\n',
    });
    const tree = collectFixtures(readPack(join(root, 'rules', 'pack.yml')));
    expect(tree.problems.join(' ')).toContain("declare '# fixture-name: class'");
  });

  it('says so when the fixture root itself is absent', () => {
    const root = rootWith({});
    const tree = collectFixtures(readPack(join(root, 'rules', 'pack.yml')));
    expect(tree.problems.join(' ')).toContain('no fixture directory at');
    expect(tree.rules.every((rule) => rule.missing.length === 3)).toBe(true);
  });

  it('names fixtures by class when the pack says so, and reports the rule it cannot name', () => {
    const root = scratchTree({
      'rules/pack.yml': PACK.replace('example.weak-hash.python', 'weakhash'),
      'rules/fixtures/path-traversal/vulnerable/a.py': 'open(x)\n',
      'rules/fixtures/path-traversal/safe/a.py': 'x\n',
      'rules/fixtures/path-traversal/negative/b.py': 'x\n',
    });
    const tree = collectFixtures(readPack(join(root, 'rules', 'pack.yml')));
    // `example.path-traversal.python` still names its directory by class; the
    // rule with no second segment cannot be named at all.
    expect(tree.rules.map((rule) => rule.directory)).toEqual(['path-traversal']);
    expect(tree.problems.join(' ')).toContain("names fixtures by class and 'weakhash' has no second dot-separated segment");
  });
});
