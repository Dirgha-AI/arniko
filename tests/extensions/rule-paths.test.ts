/**
 * Native rule collection `paths`: a per-rule scope inside language and FileSet
 * selection. These tests use the public parser, the real native parser and a
 * real FileSet so a glob that matched nothing cannot masquerade as a quiet scan.
 */

import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { evaluateDeclarative } from '../../src/extensions/engine.js';
import { FileSet } from '../../src/extensions/files.js';
import { parseRuleCollection } from '../../src/extensions/rules.js';
import type { DeclarativeCheck } from '../../src/extensions/types.js';

const temporary: string[] = [];
const SOURCE = 'value = eval(user_input)\n';

async function tree(files: Readonly<Record<string, string>>): Promise<string> {
  const directory = await mkdtemp(path.join(tmpdir(), 'arniko-rule-paths-'));
  temporary.push(directory);
  for (const [relative, content] of Object.entries(files)) {
    const target = path.join(directory, relative);
    await mkdir(path.dirname(target), { recursive: true });
    await writeFile(target, content, 'utf8');
  }
  return directory;
}

function document(paths: unknown): string {
  return JSON.stringify({
    version: 'arniko.rules/1',
    rules: [
      {
        id: 'acme/rule-paths',
        message: 'a path-scoped native rule',
        severity: 'high',
        languages: ['python'],
        paths,
        match: {
          all: [{ kind: 'text', pattern: String.raw`eval\s*\(` }],
          any: [
            { kind: 'text', pattern: 'user_input' },
            { kind: 'text', pattern: 'other_input' },
          ],
        },
      },
    ],
  });
}

function validRule(paths: unknown): DeclarativeCheck {
  const parsed = parseRuleCollection(document(paths), 'paths.rules.json');
  expect(parsed.issues).toEqual([]);
  const rule = parsed.collection?.rules[0];
  if (!rule) throw new Error(`the public rule parser rejected the fixture: ${JSON.stringify(parsed.issues)}`);
  return rule;
}

async function evaluate(
  files: Readonly<Record<string, string>>,
  paths: unknown,
  listing?: readonly string[]
): Promise<{ outcome: Awaited<ReturnType<typeof evaluateDeclarative>>; fileSet: FileSet }> {
  const root = await tree(files);
  const fileSet = new FileSet(root, listing === undefined ? {} : { listing: Promise.resolve([...listing]) });
  const outcome = await evaluateDeclarative(validRule(paths), fileSet);
  return { outcome, fileSet };
}

afterEach(async () => {
  await Promise.all(temporary.splice(0).map((directory) => rm(directory, { recursive: true, force: true })));
});

describe('the public native rule paths interface', () => {
  it('parses include and exclude scopes without replacing language-derived targets', () => {
    const rule = validRule({
      include: ['src/**', 'src/generated/keep.py'],
      exclude: ['vendor/**'],
    });

    expect(rule.paths).toEqual({
      include: ['src/**', 'src/generated/keep.py'],
      exclude: ['vendor/**'],
    });
    expect(rule.languages).toEqual(['py']);
    expect(rule.targets).toEqual({ include: ['**/*.py'] });
  });

  it('refuses an empty or unknown paths shape and a bad glob at its exact field', () => {
    const cases: Array<{ paths: unknown; path: string; message: RegExp }> = [
      { paths: {}, path: 'rules.0.paths', message: /include or exclude/ },
      { paths: { include: ['src/**'], exlude: ['vendor/**'] }, path: 'rules.0.paths', message: /unrecognized|exlude/i },
      { paths: { include: ['[unclosed'] }, path: 'rules.0.paths.include', message: /does not compile/ },
      { paths: { exclude: ['{unclosed'] }, path: 'rules.0.paths.exclude', message: /does not compile/ },
    ];
    for (const fixture of cases) {
      const parsed = parseRuleCollection(document(fixture.paths), 'invalid-paths.rules.json');
      expect(parsed.collection).toBeNull();
      expect(
        parsed.issues.some((issue) => issue.path === fixture.path && fixture.message.test(issue.message)),
        JSON.stringify(parsed.issues)
      ).toBe(true);
    }
  });
});

describe('native rule path selection', () => {
  it('anchors a glob with a slash at the target and applies exclude after include', async () => {
    const { outcome, fileSet } = await evaluate(
      {
        'src/app.py': SOURCE,
        'src/generated/drop.py': SOURCE,
        'src/generated/keep.py': SOURCE,
        'other.py': SOURCE,
      },
      { include: ['src/**'], exclude: ['src/generated/**', 'src/generated/keep.py'] }
    );

    expect(outcome.status).toBe('completed');
    expect(outcome.findings.map((finding) => finding.location?.file)).toEqual(['src/app.py']);
    expect(outcome.examined.files).toBe(1);
    expect(fileSet.examined).toEqual(['src/app.py']);
  });

  it('matches a slashless pattern at any depth and keeps language selection', async () => {
    const { outcome, fileSet } = await evaluate(
      { 'src/app.py': SOURCE, 'other.py': SOURCE, 'src/app.ts': 'eval(user_input)\n' },
      { include: ['app.py'] }
    );

    expect(outcome.status).toBe('completed');
    expect(outcome.findings.map((finding) => finding.location?.file)).toEqual(['src/app.py']);
    expect(outcome.examined.files).toBe(1);
    expect(fileSet.examined).toEqual(['src/app.py']);
  });

  it('removes files with an exclude-only scope without touching other languages', async () => {
    const { outcome, fileSet } = await evaluate(
      { 'src/app.py': SOURCE, 'other.py': SOURCE, 'src/app.ts': 'eval(user_input)\n' },
      { exclude: ['src/**'] }
    );

    expect(outcome.status).toBe('completed');
    expect(outcome.findings.map((finding) => finding.location?.file)).toEqual(['other.py']);
    expect(outcome.examined.files).toBe(1);
    expect(fileSet.examined).toEqual(['other.py']);
  });

  it('reports an empty rule scope as skipped with the language and paths named', async () => {
    const { outcome } = await evaluate({ 'other.py': SOURCE }, { include: ['missing/**'] });

    expect(outcome.status).toBe('skipped');
    expect(outcome.reason).toContain('python');
    expect(outcome.reason).toContain('paths.include');
    expect(outcome.reason).toContain('missing/**');
    expect(outcome.findings).toEqual([]);
    expect(outcome.examined.files).toBe(0);
  });

  it('examines only the configured subset where paths, native extensions and FileSet listing intersect', async () => {
    const { outcome, fileSet } = await evaluate(
      {
        '.foo': SOURCE,
        'dotted.dir/selected.py': SOURCE,
        'dotted.dir/outside.py': SOURCE,
      },
      { include: ['**/*'] },
      ['.foo', 'dotted.dir/selected.py']
    );

    expect(outcome.status).toBe('completed');
    expect(outcome.findings.map((finding) => finding.location?.file)).toEqual(['dotted.dir/selected.py']);
    expect(outcome.examined.files).toBe(1);
    expect(fileSet.examined).toEqual(['dotted.dir/selected.py']);
  });

  it('does not turn an unknown .foo extension into a completed zero-file result', async () => {
    const { outcome, fileSet } = await evaluate({ '.foo': SOURCE }, { include: ['**/*.foo'] });

    expect(outcome.status).toBe('skipped');
    expect(outcome.reason).toContain('python');
    expect(outcome.reason).toContain('paths.include');
    expect(outcome.findings).toEqual([]);
    expect(outcome.examined.files).toBe(0);
    expect(fileSet.examined).toEqual([]);
  });
});
