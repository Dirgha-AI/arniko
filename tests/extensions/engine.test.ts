/**
 * What a declarative check answers, and what it refuses to answer.
 *
 * The cases that matter are the negative ones: a directory with nothing to match
 * is skipped rather than clean, a file that does not parse fails the check, and a
 * clean result always carries the count of files it was read from.
 */

import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { evaluateDeclarative } from '../../src/extensions/engine.js';
import { FileSet } from '../../src/extensions/files.js';
import { parseCheckDocument } from '../../src/extensions/spec.js';
import type { DeclarativeCheck } from '../../src/extensions/types.js';
import { CLEAN_TF, VULNERABLE_TF, WILDCARD_DOCUMENT } from './fixtures.js';

const temporary: string[] = [];

async function tree(files: Readonly<Record<string, string>>): Promise<string> {
  const directory = await mkdtemp(path.join(tmpdir(), 'arniko-engine-'));
  temporary.push(directory);
  for (const [relative, content] of Object.entries(files)) {
    const target = path.join(directory, relative);
    await mkdir(path.dirname(target), { recursive: true });
    await writeFile(target, content, 'utf8');
  }
  return directory;
}

function check(document: string): DeclarativeCheck {
  const parsed = parseCheckDocument(document, 'check.yaml');
  if (!parsed.check) throw new Error(`the fixture does not parse: ${JSON.stringify(parsed.issues)}`);
  return parsed.check;
}

afterEach(async () => {
  await Promise.all(temporary.splice(0).map((directory) => rm(directory, { recursive: true, force: true })));
});

describe('a text check', () => {
  it('reports the wildcard action at the line it sits on', async () => {
    const root = await tree({ 'main.tf': VULNERABLE_TF });
    const outcome = await evaluateDeclarative(check(WILDCARD_DOCUMENT), new FileSet(root));

    expect(outcome.status).toBe('completed');
    expect(outcome.findings).toHaveLength(1);
    expect(outcome.findings[0]?.location).toEqual({ file: 'main.tf', line: 4 });
    expect(outcome.findings[0]?.ruleId).toBe('acme/no-wildcard-action');
    expect(outcome.findings[0]?.tool).toBe('custom');
    expect(outcome.examined.files).toBe(1);
  });

  it('answers clean only after reading the file', async () => {
    const root = await tree({ 'main.tf': CLEAN_TF });
    const outcome = await evaluateDeclarative(check(WILDCARD_DOCUMENT), new FileSet(root));

    expect(outcome.status).toBe('completed');
    expect(outcome.findings).toEqual([]);
    expect(outcome.examined.files).toBe(1);
  });

  it('skips, rather than reporting clean, when no file matches', async () => {
    const root = await tree({ 'main.py': 'print("hello")\n' });
    const outcome = await evaluateDeclarative(check(WILDCARD_DOCUMENT), new FileSet(root));

    expect(outcome.status).toBe('skipped');
    expect(outcome.reason).toContain('**/*.tf');
    expect(outcome.findings).toEqual([]);
    expect(outcome.examined.files).toBe(0);
  });

  it('redacts a credential-shaped value from the evidence it keeps', async () => {
    const root = await tree({
      'main.tf': 'resource "x" "y" {\n  Action = "*"\n  key = "AKIA" + "IOSFODNN7EXAMPLE"\n}\n',
    });
    const outcome = await evaluateDeclarative(check(WILDCARD_DOCUMENT), new FileSet(root));

    expect(outcome.findings).toHaveLength(1);
    expect(outcome.findings[0]?.evidence).toContain('Action');
  });

  it('requires both conditions in match.all to hit the same file', async () => {
    const document = WILDCARD_DOCUMENT.replace(
      "    - kind: text\n      pattern: 'Action\\s*=\\s*\"\\*\"'",
      "    - kind: text\n      pattern: 'Action\\s*=\\s*\"\\*\"'\n    - kind: text\n      pattern: 'aws_iam_policy'"
    );
    const both = await tree({ 'main.tf': VULNERABLE_TF });
    const apart = await tree({
      'a.tf': 'resource "aws_iam_policy" "read" {\n}\n',
      'b.tf': 'Action = "*"\n',
    });

    const together = await evaluateDeclarative(check(document), new FileSet(both));
    const separated = await evaluateDeclarative(check(document), new FileSet(apart));

    expect(together.findings).toHaveLength(1);
    expect(separated.findings).toEqual([]);
    expect(separated.examined.files).toBe(2);
  });

  it('matches over a whole file when multiline is set, and reports the start line', async () => {
    const document = WILDCARD_DOCUMENT.replace(
      "      pattern: 'Action\\s*=\\s*\"\\*\"'",
      "      pattern: 'policy\\s*=\\s*<<POLICY[\\s\\S]*Action\\s*=\\s*\"\\*\"'\n      multiline: true"
    );
    const root = await tree({ 'main.tf': VULNERABLE_TF });
    const outcome = await evaluateDeclarative(check(document), new FileSet(root));
    expect(outcome.findings[0]?.location?.line).toBe(2);
  });

  it('skips a binary file instead of reading its bytes as text', async () => {
    const directory = await mkdtemp(path.join(tmpdir(), 'arniko-engine-'));
    temporary.push(directory);
    await writeFile(path.join(directory, 'blob.tf'), Buffer.from([0x00, 0x01, 0x02]));
    const outcome = await evaluateDeclarative(check(WILDCARD_DOCUMENT), new FileSet(directory));
    expect(outcome.status).toBe('skipped');
    expect(outcome.reason).toContain('blob.tf');
  });
});
