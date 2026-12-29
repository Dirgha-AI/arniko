import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { parseRuleCollection } from '../../src/extensions/rules.js';
import { type CheckSet, loadCheckSet, runCheckSet } from '../../src/extensions/runner.js';
import { parseCheckDocument } from '../../src/extensions/spec.js';

const temporary: string[] = [];
async function tree(files: Readonly<Record<string, string>>): Promise<string> {
  const directory = await mkdtemp(path.join(tmpdir(), 'arniko-rule-severity-'));
  temporary.push(directory);
  for (const [name, content] of Object.entries(files)) {
    const target = path.join(directory, name);
    await mkdir(path.dirname(target), { recursive: true });
    await writeFile(target, content, 'utf8');
  }
  return directory;
}

afterEach(async () => {
  await Promise.all(temporary.splice(0).map((directory) => rm(directory, { recursive: true, force: true })));
});

function rule(overrides: Readonly<Record<string, unknown>> = {}): Record<string, unknown> {
  return {
    id: 'acme.eval-call',
    message: 'eval call',
    severity: 'high',
    languages: ['python'],
    match: { all: [{ kind: 'text', pattern: 'eval\\s*\\(' }] },
    ...overrides,
  };
}

function document(overrides: Readonly<Record<string, unknown>> = {}): string {
  return JSON.stringify({ version: 'arniko.rules/1', rules: [rule(overrides)] });
}

async function bundle(rules: readonly unknown[]): Promise<CheckSet> {
  const directory = await tree({ 'policy.rules.json': JSON.stringify({ version: 'arniko.rules/1', rules }) });
  return loadCheckSet(directory);
}

async function target(): Promise<string> {
  return tree({ 'app.py': 'eval(user_input)\n' });
}

describe('native computed severity', () => {
  const matrix = [
    ['low', 'low', 'low'],
    ['low', 'medium', 'low'],
    ['low', 'high', 'medium'],
    ['medium', 'low', 'low'],
    ['medium', 'medium', 'medium'],
    ['medium', 'high', 'high'],
    ['high', 'low', 'medium'],
    ['high', 'medium', 'high'],
    ['high', 'high', 'critical'],
  ] as const;

  it.each(matrix)('derives likelihood %s and impact %s as %s through the native parser', (likelihood, impact, expected) => {
    const result = parseRuleCollection(
      document({ severity: 'computed', metadata: { likelihood, impact } }),
      'matrix.rules.json'
    );
    expect(result.issues).toEqual([]);
    expect(result.collection?.rules[0]?.severity).toBe(expected);
  });

  it('loads and executes a computed rule and uses its bounded metadata description', async () => {
    const set = await bundle([
      rule({ severity: 'computed', metadata: { likelihood: 'high', impact: 'medium', description: 'From rule metadata' } }),
    ]);
    const run = await runCheckSet(set, await target());

    expect(set.issues).toEqual([]);
    expect(run.status).toBe('completed');
    expect(run.findings).toHaveLength(1);
    expect(run.findings[0]).toMatchObject({ severity: 'high', description: 'From rule metadata' });
    expect(set.declarative[0]?.severity).toBe('high');
  });

  it('accepts a pair without a severity and gives a top-level description priority', async () => {
    const set = await bundle([
      rule({
        severity: undefined,
        description: 'Explicit description',
        metadata: { likelihood: 'medium', impact: 'medium', description: 'Fallback description' },
      }),
    ]);
    expect(set.issues).toEqual([]);
    expect(set.declarative[0]).toMatchObject({ severity: 'medium', description: 'Explicit description' });
  });

  it('keeps literal spelling behavior and rejects a literal/computed conflict without running any rule', async () => {
    expect(parseRuleCollection(document({ severity: 'WARNING' }), 'literal.rules.json').collection?.rules[0]?.severity).toBe('medium');
    expect(parseRuleCollection(document({ severity: undefined }), 'missing.rules.json').issues[0]?.path).toBe('rules.0.severity');
    const literalDescription = parseRuleCollection(
      document({ severity: 'high', metadata: { description: 'Unchanged literal behavior' } }),
      'literal-description.rules.json'
    );
    expect(literalDescription.collection?.rules[0]?.description).toBe('');
    const set = await bundle([
      rule({ severity: 'ERROR', metadata: { likelihood: 'low', impact: 'low' } }),
      rule({ id: 'acme.valid-rule', severity: 'high' }),
    ]);
    expect(set.issues).toHaveLength(1);
    expect(set.issues[0]).toMatchObject({
      source: 'policy.rules.json',
      path: 'rules.0.metadata',
      message: expect.stringMatching(/forbidden.*literal severity/),
    });
    expect(set.declarative).toEqual([]);
    const run = await runCheckSet(set, await target());
    expect(run.status).toBe('failed');
    expect(run.checks).toEqual([]);
    expect(run.findings).toEqual([]);
    expect(run.examined).toEqual({ files: 0, documents: 0 });
  });

  it.each([
    { severity: 'computed', metadata: { likelihood: 'low' } },
    { severity: 'computed', metadata: { impact: 'low' } },
    { severity: 'computed', metadata: { likelihood: 'low', impact: undefined } },
    { severity: 'computed', metadata: { likelihood: 'info', impact: 'low' } },
    { severity: 'computed', metadata: { likelihood: 'low', impact: 'critical' } },
    { severity: 'computed', metadata: { likelihood: 'unknown', impact: 'low' } },
    { severity: 'computed', metadata: { likelihood: 1, impact: 'low' } },
    { severity: 'computed', metadata: { likelihood: 'low', impact: true } },
    { severity: undefined, metadata: { likelihood: 'low' } },
    { severity: undefined, metadata: { impact: 'low' } },
  ])('rejects a missing or unknown computed input: %j', (overrides) => {
    const result = parseRuleCollection(document(overrides), 'incomplete.rules.json');
    expect(result.collection).toBeNull();
    expect(result.issues).toHaveLength(1);
    expect(result.issues[0]).toMatchObject({
      source: 'incomplete.rules.json',
      path: 'rules.0.metadata',
      message: expect.stringMatching(/both be low, medium or high.*no default/),
    });
  });

  it('rejects nested metadata through the existing codec rather than widening it', async () => {
    const set = await bundle([
      rule({ severity: 'computed', metadata: { likelihood: 'low', impact: 'high', nested: { unknown: true } } }),
    ]);
    expect(set.declarative).toEqual([]);
    expect(set.issues[0]?.path).toBe('rules.0.metadata.nested');
  });

  it('counts the fallback description limit in UTF-8 bytes', async () => {
    const set = await bundle([
      rule({
        severity: 'computed',
        metadata: { likelihood: 'low', impact: 'low', description: 'é'.repeat(8 * 1024) },
      }),
    ]);
    expect(set.declarative[0]?.description).toHaveLength(8 * 1024);
  });

  it('rejects oversized or non-string metadata fallback descriptions, with a source path', async () => {
    for (const description of ['é'.repeat(8 * 1024 + 1), '', {}]) {
      const set = await bundle([
        rule({ severity: 'computed', metadata: { likelihood: 'low', impact: 'low', description } }),
      ]);
      expect(set.declarative).toEqual([]);
      expect(set.issues[0]).toMatchObject({ source: 'policy.rules.json', path: 'rules.0.metadata.description' });
    }
  });
});

describe('check document severity control', () => {
  it('does not accept computed severity or a metadata description in arniko.check/1', () => {
    const check = {
      version: 'arniko.check/1',
      id: 'acme.check',
      name: 'unchanged check',
      targets: { include: ['**/*.ts'] },
      match: { any: [{ kind: 'text', pattern: 'token' }] },
    };
    const computed = parseCheckDocument(JSON.stringify({ ...check, severity: 'computed', description: 'Required' }), 'computed.check.json');
    expect(computed.check).toBeNull();
    expect(computed.issues.some((entry) => entry.path === 'severity')).toBe(true);

    const fallback = parseCheckDocument(
      JSON.stringify({ ...check, severity: 'high', metadata: { description: 'Not a check description' } }),
      'description.check.json'
    );
    expect(fallback.check).toBeNull();
    expect(fallback.issues.some((entry) => entry.path === 'description')).toBe(true);
  });
});
