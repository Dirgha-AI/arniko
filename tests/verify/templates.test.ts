/**
 * Template generators.
 *
 * These pin the shape of what is generated — which framework, which marker
 * tags, which runtime files — without executing anything. The execution itself
 * is proved by verifier.e2e.test.ts.
 */

import { describe, expect, it } from 'vitest';
import { TEMPLATES } from '../../src/verify/templates/index.js';
import type { FrameworkName, ResolvedTarget, SupportedCwe } from '../../src/verify/types.js';

const BASE: Omit<ResolvedTarget, 'cwe' | 'framework' | 'language' | 'driver' | 'sinkCall' | 'moduleSpecifier'> = {
  async: false,
  file: 'src/app.ts',
  line: 12,
  symbol: 'run',
  params: ['input'],
  taintedParams: [0],
  sandboxPath: 'src/app.ts',
};

function target(overrides: Partial<ResolvedTarget> = {}): ResolvedTarget {
  return {
    ...BASE,
    cwe: 'CWE-89',
    framework: 'vitest',
    language: 'typescript',
    sinkCall: "db.prepare(`SELECT * FROM users WHERE name = '${name}'`).all()",
    moduleSpecifier: '/work/app/src/app.ts',
    driver: 'node:sqlite',
    ...overrides,
  };
}

function generate(cwe: SupportedCwe, overrides: Partial<ResolvedTarget> = {}, framework?: FrameworkName) {
  const targetFramework = framework ?? overrides.framework ?? 'vitest';
  return TEMPLATES[cwe](target({ cwe, framework: targetFramework, ...overrides }), 'run-1234-5678');
}

describe('the four CWEs each generate a check', () => {
  const cases: { cwe: SupportedCwe; sink: string; cweNumber: string }[] = [
    { cwe: 'CWE-89', sink: "db.prepare(`SELECT * FROM users WHERE name = '${name}'`)", cweNumber: 'cwe-89' },
    { cwe: 'CWE-78', sink: 'execSync(`ls ${input}`)', cweNumber: 'cwe-78' },
    { cwe: 'CWE-22', sink: 'readFileSync(join(ROOT, input), "utf8")', cweNumber: 'cwe-22' },
    { cwe: 'CWE-95', sink: 'eval(input)', cweNumber: 'cwe-95' },
  ];

  for (const testCase of cases) {
    it(`${testCase.cwe} emits a vitest check with a proof tag and a control tag`, () => {
      const result = generate(testCase.cwe, { sinkCall: testCase.sink });
      expect('unsupported' in result).toBe(false);
      if ('unsupported' in result) return;
      expect(result.framework).toBe('vitest');
      expect(result.proofAssertion.startsWith(`ARNIKO_PROOF:${testCase.cweNumber}:`)).toBe(true);
      expect(result.controlAssertion.startsWith(`ARNIKO_CONTROL:${testCase.cweNumber}:`)).toBe(true);
      const contents = result.files.map((f) => f.contents).join('\n');
      expect(contents).toContain(result.proofAssertion);
      expect(contents).toContain(result.controlAssertion);
      expect(result.files.some((f) => f.path === 'vitest.config.mjs')).toBe(true);
    });
  }

  it('emits a jest config instead when the project uses jest', () => {
    const result = generate('CWE-95', { sinkCall: 'eval(input)' }, 'jest');
    expect('unsupported' in result).toBe(false);
    if ('unsupported' in result) return;
    expect(result.framework).toBe('jest');
    // The check is an ES module: ts-jest cannot drive TypeScript 7, so the type
    // stripping is Node's and jest's registry has to be the ESM one.
    const jestCheck = result.files.find((f) => f.path === 'arniko-proof.test.mjs')?.contents ?? '';
    expect(jestCheck).toMatch(/^import \{ describe, it \} from '@jest\/globals';/);
    expect(jestCheck).toContain('import * as target');
    // Something has to strip the target's types, and the config has to name it.
    expect(result.files.some((f) => f.path === 'arniko-strip-types.cjs')).toBe(true);
    const config = result.files.find((f) => f.path === 'jest.config.cjs')?.contents ?? '';
    expect(config).toContain("'/work/check/arniko-strip-types.cjs'");
    expect(config).toContain('extensionsToTreatAsEsm');
  });

  it('emits a pytest module for a Python target', () => {
    for (const [cwe, sink] of [
      ['CWE-89', "cursor.execute(\"SELECT * FROM users WHERE name = '%s'\" % name)"],
      ['CWE-78', "subprocess.check_output('ls ' + path, shell=True)"],
      ['CWE-22', 'open(os.path.join(ROOT, name))'],
      ['CWE-95', 'eval(expression)'],
    ] as [SupportedCwe, string][]) {
      const result = generate(cwe, { sinkCall: sink, framework: 'pytest', language: 'python', driver: 'sqlite3', moduleSpecifier: 'app.users' });
      expect('unsupported' in result).toBe(false);
      if ('unsupported' in result) return;
      expect(result.framework).toBe('pytest');
      expect(result.files[0]?.path).toBe('arniko_proof_test.py');
    }
  });
});

describe('templates refuse what they cannot template', () => {
  it('refuses a database driver it has no engine for', () => {
    const result = generate('CWE-89', { driver: 'pg' });
    expect('unsupported' in result).toBe(true);
    if (!('unsupported' in result)) return;
    expect(result.unsupported).toContain("driver 'pg'");
  });

  it('refuses a sink that is not the kind the CWE describes', () => {
    const result = generate('CWE-78', { sinkCall: 'db.prepare("SELECT 1")' });
    expect('unsupported' in result).toBe(true);
  });

  it('refuses a driverless SQL sink rather than guessing an engine', () => {
    const result = generate('CWE-89', { driver: undefined });
    expect('unsupported' in result).toBe(true);
  });
});

describe('the generated check cannot pass without running', () => {
  it('declares how many assertions the runner has to see', () => {
    for (const [cwe, sink] of [
      ['CWE-89', "db.prepare(`SELECT * FROM users WHERE name = '${name}'`)"],
      ['CWE-78', 'execSync(`ls ${input}`)'],
      ['CWE-22', 'readFileSync(join(ROOT, input), "utf8")'],
      ['CWE-95', 'eval(input)'],
    ] as [SupportedCwe, string][]) {
      const result = generate(cwe, { sinkCall: sink });
      expect('unsupported' in result).toBe(false);
      if ('unsupported' in result) return;
      expect(result.minAssertions).toBeGreaterThanOrEqual(2);
      const contents = result.files.map((f) => f.contents).join('\n');
      // Every call is awaited, so an async target's body really runs.
      expect(contents).toContain('await target.');
    }
  });

  it('drives an async Python target through asyncio instead of dropping the coroutine', () => {
    const result = generate('CWE-95', { sinkCall: 'eval(expression)', framework: 'pytest', language: 'python', moduleSpecifier: 'app.calc', symbol: 'evaluate', async: true });
    expect('unsupported' in result).toBe(false);
    if ('unsupported' in result) return;
    const contents = result.files[0]?.contents ?? '';
    expect(contents).toContain('import asyncio');
    expect(contents).toContain('asyncio.run(target.evaluate(');
  });

  it('leaves a synchronous Python target alone', () => {
    const result = generate('CWE-95', { sinkCall: 'eval(expression)', framework: 'pytest', language: 'python', moduleSpecifier: 'app.calc', symbol: 'evaluate' });
    expect('unsupported' in result).toBe(false);
    if ('unsupported' in result) return;
    expect(result.files[0]?.contents ?? '').not.toContain('asyncio.run');
  });
});

describe('the generated check asserts effects, not patterns', () => {
  it('CWE-89 seeds a real database and looks for a leaked row', () => {
    const result = generate('CWE-89');
    expect('unsupported' in result).toBe(false);
    if ('unsupported' in result) return;
    const contents = result.files.map((f) => f.contents).join('\n');
    expect(contents).toContain('CREATE TABLE secrets');
    expect(contents).toContain("UNION SELECT id, token FROM secrets");
    expect(contents).not.toMatch(/expect\([^)]*sinkCall/);
  });

  it('CWE-78 runs the payload and checks for the marker command instead of the string', () => {
    const result = generate('CWE-78', { sinkCall: 'execSync(`ls ${input}`)' });
    expect('unsupported' in result).toBe(false);
    if ('unsupported' in result) return;
    const contents = result.files.map((f) => f.contents).join('\n');
    expect(contents).toContain('touch /work/check/command-executed');
    expect(contents).toContain('existsSync(MARKER)');
  });

  it('CWE-22 plants a marker outside the root and reads it back through the payload', () => {
    const result = generate('CWE-22', { sinkCall: 'readFileSync(join(ROOT, input), "utf8")' });
    expect('unsupported' in result).toBe(false);
    if ('unsupported' in result) return;
    const contents = result.files.map((f) => f.contents).join('\n');
    expect(contents).toContain('../secret.txt');
    expect(contents).toContain('../../secret.txt');
  });

  it('CWE-95 sets a global from the payload and asserts it never appeared', () => {
    const result = generate('CWE-95', { sinkCall: 'eval(input)' });
    expect('unsupported' in result).toBe(false);
    if ('unsupported' in result) return;
    const contents = result.files.map((f) => f.contents).join('\n');
    expect(contents).toContain('__arnikoProof');
  });
});
