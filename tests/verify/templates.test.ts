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

describe('every CWE with a template generates a check', () => {
  const cases: { cwe: SupportedCwe; sink: string; cweNumber: string }[] = [
    { cwe: 'CWE-89', sink: "db.prepare(`SELECT * FROM users WHERE name = '${name}'`)", cweNumber: 'cwe-89' },
    { cwe: 'CWE-78', sink: 'execSync(`ls ${input}`)', cweNumber: 'cwe-78' },
    { cwe: 'CWE-22', sink: 'readFileSync(join(ROOT, input), "utf8")', cweNumber: 'cwe-22' },
    { cwe: 'CWE-95', sink: 'eval(input)', cweNumber: 'cwe-95' },
    { cwe: 'CWE-79', sink: 'res.send(`<p>${input}</p>`)', cweNumber: 'cwe-79' },
    { cwe: 'CWE-918', sink: 'await fetch(input)', cweNumber: 'cwe-918' },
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
    expect(result.files.some((f) => f.path === 'jest.config.cjs')).toBe(true);
    // Jest's runtime is CommonJS: a check that keeps its `import` lines cannot
    // parse, whatever the config says.
    const jestCheck = result.files.find((f) => f.path === 'arniko-proof.test.js')?.contents ?? '';
    expect(jestCheck).not.toMatch(/^import /m);
    expect(jestCheck).toContain('require(');
    // Jest cannot parse TypeScript without a transformer, so the generated
    // check is plain JavaScript that jest runs as it stands.
    expect(result.files.some((f) => f.path === 'arniko-proof.test.js')).toBe(true);
    expect(result.files.some((f) => f.path === 'jest.config.cjs')).toBe(true);
  });

  it('emits a pytest module for a Python target', () => {
    for (const [cwe, sink] of [
      ['CWE-89', "cursor.execute(\"SELECT * FROM users WHERE name = '%s'\" % name)"],
      ['CWE-78', "subprocess.check_output('ls ' + path, shell=True)"],
      ['CWE-22', 'open(os.path.join(ROOT, name))'],
      ['CWE-95', 'eval(expression)'],
      ['CWE-79', "return f'<p>{name}</p>'"],
      ['CWE-918', 'urllib.request.urlopen(url)'],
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
      ['CWE-79', 'res.send(`<p>${input}</p>`)'],
      ['CWE-918', 'await fetch(input)'],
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

  it('CWE-79 asserts the raw tag is absent, so escaped output is not a proof', () => {
    const result = generate('CWE-79', { sinkCall: 'res.send(`<p>${input}</p>`)' });
    expect('unsupported' in result).toBe(false);
    if ('unsupported' in result) return;
    const contents = result.files.map((f) => f.contents).join('\n');
    // The payload is a tag built from the run id, and the assertion tests the
    // whole payload: an alphanumeric marker survives escaping and would pass.
    expect(contents).toContain('arniko-run-1234');
    expect(contents).toContain('indexOf(PAYLOAD)');
    expect(contents).toContain('no response arrived');
    expect(contents).toContain('never appeared');
    expect(contents).not.toMatch(/expect\([^)]*sinkCall/);
  });

  it('CWE-918 listens on loopback and keeps a missing callback inconclusive', () => {
    const result = generate('CWE-918', { sinkCall: 'await fetch(input)' });
    expect('unsupported' in result).toBe(false);
    if ('unsupported' in result) return;
    const contents = result.files.map((f) => f.contents).join('\n');
    expect(contents).toContain("listen(0, '127.0.0.1'");
    expect(contents).toContain('no callback arrived');
    // The proof tag is only on the branch where the listener was hit; the
    // no-callback branch throws untagged, which reads as inconclusive.
    expect(contents).toMatch(/check\(false, 'ARNIKO_PROOF:cwe-918:callback-received'/);
  });
});
