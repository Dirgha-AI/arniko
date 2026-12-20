/**
 * The CWE-79 and CWE-918 templates, and the refusals around them.
 *
 * `templates.test.ts` pins the common shape; this file pins what is specific
 * to these two: the raw-tag containment that distinguishes escaped from
 * unescaped output, the loopback callback that is the only SSRF proof, and the
 * two refusals a generated check must never paper over - a target whose
 * parameter cannot be made specific, and a project with no manifest.
 */

import { describe, expect, it } from 'vitest';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { verifyFinding } from '../../src/verify/verifier.js';
import { TEMPLATES } from '../../src/verify/templates/index.js';
import type { FrameworkName, ResolvedTarget, SupportedCwe } from '../../src/verify/types.js';

const BASE: Omit<ResolvedTarget, 'cwe' | 'framework' | 'language' | 'sinkCall' | 'moduleSpecifier'> = {
  async: false,
  file: 'src/app.ts',
  line: 12,
  symbol: 'run',
  params: ['input'],
  taintedParams: [0],
  sandboxPath: 'src/app.ts',
};

function target(cwe: SupportedCwe, overrides: Partial<ResolvedTarget> = {}): ResolvedTarget {
  return {
    ...BASE,
    cwe,
    framework: 'vitest',
    language: 'typescript',
    sinkCall: cwe === 'CWE-79' ? 'res.send(`<p>${input}</p>`)' : 'await fetch(input)',
    moduleSpecifier: '/work/app/src/app.ts',
    ...overrides,
  };
}

function generate(cwe: SupportedCwe, overrides: Partial<ResolvedTarget> = {}) {
  return TEMPLATES[cwe](target(cwe, overrides), 'run-1234-5678');
}

describe('the new templates across frameworks', () => {
  const cases: { cwe: SupportedCwe; framework: FrameworkName; language: ResolvedTarget['language']; sink: string }[] = [
    { cwe: 'CWE-79', framework: 'jest', language: 'javascript', sink: 'res.send(`<p>${input}</p>`)' },
    { cwe: 'CWE-918', framework: 'jest', language: 'javascript', sink: 'await fetch(input)' },
    { cwe: 'CWE-79', framework: 'pytest', language: 'python', sink: "return f'<p>{name}</p>'" },
    { cwe: 'CWE-918', framework: 'pytest', language: 'python', sink: 'urllib.request.urlopen(url)' },
  ];

  for (const testCase of cases) {
    it(`${testCase.cwe} emits a ${testCase.framework} check with both tags`, () => {
      const result = generate(testCase.cwe, {
        framework: testCase.framework,
        language: testCase.language,
        sinkCall: testCase.sink,
        moduleSpecifier: testCase.language === 'python' ? 'app.render' : '/work/app/src/app.ts',
      });
      expect('unsupported' in result).toBe(false);
      if ('unsupported' in result) return;
      expect(result.framework).toBe(testCase.framework);
      const contents = result.files.map((file) => file.contents).join('\n');
      expect(contents).toContain(result.proofAssertion);
      expect(contents).toContain(result.controlAssertion);
      expect(result.minAssertions).toBe(2);
    });
  }

  it('builds a payload unique to the run, never a fixed guess', () => {
    const first = generate('CWE-79');
    const second = TEMPLATES['CWE-79'](target('CWE-79'), 'run-9999-0000');
    expect('unsupported' in first).toBe(false);
    expect('unsupported' in second).toBe(false);
    if ('unsupported' in first || 'unsupported' in second) return;
    const text = (result: typeof first): string => result.files.map((file) => file.contents).join('\n');
    expect(text(first)).toContain('arniko-run-1234');
    expect(text(second)).toContain('arniko-run-9999');
    expect(text(first)).not.toContain('arniko-run-9999');
  });
});

describe('the new templates refuse what they cannot make specific', () => {
  it('CWE-79 refuses a sink that writes nothing to a response', () => {
    const result = generate('CWE-79', { sinkCall: 'db.prepare(`SELECT 1`)' });
    expect('unsupported' in result).toBe(true);
    if (!('unsupported' in result)) return;
    expect(result.unsupported).toContain('does not look like an output sink');
  });

  it('CWE-918 refuses a sink that is not an outbound HTTP request', () => {
    const result = generate('CWE-918', { sinkCall: 'eval(input)' });
    expect('unsupported' in result).toBe(true);
    if (!('unsupported' in result)) return;
    expect(result.unsupported).toContain('does not look like an outbound HTTP request');
  });

  it('both refuse a target with no tainted parameter instead of filling index 0', () => {
    for (const cwe of ['CWE-79', 'CWE-918'] as SupportedCwe[]) {
      const result = generate(cwe, { taintedParams: [] });
      expect('unsupported' in result, cwe).toBe(true);
      if (!('unsupported' in result)) return;
      expect(result.unsupported).toContain('does not name exactly one tainted parameter');
    }
  });

  it('both refuse a target that mixes several tainted parameters', () => {
    for (const cwe of ['CWE-79', 'CWE-918'] as SupportedCwe[]) {
      const result = generate(cwe, { params: ['first', 'second'], taintedParams: [0, 1] });
      expect('unsupported' in result, cwe).toBe(true);
      if (!('unsupported' in result)) return;
      expect(result.unsupported).toContain('0, 1');
    }
  });
});

describe('verification refuses before a container is spent', () => {
  function project(files: Record<string, string>): string {
    const root = mkdtempSync(join(tmpdir(), 'arniko-new-templates-'));
    for (const [name, contents] of Object.entries(files)) {
      const path = join(root, name);
      mkdirSync(join(path, '..'), { recursive: true });
      writeFileSync(path, contents);
    }
    return root;
  }

  it('refuses a project with no manifest instead of guessing a framework', async () => {
    const root = project({
      'src/app.ts': `export function render(name: string): string {
  return name; // ARNIKO-SINK
}
`,
    });
    const record = await verifyFinding({ finding: { file: 'src/app.ts', line: 2, cwe: 'CWE-79' }, projectRoot: root });
    expect(record.verdict).toBe('inconclusive');
    expect(record.reason).toContain('no readable package.json');
    expect(record.execution).toBeUndefined();
  });

  it('refuses a sink whose parameter cannot be made specific', async () => {
    const root = project({
      'package.json': JSON.stringify({ devDependencies: { vitest: '^2.1.0' } }),
      'src/app.ts': `export function render(prefix: string, name: string): string {
  return \`<p>\${prefix}\${name}</p>\`; // ARNIKO-SINK
}
`,
    });
    const record = await verifyFinding({ finding: { file: 'src/app.ts', line: 2, cwe: 'CWE-79' }, projectRoot: root });
    expect(record.verdict).toBe('inconclusive');
    expect(record.reason).toContain('several parameters');
    expect(record.execution).toBeUndefined();
  });
});
