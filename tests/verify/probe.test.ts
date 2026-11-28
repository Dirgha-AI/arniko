/**
 * The source probe.
 *
 * The probe decides which function the harness calls and which argument it
 * poisons. Getting that wrong is how a verifier proves the wrong thing, so the
 * refusal cases here matter as much as the successful ones.
 */

import { describe, expect, it } from 'vitest';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { probe } from '../../src/verify/probe.js';
import type { SupportedCwe } from '../../src/verify/types.js';

const FIXTURES = join(import.meta.dirname, 'fixtures');

function sinkLine(path: string): number {
  const lines = readFileSync(path, 'utf8').split('\n');
  const index = lines.findIndex((line) => line.includes('ARNIKO-SINK'));
  expect(index).toBeGreaterThan(-1);
  return index + 1;
}

function file(contents: string): string {
  const root = mkdtempSync(join(tmpdir(), 'arniko-probe-'));
  const path = join(root, 'target.ts');
  writeFileSync(path, contents);
  return path;
}

describe('probe on the TypeScript fixtures', () => {
  const cases: { path: string; cwe: SupportedCwe; symbol: string; tainted: number[] }[] = [
    { path: 'ts/sql-injection/vulnerable/src/users.ts', cwe: 'CWE-89', symbol: 'findUser', tainted: [0] },
    { path: 'ts/sql-injection/safe/src/users.ts', cwe: 'CWE-89', symbol: 'findUser', tainted: [0] },
    { path: 'ts/command-injection/vulnerable/src/listing.ts', cwe: 'CWE-78', symbol: 'listDir', tainted: [0] },
    { path: 'ts/path-traversal/vulnerable/src/reader.ts', cwe: 'CWE-22', symbol: 'readDoc', tainted: [0] },
    { path: 'ts/code-injection/vulnerable/src/calc.ts', cwe: 'CWE-95', symbol: 'evaluate', tainted: [0] },
  ];

  for (const testCase of cases) {
    it(`resolves ${testCase.path} to ${testCase.symbol}`, () => {
      const absolute = join(FIXTURES, testCase.path);
      const result = probe({ absolutePath: absolute, line: sinkLine(absolute), cwe: testCase.cwe, language: 'typescript' });
      expect(result.resolved).toBe(true);
      if (!result.resolved) return;
      expect(result.symbol).toBe(testCase.symbol);
      expect(result.taintedParams).toEqual(testCase.tainted);
    });
  }

  it('follows a local assignment back to the parameter that fed it', () => {
    const absolute = join(FIXTURES, 'ts/path-traversal/safe/src/reader.ts');
    const result = probe({ absolutePath: absolute, line: sinkLine(absolute), cwe: 'CWE-22', language: 'typescript' });
    expect(result.resolved).toBe(true);
    if (!result.resolved) return;
    expect(result.taintedParams).toEqual([0]);
  });
});

describe('probe on the Python fixtures', () => {
  const cases: { path: string; cwe: SupportedCwe; symbol: string }[] = [
    { path: 'python/sql-injection/vulnerable/app/users.py', cwe: 'CWE-89', symbol: 'find_user' },
    { path: 'python/path-traversal/safe/app/reader.py', cwe: 'CWE-22', symbol: 'read_doc' },
    { path: 'python/code-injection/safe/app/calc.py', cwe: 'CWE-95', symbol: 'evaluate' },
  ];

  for (const testCase of cases) {
    it(`resolves ${testCase.path} to ${testCase.symbol}`, () => {
      const absolute = join(FIXTURES, testCase.path);
      const result = probe({ absolutePath: absolute, line: sinkLine(absolute), cwe: testCase.cwe, language: 'python' });
      expect(result.resolved).toBe(true);
      if (!result.resolved) return;
      expect(result.symbol).toBe(testCase.symbol);
      expect(result.taintedParams).toEqual([0]);
    });
  }
});

describe('probe on callable shapes it has to get right', () => {
  it('resolves a parenthesised arrow export', () => {
    const path = file(`export const evaluate = (expression: string) => eval(expression); // ARNIKO-SINK
`);
    const result = probe({ absolutePath: path, line: 1, cwe: 'CWE-95', language: 'typescript' });
    expect(result.resolved).toBe(true);
    if (!result.resolved) return;
    expect(result.symbol).toBe('evaluate');
    expect(result.taintedParams).toEqual([0]);
  });

  it('resolves a parenthesised arrow export over several lines', () => {
    const path = file(`export const evaluate = (
  expression: string,
): unknown => {
  return eval(expression); // ARNIKO-SINK
};
`);
    const result = probe({ absolutePath: path, line: 4, cwe: 'CWE-95', language: 'typescript' });
    expect(result.resolved).toBe(true);
    if (!result.resolved) return;
    expect(result.symbol).toBe('evaluate');
    expect(result.taintedParams).toEqual([0]);
  });

  it('records that a target is async so the check can await it', () => {
    const path = file(`export async function evaluate(expression: string): Promise<unknown> {
  return eval(expression); // ARNIKO-SINK
}
`);
    const result = probe({ absolutePath: path, line: 2, cwe: 'CWE-95', language: 'typescript' });
    expect(result.resolved).toBe(true);
    if (!result.resolved) return;
    expect(result.async).toBe(true);
  });

  it('refuses a module-level sink that follows a function', () => {
    const path = file(`export function evaluate(expression: string): unknown {
  return eval(expression);
}

const expression = '1+1';
export const answer = eval(expression); // ARNIKO-SINK
`);
    const result = probe({ absolutePath: path, line: 6, cwe: 'CWE-95', language: 'typescript' });
    expect(result.resolved).toBe(false);
    if (result.resolved) return;
    expect(result.reason).toContain('module-level');
  });

  it('refuses a Python module-level sink that follows a function', () => {
    const path = file(`def evaluate(expression):
    return eval(expression)


expression = '1+1'
answer = eval(expression)  # ARNIKO-SINK
`);
    const result = probe({ absolutePath: path, line: 6, cwe: 'CWE-95', language: 'python' });
    expect(result.resolved).toBe(false);
    if (result.resolved) return;
    expect(result.reason).toContain('module-level');
  });

  it('records that a Python target is async', () => {
    const path = file(`async def evaluate(expression):
    return eval(expression)  # ARNIKO-SINK
`);
    const result = probe({ absolutePath: path, line: 2, cwe: 'CWE-95', language: 'python' });
    expect(result.resolved).toBe(true);
    if (!result.resolved) return;
    expect(result.async).toBe(true);
  });
});

describe('probe refusals', () => {
  it('refuses a function that is not exported', () => {
    const path = file(`function leak(name: string) {
  return eval(name); // ARNIKO-SINK
}
`);
    const result = probe({ absolutePath: path, line: 2, cwe: 'CWE-95', language: 'typescript' });
    expect(result.resolved).toBe(false);
    if (result.resolved) return;
    expect(result.reason).toContain('not exported');
  });

  it('refuses a sink argument that mixes two parameters', () => {
    const path = file(`import { join } from 'node:path';
import { readFileSync } from 'node:fs';

export function readDoc(root: string, name: string): string {
  return readFileSync(join(root, name), 'utf8'); // ARNIKO-SINK
}
`);
    const result = probe({ absolutePath: path, line: 5, cwe: 'CWE-22', language: 'typescript' });
    expect(result.resolved).toBe(false);
    if (result.resolved) return;
    expect(result.reason).toContain('several parameters');
  });

  it('refuses when no parameter reaches the sink at all', () => {
    const path = file(`let current = '';

export function run(): unknown {
  return eval(current); // ARNIKO-SINK
}
`);
    const result = probe({ absolutePath: path, line: 4, cwe: 'CWE-95', language: 'typescript' });
    expect(result.resolved).toBe(false);
    if (result.resolved) return;
    expect(result.reason).toContain('no parameter');
  });

  it('follows a value handed to a helper and keeps the parameter that produced it', () => {
    const path = file(`export function run(command: string): unknown {
  const wrapped = command.trim();
  return eval(wrapped); // ARNIKO-SINK
}
`);
    const result = probe({ absolutePath: path, line: 3, cwe: 'CWE-95', language: 'typescript' });
    expect(result.resolved).toBe(true);
    if (!result.resolved) return;
    expect(result.taintedParams).toEqual([0]);
  });

  it('refuses when a local assignment is not mistaken for the enclosing function', () => {
    const path = file(`import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

const ROOT = '/tmp';

export function readDoc(name: string): string {
  const target = resolve(ROOT, name);
  return readFileSync(target, 'utf8'); // ARNIKO-SINK
}
`);
    const result = probe({ absolutePath: path, line: 8, cwe: 'CWE-22', language: 'typescript' });
    expect(result.resolved).toBe(true);
    if (!result.resolved) return;
    expect(result.symbol).toBe('readDoc');
  });
});
