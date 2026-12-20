/**
 * End to end: generate a check, run it in the sandbox, read the verdict.
 *
 * Sixteen fixture projects, one per CWE per language per polarity. The safe
 * ones carry the same shape as the vulnerable ones — same function name, same
 * signature, same file layout — so a template that proves a fixed bug would
 * fail these tests, which is the point: a verifier that proves a
 * non-vulnerability is worse than no verifier.
 *
 * Needs docker. CI has it; a machine without it skips this file by name.
 */

import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createVerifier, type ProofRecord, type SupportedCwe } from '../../src/verify/index.js';
import { sandboxRunnable } from '../support/environment.js';

const REPO_ROOT = join(import.meta.dirname, '..', '..');
const FIXTURES = join(import.meta.dirname, 'fixtures');

// See tests/support/environment.ts: the daemon answering does not mean this
// host can start a container with the limits the sandbox sets, and that refusal
// is not the code's verdict.
const sandbox = sandboxRunnable();
if (!sandbox.ok) console.warn(`[verifier e2e] skipped, this host cannot run the sandbox: ${sandbox.reason}`);

/**
 * Whether the jest cases can run here.
 *
 * The jest config transforms the check and its target with ts-jest, which
 * drives the TypeScript compiler API. TypeScript 7 no longer ships that API
 * (its own error says to alias a TypeScript 6 package for ts-jest), so on this
 * repository's toolchain the jest cases cannot run. They are skipped with the
 * reason printed, never silently: the vitest and pytest cases still run.
 */
const typescriptMajor = ((): number => {
  try {
    const manifest = readFileSync(join(REPO_ROOT, 'node_modules', 'typescript', 'package.json'), 'utf8');
    return Number((JSON.parse(manifest) as { version: string }).version.split('.')[0]);
  } catch {
    return 0;
  }
})();
const JEST_CAN_RUN = typescriptMajor > 0 && typescriptMajor < 7;
if (!JEST_CAN_RUN) {
  console.warn(
    `[verifier e2e] jest cases skipped: ts-jest needs the TypeScript compiler API and this tree has TypeScript ${typescriptMajor || 'not installed'}`,
  );
}
const canRunCase = (testCase: Case): boolean => !testCase.project.startsWith('jest/') || JEST_CAN_RUN;

function sinkLine(path: string): number {
  const lines = readFileSync(path, 'utf8').split('\n');
  const index = lines.findIndex((line) => line.includes('ARNIKO-SINK'));
  expect(index, `${path} has no ARNIKO-SINK marker`).toBeGreaterThan(-1);
  return index + 1;
}

const verifier = createVerifier({ timeoutMs: 120_000 });

async function verify(relativeProject: string, file: string, cwe: SupportedCwe): Promise<ProofRecord> {
  const projectRoot = join(FIXTURES, relativeProject);
  return verifier.verify({
    finding: { file, line: sinkLine(join(projectRoot, file)), cwe },
    projectRoot,
    // The fixtures have no dependencies of their own; the framework under test
    // comes from this repository, which is what a real project's node_modules
    // would supply.
    frameworkRoot: REPO_ROOT,
  });
}

interface Case {
  project: string;
  file: string;
  cwe: SupportedCwe;
}

const VULNERABLE: Case[] = [
  { project: 'ts/sql-injection/vulnerable', file: 'src/users.ts', cwe: 'CWE-89' },
  { project: 'ts/command-injection/vulnerable', file: 'src/listing.ts', cwe: 'CWE-78' },
  { project: 'ts/path-traversal/vulnerable', file: 'src/reader.ts', cwe: 'CWE-22' },
  { project: 'ts/code-injection/vulnerable', file: 'src/calc.ts', cwe: 'CWE-95' },
  { project: 'python/sql-injection/vulnerable', file: 'app/users.py', cwe: 'CWE-89' },
  { project: 'python/command-injection/vulnerable', file: 'app/listing.py', cwe: 'CWE-78' },
  { project: 'python/path-traversal/vulnerable', file: 'app/reader.py', cwe: 'CWE-22' },
  { project: 'python/code-injection/vulnerable', file: 'app/calc.py', cwe: 'CWE-95' },
  { project: 'python/code-injection-async/vulnerable', file: 'app/calc.py', cwe: 'CWE-95' },
  { project: 'jest/code-injection/vulnerable', file: 'src/calc.js', cwe: 'CWE-95' },
  { project: 'jest/sql-injection/vulnerable', file: 'src/users.ts', cwe: 'CWE-89' },
  { project: 'jest/path-traversal/vulnerable', file: 'src/reader.ts', cwe: 'CWE-22' },
  { project: 'ts/command-injection/multi-arg/vulnerable', file: 'src/listing.ts', cwe: 'CWE-78' },
  { project: 'ts/xss/vulnerable', file: 'src/render.ts', cwe: 'CWE-79' },
  { project: 'ts/ssrf/vulnerable', file: 'src/fetcher.ts', cwe: 'CWE-918' },
];

const SAFE: Case[] = [
  { project: 'ts/sql-injection/safe', file: 'src/users.ts', cwe: 'CWE-89' },
  { project: 'ts/command-injection/safe', file: 'src/listing.ts', cwe: 'CWE-78' },
  { project: 'ts/path-traversal/safe', file: 'src/reader.ts', cwe: 'CWE-22' },
  { project: 'ts/code-injection/safe', file: 'src/calc.ts', cwe: 'CWE-95' },
  { project: 'python/sql-injection/safe', file: 'app/users.py', cwe: 'CWE-89' },
  { project: 'python/command-injection/safe', file: 'app/listing.py', cwe: 'CWE-78' },
  { project: 'python/path-traversal/safe', file: 'app/reader.py', cwe: 'CWE-22' },
  { project: 'python/code-injection/safe', file: 'app/calc.py', cwe: 'CWE-95' },
  { project: 'python/code-injection-async/safe', file: 'app/calc.py', cwe: 'CWE-95' },
  { project: 'ts/path-traversal/safe-basename', file: 'src/reader.ts', cwe: 'CWE-22' },
  { project: 'python/path-traversal/safe-basename', file: 'app/reader.py', cwe: 'CWE-22' },
  { project: 'jest/code-injection/safe', file: 'src/calc.js', cwe: 'CWE-95' },
  { project: 'jest/sql-injection/safe', file: 'src/users.ts', cwe: 'CWE-89' },
  { project: 'jest/path-traversal/safe-basename', file: 'src/reader.ts', cwe: 'CWE-22' },
  { project: 'ts/command-injection/multi-arg/safe', file: 'src/listing.ts', cwe: 'CWE-78' },
  { project: 'ts/xss/safe', file: 'src/render.ts', cwe: 'CWE-79' },
];

describe.skipIf(!sandbox.ok)('verification proves the vulnerable fixtures', () => {
  for (const testCase of VULNERABLE) {
    it.skipIf(!canRunCase(testCase))(
      `proves ${testCase.project}`,
      async () => {
        const record = await verify(testCase.project, testCase.file, testCase.cwe);
        expect(record.verdict, record.reason).toBe('proven');
        expect(record.assertion?.id.startsWith('ARNIKO_PROOF:')).toBe(true);
        expect(record.execution?.network).toBe('none');
        expect(record.execution?.readOnlySourceMount).toBe(true);
        expect(record.execution?.timedOut).toBe(false);
        expect(record.execution?.exitCode).not.toBe(0);
        expect(record.check?.files.length).toBeGreaterThan(0);
      },
      240_000,
    );
  }
});

describe.skipIf(!sandbox.ok)('verification refuses to prove the safe fixtures', () => {
  for (const testCase of SAFE) {
    it.skipIf(!canRunCase(testCase))(
      `reports no effect for ${testCase.project}`,
      async () => {
        const record = await verify(testCase.project, testCase.file, testCase.cwe);
        expect(record.verdict, record.reason).toBe('not-reproducible');
        expect(record.assertion).toBeUndefined();
      },
      240_000,
    );
  }
});

describe.skipIf(!sandbox.ok)('the sandbox is what runs the check', () => {
  it(
    'records the image, the limits and the argv that ran',
    async () => {
      const record = await verify('ts/code-injection/vulnerable', 'src/calc.ts', 'CWE-95');
      expect(record.execution?.backend).toBe('docker');
      expect(record.execution?.image).toMatch(/^node:/);
      expect(record.execution?.memoryLimitMb).toBe(512);
      expect(record.execution?.wallClockLimitMs).toBe(120_000);
      expect(record.execution?.argv.join(' ')).toContain('--network none');
      expect(record.execution?.argv.join(' ')).toContain('--read-only');
      expect(record.execution?.argv.join(' ')).toContain('readonly');
      expect(record.execution?.imageId).toMatch(/^sha256:/);
    },
    240_000,
  );
});

describe.skipIf(!sandbox.ok)('a check that never finishes', () => {
  it(
    'times out and reports inconclusive, never a proof',
    async () => {
      const impatient = createVerifier({ timeoutMs: 3_000 });
      const projectRoot = join(FIXTURES, 'ts/timeout/vulnerable');
      const record = await impatient.verify({
        finding: { file: 'src/spin.ts', line: sinkLine(join(projectRoot, 'src/spin.ts')), cwe: 'CWE-95' },
        projectRoot,
        frameworkRoot: REPO_ROOT,
      });
      expect(record.verdict).toBe('inconclusive');
      expect(record.reason).toContain('wall-clock limit');
      expect(record.execution?.timedOut).toBe(true);
      expect(record.assertion).toBeUndefined();
    },
    120_000,
  );
});

describe.skipIf(!sandbox.ok)('a target that never calls back', () => {
  it(
    'reports inconclusive for CWE-918, never not-reproducible',
    async () => {
      const record = await verify('ts/ssrf/safe', 'src/fetcher.ts', 'CWE-918');
      expect(record.verdict, record.reason).toBe('inconclusive');
      expect(record.reason).toContain('no callback');
      expect(record.assertion).toBeUndefined();
    },
    240_000,
  );
});

describe('the graph gates verification', () => {
  const analysedUnreachable = async () => ({
    status: 'analysed' as const,
    analysisId: 'analysis-1',
    reachable: false,
    sinkConfirmed: false,
    path: [],
  });

  it('refuses an unreachable finding without spending a container', async () => {
    const record = await verifier.verify({
      finding: { file: 'src/calc.ts', line: 2, cwe: 'CWE-95' },
      projectRoot: join(FIXTURES, 'ts/code-injection/vulnerable'),
      frameworkRoot: REPO_ROOT,
      reachabilityProvider: { id: 'graph', version: 'test', probe: analysedUnreachable },
    });
    expect(record.verdict).toBe('inconclusive');
    expect(record.reason).toContain('found no path to the sink');
    expect(record.reachability).toMatchObject({ id: 'graph', version: 'test', status: 'analysed', reachable: false });
    expect(record.execution).toBeUndefined();
  });

  it('asks the provider the same question the scan asks', async () => {
    const questions: unknown[] = [];
    await verifier.verify({
      finding: { id: 'F-1', scanner: 'opengrep', file: 'src/calc.ts', line: 2, cwe: 'CWE-95' },
      projectRoot: join(FIXTURES, 'ts/code-injection/vulnerable'),
      frameworkRoot: REPO_ROOT,
      reachabilityProvider: {
        id: 'graph',
        version: 'test',
        async probe(query) {
          questions.push(query);
          return analysedUnreachable();
        },
      },
    });
    expect(questions).toEqual([
      { findingId: 'F-1', scanner: 'opengrep', rule: null, file: 'src/calc.ts', line: 2, title: 'CWE-95 at src/calc.ts:2' },
    ]);
  });

  it('verifies a finding the graph could not analyse, and records the state', async () => {
    const record = await verifier.verify({
      finding: { file: 'src/calc.ts', line: 2, cwe: 'CWE-95' },
      projectRoot: join(FIXTURES, 'ts/code-injection/vulnerable'),
      frameworkRoot: REPO_ROOT,
      reachabilityProvider: {
        id: 'graph',
        version: 'test',
        async probe() {
          return { status: 'inconclusive', analysisId: 'analysis-2', reason: 'the file was not indexed' };
        },
      },
    });
    if (sandbox.ok) expect(record.verdict, record.reason).toBe('proven');
    else expect(record.reason).toContain('no sandbox available');
    expect(record.reachability).toMatchObject({ status: 'inconclusive', reason: 'the file was not indexed' });
  });

  it('verifies a reachable finding and records that the graph said so', async () => {
    const record = await verifier.verify({
      finding: { file: 'src/calc.ts', line: 2, cwe: 'CWE-95' },
      projectRoot: join(FIXTURES, 'ts/code-injection/vulnerable'),
      frameworkRoot: REPO_ROOT,
      reachabilityResult: { status: 'analysed', analysisId: 'analysis-3', reachable: true, sinkConfirmed: true, path: [] },
    });
    if (sandbox.ok) expect(record.verdict, record.reason).toBe('proven');
    expect(record.reachability).toMatchObject({ status: 'analysed', reachable: true, sinkConfirmed: true });
  });
});

describe('verification refuses what it cannot verify', () => {
  it('refuses a CWE with no template, without touching the sandbox', async () => {
    const record = await verifier.verify({ finding: { file: 'src/calc.ts', line: 1, cwe: 'CWE-502' }, projectRoot: join(FIXTURES, 'ts/code-injection/vulnerable') });
    expect(record.verdict).toBe('inconclusive');
    expect(record.reason).toContain('not one of the CWEs');
    expect(record.execution).toBeUndefined();
  });

  it('refuses a line that does not exist', async () => {
    const record = await verifier.verify({
      finding: { file: 'src/calc.ts', line: 9999, cwe: 'CWE-95' },
      projectRoot: join(FIXTURES, 'ts/code-injection/vulnerable'),
    });
    expect(record.verdict).toBe('inconclusive');
    expect(record.reason).toContain('outside');
  });

  it('refuses a finding outside the project root', async () => {
    const record = await verifier.verify({
      finding: { file: join(FIXTURES, 'ts/code-injection/vulnerable/src/calc.ts'), line: 1, cwe: 'CWE-95' },
      projectRoot: join(FIXTURES, 'ts/command-injection/vulnerable'),
    });
    expect(record.verdict).toBe('inconclusive');
    expect(record.reason).toMatch(/outside the project root/);
  });
});
