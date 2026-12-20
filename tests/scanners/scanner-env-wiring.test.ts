import { describe, it, expect, vi } from 'vitest';
import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const SCANNERS = join(HERE, '..', '..', 'src', 'scanners');

const mocks = vi.hoisted(() => ({
  runTool: vi.fn(),
}));

vi.mock('../../src/scanners/availability.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../src/scanners/availability.js')>();
  return {
    ...actual,
    probeOnce: vi.fn(async () => true),
    // The adapters moved to the structured probe; a stub answer keeps this
    // test about the environment handed to runTool, not about a binary.
    probeTool: vi.fn(async () => ({ kind: 'ok', version: '1.0.0', raw: '1.0.0' })),
  };
});

vi.mock('../../src/scanners/execution.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../src/scanners/execution.js')>();
  return { ...actual, runTool: mocks.runTool };
});

describe('scanner environment wiring', () => {
  it('every runTool call names an environment allowlist', () => {
    const offenders: string[] = [];
    for (const name of readdirSync(SCANNERS).filter((file) => file.endsWith('.ts'))) {
      if (['execution.ts', 'env.ts', 'target-policy.ts'].includes(name)) continue;
      const text = readFileSync(join(SCANNERS, name), 'utf8');
      let cursor = 0;
      for (;;) {
        const index = text.indexOf('runTool(', cursor);
        if (index < 0) break;
        const block = text.slice(index, index + 700);
        if (!block.includes('env: scannerEnv') && !block.includes('env: {')) {
          offenders.push(name);
          break;
        }
        cursor = index + 'runTool('.length;
      }
    }
    expect(offenders).toEqual([]);
  });

  it('a representative adapter passes an allowlisted env, not process.env', async () => {
    mocks.runTool.mockResolvedValue({
      outcome: 'failed',
      reason: 'stub',
      failureKind: 'internal',
      exitCode: 1,
      stdout: '',
      stderr: '',
      durationMs: 1,
      timedOut: false,
    });

    const previous = process.env.ARNIKO_CANARY_SECRET;
    process.env.ARNIKO_CANARY_SECRET = 'must-not-reach-the-scanner';
    try {
      const { BanditScanner } = await import('../../src/scanners/bandit.js');
      const result = await new BanditScanner({ binary: 'bandit' }).run({
        type: 'codebase',
        identifier: '.',
      });

      expect(result.status).toBe('failed');
      const invocation = mocks.runTool.mock.calls[0]?.[0] as {
        env?: NodeJS.ProcessEnv;
      };
      expect(invocation.env?.ARNIKO_CANARY_SECRET).toBeUndefined();
      expect(invocation.env?.PATH).toBe(process.env.PATH);
    } finally {
      if (previous === undefined) delete process.env.ARNIKO_CANARY_SECRET;
      else process.env.ARNIKO_CANARY_SECRET = previous;
    }
  });
});
