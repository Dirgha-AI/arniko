/**
 * The credential-verification invariant, tested without spawning a shell stub.
 *
 * The captured-run test proves the full run path on a POSIX host. This test
 * proves the argv on every platform by intercepting the wrapper before spawn.
 */
import { describe, it, expect, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
  runTool: vi.fn(),
}));

vi.mock('../../src/scanners/availability.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../src/scanners/availability.js')>();
  return {
    ...actual,
    probeOnce: vi.fn(async () => true),
    // The adapter probes with the structured probe; this test is about argv.
    probeTool: vi.fn(async () => ({ kind: 'ok', version: '3.90.0', raw: '3.90.0' })),
  };
});

vi.mock('../../src/scanners/execution.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../src/scanners/execution.js')>();
  return { ...actual, runTool: mocks.runTool };
});

describe('trufflehog credential verification', () => {
  it('passes --no-verification so a discovered secret is never tested', async () => {
    mocks.runTool.mockResolvedValue({
      outcome: 'report',
      report: [],
      empty: true,
      exitCode: 0,
      stdout: '',
      stderr: '',
      durationMs: 1,
    });

    const previous = process.env.ARNIKO_CANARY_SECRET;
    process.env.ARNIKO_CANARY_SECRET = 'must-not-reach-the-scanner';
    try {
      const { TruffleHogScanner } = await import('../../src/scanners/trufflehog.js');
      const result = await new TruffleHogScanner({ binary: 'trufflehog' }).run({
        type: 'codebase',
        identifier: 'tests/fixtures/scan',
      });

      expect(result.status).toBe('completed');
      const invocation = mocks.runTool.mock.calls[0]?.[0] as {
        args: string[];
        env?: NodeJS.ProcessEnv;
      };
      expect(invocation.args).toContain('--no-verification');
      expect(invocation.args).not.toContain('--only-verified');
      expect(invocation.env?.ARNIKO_CANARY_SECRET).toBeUndefined();
    } finally {
      if (previous === undefined) delete process.env.ARNIKO_CANARY_SECRET;
      else process.env.ARNIKO_CANARY_SECRET = previous;
    }
  });
});
