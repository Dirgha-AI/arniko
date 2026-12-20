/**
 * The command: flags, formats, files and the exit code a pipeline reads.
 *
 * Output is captured by replacing the two writers the handler uses, so the test
 * reads what a user would see rather than what a helper returned.
 */

import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { handleLicensesCommand } from '../../src/compliance/license/cli.js';

const fixture = (name: string): string => fileURLToPath(new URL(`../fixtures/license/${name}`, import.meta.url));

function capture(): { out: string[]; err: string[]; restore: () => void } {
  const out: string[] = [];
  const err: string[] = [];
  const stdout = vi.spyOn(process.stdout, 'write').mockImplementation(((chunk: string | Uint8Array) => {
    out.push(typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8'));
    return true;
  }) as typeof process.stdout.write);
  const stderr = vi.spyOn(console, 'error').mockImplementation((...args: unknown[]) => {
    err.push(args.map(String).join(' '));
  });
  const stdoutLog = vi.spyOn(console, 'log').mockImplementation((...args: unknown[]) => {
    out.push(`${args.map(String).join(' ')}\n`);
  });
  return {
    out,
    err,
    restore: () => {
      stdout.mockRestore();
      stderr.mockRestore();
      stdoutLog.mockRestore();
    },
  };
}

async function run(argv: string[]): Promise<{ code: number; out: string; err: string }> {
  const captured = capture();
  try {
    const code = await handleLicensesCommand(argv);
    return { code, out: captured.out.join(''), err: captured.err.join('\n') };
  } finally {
    captured.restore();
  }
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('arniko licenses', () => {
  it('exits 1 when a runtime component is strong copyleft under the built-in policy', async () => {
    const result = await run(['--sbom', fixture('sbom-cyclonedx.json'), '--format', 'json']);
    expect(result.code).toBe(1);
    const parsed = JSON.parse(result.out) as { decision: { outcome: string; exitCode: number } };
    expect(parsed.decision.outcome).toBe('violation');
    expect(parsed.decision.exitCode).toBe(1);
  });

  it('exits 0 when a boundary exception covers the weak copyleft component', async () => {
    const result = await run([
      '--sbom',
      fixture('sbom-small.json'),
      '--policy',
      fixture('policy-boundary.json'),
      '--format',
      'json',
    ]);
    expect(result.code).toBe(0);
    const parsed = JSON.parse(result.out) as { decision: { counts: { boundaryExceptionsApplied: number } } };
    expect(parsed.decision.counts.boundaryExceptionsApplied).toBe(1);
  });

  it('reports a dev-only copyleft without failing, and does not judge it with --no-dev', async () => {
    const defaultRun = await run(['--sbom', fixture('sbom-dev.json'), '--format', 'json']);
    expect(defaultRun.code).toBe(0);
    const parsed = JSON.parse(defaultRun.out) as { decision: { counts: { review: number } } };
    expect(parsed.decision.counts.review).toBe(1);

    const notJudged = await run(['--sbom', fixture('sbom-dev.json'), '--no-dev', '--format', 'json']);
    expect(notJudged.code).toBe(0);
    const second = JSON.parse(notJudged.out) as { decision: { counts: { notJudged: number } } };
    expect(second.decision.counts.notJudged).toBe(1);
  });

  it('exits 2 on a missing SBOM, an invalid policy, or an unknown flag', async () => {
    expect((await run(['--sbom', fixture('does-not-exist.json')])).code).toBe(2);
    expect((await run(['--sbom', fixture('sbom-small.json'), '--policy', fixture('policy-invalid.json')])).code).toBe(2);

    const unknown = await run(['--sbom', fixture('sbom-small.json'), '--not-a-flag']);
    expect(unknown.code).toBe(2);
    expect(unknown.err).toContain('Unknown option');
  });

  it('refuses two sources at once', async () => {
    const result = await run(['--sbom', fixture('sbom-small.json'), '--target', '.']);
    expect(result.code).toBe(2);
    expect(result.err).toContain('two different sources');
  });

  it('prints its own help and exits 0', async () => {
    const result = await run(['--help']);
    expect(result.code).toBe(0);
    expect(result.out).toContain('Usage: arniko licenses');
  });

  it('writes the Markdown report to --output', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'arniko-licenses-'));
    try {
      const target = join(directory, 'report.md');
      const result = await run(['--sbom', fixture('sbom-cyclonedx.json'), '--format', 'md', '--output', target]);
      expect(result.code).toBe(1);
      const markdown = await readFile(target, 'utf8');
      expect(markdown).toContain('# Licence report: fixture-app@1.0.0');
      expect(markdown).toContain('| bad-spdx@1.0.0 | runtime | malformed |');
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it('reads a live tree, and says unknown when the lockfile states no licence', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'arniko-licenses-tree-'));
    try {
      await writeFile(
        join(directory, 'package-lock.json'),
        `${JSON.stringify(
          {
            name: 'tree-app',
            version: '1.0.0',
            lockfileVersion: 3,
            packages: {
              '': { name: 'tree-app', version: '1.0.0', dependencies: { 'left-pad': '^1.0.0' } },
              'node_modules/left-pad': { version: '1.3.0' },
            },
          },
          null,
          2,
        )}\n`,
      );
      const result = await run(['--target', directory, '--format', 'json']);
      expect(result.code).toBe(0);
      const parsed = JSON.parse(result.out) as {
        report: { counts: { components: number }; components: Array<{ name: string; class: string }> };
      };
      expect(parsed.report.counts.components).toBe(1);
      expect(parsed.report.components[0]).toMatchObject({ name: 'left-pad', class: 'unknown' });
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it('renders the table by default', async () => {
    const result = await run(['--sbom', fixture('sbom-cyclonedx.json')]);
    expect(result.code).toBe(1);
    expect(result.out).toContain('Licence compliance: fixture-app@1.0.0');
    expect(result.out).toContain('CLASS');
    expect(result.out).toContain('gpl-runtime@3.0.0');
  });
});
