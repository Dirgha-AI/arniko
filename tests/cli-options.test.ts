import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { handleLoopCommand } from '../src/loop/cli.js';
import { handleGraphCommand } from '../src/graph/cli.js';
import { handleBenchmarkCommand } from '../src/benchmark/cli.js';
import { handleEnergyCommand } from '../src/knowledge/cli.js';
import { handleBankingCommand } from '../src/knowledge/banking-cli.js';

afterEach(() => {
  vi.restoreAllMocks();
});

function captureConsole(): { out: string[]; err: string[] } {
  const out: string[] = [];
  const err: string[] = [];
  vi.spyOn(console, 'log').mockImplementation((...args: unknown[]) => {
    out.push(args.map(String).join(' '));
  });
  vi.spyOn(console, 'error').mockImplementation((...args: unknown[]) => {
    err.push(args.map(String).join(' '));
  });
  return { out, err };
}

function captureStreams(): { out: string[]; err: string[] } {
  const out: string[] = [];
  const err: string[] = [];
  vi.spyOn(process.stdout, 'write').mockImplementation(((chunk: unknown): boolean => {
    out.push(String(chunk));
    return true;
  }) as never);
  vi.spyOn(process.stderr, 'write').mockImplementation(((chunk: unknown): boolean => {
    err.push(String(chunk));
    return true;
  }) as never);
  return { out, err };
}

describe('the five CLI parsers follow their option schema', () => {
  it('loop: --help does not swallow the subcommand that follows it', async () => {
    const { out } = captureConsole();
    const code = await handleLoopCommand(['--help', 'report']);
    expect(code).toBe(0);
    expect(out.join('\n')).toContain('arniko loop');
  });

  it('loop: a value option with no value is refused as a usage error', async () => {
    const { err } = captureConsole();
    const code = await handleLoopCommand(['report', '--base']);
    expect(code).toBe(2);
    expect(err.join('\n')).toContain("option '--base' requires a value");
  });

  it('graph: --json does not swallow the subcommand that follows it', async () => {
    const { out } = captureConsole();
    const code = await handleGraphCommand(['--json', 'languages']);
    expect(code).toBe(0);
    const parsed = JSON.parse(out.join('\n')) as { languages?: unknown[] };
    expect(Array.isArray(parsed.languages)).toBe(true);
  });

  it('graph: a repeatable --finding takes one value per occurrence', async () => {
    const { err } = captureConsole();
    const target = mkdtempSync(join(tmpdir(), 'arniko-graph-options-'));
    try {
      // No index exists in this directory, so the command stops after parsing —
      // the point is that neither --finding value was read as the other's.
      const code = await handleGraphCommand(['trace', '--finding', 'a.ts:1', '--finding', 'b.ts:2', '--target', target]);
      expect(code).toBe(1);
      expect(err.join('\n')).toContain('no graph index');
      expect(err.join('\n')).not.toContain('requires a value');
    } finally {
      rmSync(target, { recursive: true, force: true });
    }
  });

  it('benchmark: a value option with no value is refused before any run', async () => {
    const { err } = captureConsole();
    const code = await handleBenchmarkCommand(['--list-suites', '--corpus']);
    expect(code).toBe(2);
    expect(err.join('\n')).toContain("option '--corpus' requires a value");
  });

  it('energy: an unknown option is refused instead of silently ignored', async () => {
    const { err } = captureStreams();
    const code = await handleEnergyCommand(['records', '--formt', 'json']);
    expect(code).toBe(2);
    expect(err.join('')).toContain("unknown option '--formt'");
  });

  it('energy: a value option with no value is refused', async () => {
    const { err } = captureStreams();
    const code = await handleEnergyCommand(['annotate', '--scan']);
    expect(code).toBe(2);
    expect(err.join('')).toContain("option '--scan' requires a value");
  });

  it('banking: an unknown option is refused instead of silently ignored', async () => {
    const { err } = captureStreams();
    const code = await handleBankingCommand(['records', '--formt', 'json']);
    expect(code).toBe(2);
    expect(err.join('')).toContain("unknown option '--formt'");
  });

  it('banking: a value option with no value is refused', async () => {
    const { err } = captureStreams();
    const code = await handleBankingCommand(['annotate', '--scan']);
    expect(code).toBe(2);
    expect(err.join('')).toContain("option '--scan' requires a value");
  });
});
