import { afterEach, describe, expect, it, vi } from 'vitest';
import { handleAttackCommand, handleEngageCommand } from '../../src/engage/cli.js';

function captureConsole(): string[] {
  const out: string[] = [];
  vi.spyOn(console, 'log').mockImplementation((...args: unknown[]) => {
    out.push(args.map(String).join(' '));
  });
  vi.spyOn(console, 'error').mockImplementation((...args: unknown[]) => {
    out.push(args.map(String).join(' '));
  });
  return out;
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('arniko engage / attack CLI', () => {
  it('engage demo exits 0', async () => {
    captureConsole();
    const code = await handleEngageCommand(['demo']);
    expect(code).toBe(0);
  }, 30_000);

  it('engage --help exits 0 and unknown subcommand exits 1', async () => {
    captureConsole();
    expect(await handleEngageCommand(['--help'])).toBe(0);
    expect(await handleEngageCommand(['nope'])).toBe(1);
  });

  it('attack --class path-traversal --dry-run prints probes and sends no requests', async () => {
    const out = captureConsole();
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(() => {
      throw new Error('network must not be used in dry-run');
    });
    const code = await handleAttackCommand(['--class', 'path-traversal', '--dry-run']);
    expect(code).toBe(0);
    expect(fetchSpy).not.toHaveBeenCalled();
    const text = out.join('\n');
    expect(text).toMatch(/oracle=/);
    expect(text).toMatch(/GET \/documents/);
    expect(text).toContain('class=path-traversal');
    expect(text).toContain('canary');
  });

  it('attack resolves a pack id as well as a class', async () => {
    const out = captureConsole();
    const code = await handleAttackCommand(['--class', 'arniko-dast-open-redirect', '--dry-run']);
    expect(code).toBe(0);
    expect(out.join('\n')).toContain('class=open-redirect');
  });

  it('attack rejects an unknown class with exit 1', async () => {
    const out = captureConsole();
    expect(await handleAttackCommand(['--class', 'x', '--dry-run'])).toBe(1);
    expect(out.join('\n')).toMatch(/unknown attack class/i);
  });

  it('attack without --dry-run fails closed with exit 1', async () => {
    const out = captureConsole();
    expect(await handleAttackCommand(['--class', 'x'])).toBe(1);
    expect(out.join('\n')).toContain('only --dry-run is supported');
  });

  it('attack --help exits 0', async () => {
    const out = captureConsole();
    expect(await handleAttackCommand(['--help'])).toBe(0);
    expect(out.join('\n')).toContain('Usage: arniko attack');
  });
});
