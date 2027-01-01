/**
 * A flag that takes no value must never consume the next token.
 *
 * The delegated parsers used to guess arity: every `--option` took the next
 * token when it did not start with `-`. That turned a boolean into a value
 * option — `arniko loop --json report` stored `'report'` in `json` and printed
 * help instead of running `report`, and `arniko graph --json languages` did the
 * same. Each command now declares which options take a value, so the action
 * survives, an unknown option is refused, and a missing value is an error.
 */

import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import { parseFlags } from '../src/cli/flags.js';

const repoRoot = fileURLToPath(new URL('..', import.meta.url));
const tsxCli = join(repoRoot, 'node_modules', 'tsx', 'dist', 'cli.mjs');
const cliEntry = join(repoRoot, 'src', 'cli.ts');

interface Run {
  status: number | null;
  stdout: string;
  stderr: string;
}

const dirs: string[] = [];
afterEach(() => {
  while (dirs.length > 0) rmSync(dirs.pop()!, { recursive: true, force: true });
});

function runCli(args: string[], cwd?: string): Run {
  const result = spawnSync(process.execPath, [tsxCli, cliEntry, ...args], {
    cwd: cwd ?? repoRoot,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
    env: { ...process.env, ARNIKO_ENERGY_GRAPH: '', ARNIKO_BANKING_GRAPH: '', ARNIKO_LOG_LEVEL: 'error' },
  });
  return { status: result.status, stdout: result.stdout ?? '', stderr: result.stderr ?? '' };
}

function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), 'arniko-arity-'));
  dirs.push(dir);
  return dir;
}

describe('the shared flag parser keeps booleans from consuming the next token', () => {
  const schema = {
    value: new Set(['target', 'finding']),
    boolean: new Set(['json']),
    repeatable: new Set(['finding']),
  };

  it('leaves the token after a boolean as a positional', () => {
    const parsed = parseFlags(['--json', 'report', '--target', 'src'], schema);
    expect(parsed.positional).toEqual(['report']);
    expect(parsed.flags).toEqual({ json: true, target: 'src' });
    expect(parsed.errors).toEqual([]);
  });

  it('reports a value option with nothing after it', () => {
    const parsed = parseFlags(['report', '--target'], schema);
    expect(parsed.errors).toEqual(['--target needs a value']);
  });

  it('collects a repeated value option', () => {
    const parsed = parseFlags(['--finding', 'a:1', '--finding', 'b:2'], schema);
    expect(parsed.flags['finding']).toEqual(['a:1', 'b:2']);
  });

  it('refuses an unknown option rather than storing it', () => {
    const parsed = parseFlags(['--formt', 'json'], schema);
    expect(parsed.unknown).toEqual(['--formt']);
    expect(parsed.flags).toEqual({});
  });
});

describe('a delegated command keeps its subcommand after a boolean flag', () => {
  it('loop --json report parses report as the action', () => {
    const result = runCli(['loop', '--json', 'report']);
    expect(result.stderr).toContain('loop report needs --base');
    expect(result.stdout).not.toContain('USAGE');
  });

  it('graph --json languages lists the languages instead of printing help', () => {
    const result = runCli(['graph', '--json', 'languages']);
    expect(result.status).toBe(0);
    const report = JSON.parse(result.stdout) as { languages?: unknown[] };
    expect(Array.isArray(report.languages)).toBe(true);
  });

  it('energy refuses an option it does not have instead of swallowing records', () => {
    const result = runCli(['energy', '--json', 'records'], scratch());
    expect(result.stderr).toContain('Unknown energy option: --json');
    expect(result.stdout).toBe('');
  });

  it('banking refuses an option it does not have instead of swallowing records', () => {
    const result = runCli(['banking', '--json', 'records'], scratch());
    expect(result.stderr).toContain('Unknown banking option: --json');
    expect(result.stdout).toBe('');
  });

  it('benchmark rejects a non-numeric --verify-limit before a run starts', () => {
    const result = runCli(['benchmark', '--verify-limit', 'lots'], scratch());
    expect(result.status).toBe(2);
    expect(result.stderr).toContain("--verify-limit 'lots'");
    expect(result.stderr).not.toContain('no corpus at');
  });
});
