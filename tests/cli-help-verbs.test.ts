/**
 * T-335: `arniko <verb> --help` / `-h` never runs the command and prints
 * clean help, for every top-level verb.
 *
 * Before the fix, help handling depended on which list a verb happened to
 * be on: `arniko loop --help` printed help and exited 1, `-h` was passed
 * verbatim to self-parsing handlers that mostly recognise only `--help`
 * (so `-h` could run the command), and `arniko <verb> <subcommand> --help`
 * reached the subcommand's own parser, which in several cases never
 * looked at the flag. The dispatcher in `src/cli.ts` now owns help: a
 * self-helping verb asked for help receives a bare `--help`, and a verb
 * without help of its own gets a named usage line plus the top-level help.
 *
 * Each case spawns the real CLI. When a fresh `dist/cli.js` exists it is
 * used; otherwise the CLI runs through tsx from source, as the install
 * and review suites do, so this file needs no build step.
 */

import { spawnSync } from 'node:child_process';
import { existsSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const repoRoot = fileURLToPath(new URL('..', import.meta.url));

const VERBS = [
  'scan',
  'cost',
  'sbom',
  'export',
  'iac',
  'compliance',
  'context',
  'shield',
  'mcp',
  'mcp-scan',
  'lsp',
  'dashboard',
  'operator',
  'graph',
  'loop',
  'deps',
  'energy',
  'banking',
  'rules',
  'verify',
  'benchmark',
  'version-doctor',
  'doctor',
  'feeds',
  'pool',
  'ci',
  'review',
  'install',
  'pre-commit',
  'completion',
  'check',
] as const;

function cliCommand(): string[] {
  const dist = join(repoRoot, 'dist', 'cli.js');
  const source = join(repoRoot, 'src', 'cli.ts');
  try {
    if (
      existsSync(dist) &&
      statSync(dist).mtimeMs >= statSync(source).mtimeMs
    ) {
      return [dist];
    }
  } catch {
    // Fall through to tsx.
  }
  return [join(repoRoot, 'node_modules', 'tsx', 'dist', 'cli.mjs'), source];
}

interface Run {
  status: number | null;
  stdout: string;
  stderr: string;
}

function run(args: string[]): Run {
  const result = spawnSync(process.execPath, [...cliCommand(), ...args], {
    cwd: repoRoot,
    encoding: 'utf8',
    timeout: 120_000,
    maxBuffer: 32 * 1024 * 1024,
    env: { ...process.env, NO_COLOR: '1' },
  });
  return { status: result.status, stdout: result.stdout ?? '', stderr: result.stderr ?? '' };
}

const SPAWN_TIMEOUT = 180_000;

describe('arniko <verb> --help', () => {
  it.each(VERBS)(
    '%s --help prints help, exits 0 and runs nothing',
    (verb) => {
      const result = run([verb, '--help']);
      expect(result.status, `${verb} --help stderr: ${result.stderr}`).toBe(0);
      expect(result.stdout, `${verb} --help printed no help`).toMatch(/arniko/i);
      expect(result.stdout).toMatch(/usage/i);
      expect(result.stderr).not.toMatch(/Unknown option|Fatal error/);
    },
    SPAWN_TIMEOUT,
  );
});

describe('arniko <verb> -h', () => {
  // One verb per dispatch class: main-parser verbs, the new mcp-scan verb,
  // and self-helping verbs whose own parsers historically ignored `-h`.
  const SHORT_HELP_VERBS = [
    'scan',
    'mcp-scan',
    'mcp',
    'ci',
    'dashboard',
    'loop',
    'graph',
    'feeds',
    'deps',
    'export',
    'operator',
    'benchmark',
  ] as const;

  it.each(SHORT_HELP_VERBS)(
    '%s -h prints help and exits 0',
    (verb) => {
      const result = run([verb, '-h']);
      expect(result.status, `${verb} -h stderr: ${result.stderr}`).toBe(0);
      expect(result.stdout).toMatch(/arniko/i);
      expect(result.stdout).toMatch(/usage/i);
    },
    SPAWN_TIMEOUT,
  );
});

describe('arniko <verb> <subcommand> --help runs nothing', () => {
  const SUBCOMMAND_HELP: Array<{ args: string[]; text: string }> = [
    { args: ['deps', 'scan', '--help'], text: 'arniko deps <update|scan>' },
    { args: ['graph', 'build', '--help'], text: 'arniko graph' },
    { args: ['loop', 'report', '--help'], text: 'arniko loop report' },
    { args: ['feeds', 'refresh', '--help'], text: 'arniko feeds' },
  ];

  for (const { args, text } of SUBCOMMAND_HELP) {
    it(`${args.join(' ')} prints help and exits 0`, () => {
      const result = run(args);
      expect(result.status, `${args.join(' ')} stderr: ${result.stderr}`).toBe(0);
      expect(result.stdout).toContain(text);
    }, SPAWN_TIMEOUT);
  }
});

describe('arniko mcp-scan --help', () => {
  it('documents --pin, --baseline and --format', () => {
    const result = run(['mcp-scan', '--help']);
    expect(result.status).toBe(0);
    expect(result.stdout).toContain('Usage: arniko mcp-scan');
    expect(result.stdout).toContain('--pin');
    expect(result.stdout).toContain('--baseline');
    expect(result.stdout).toContain('--format');
  }, SPAWN_TIMEOUT);
});
