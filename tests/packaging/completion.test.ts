/**
 * The completion scripts, checked against the CLI they complete.
 *
 * Two failure modes matter here. A script with a syntax error breaks the user's
 * shell at startup. A script that offers a flag the parser refuses wastes the
 * user's time and exits 2 on a command that looked valid.
 *
 * The flag check spawns the real binary and reads what it printed. It does not
 * re-implement the parser, because a second implementation is a second thing to
 * be wrong. For the commands that parse their own arguments (`graph`, `deps` and
 * the rest), the top-level parser never sees their flags, so a spawn proves
 * nothing about them. Those are checked against the command's own help text
 * instead, and the test says which check it used.
 *
 * `pnpm build` must run before this file: it spawns `dist/cli.js`.
 */

import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, describe, expect, it } from 'vitest';
import { COMMANDS, PATH_FLAGS, SHELLS, flagsFor } from '../../src/cli/completion.js';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));
const cli = join(repoRoot, 'dist', 'cli.js');
const workdir = mkdtempSync(join(tmpdir(), 'arniko-completion-'));

afterAll(() => {
  rmSync(workdir, { recursive: true, force: true });
});

/**
 * How long a spawn may take before it is treated as a command that keeps
 * running. Five seconds was enough on an idle machine and not on a loaded CI
 * runner, where node's startup alone can take longer: the flag check read the
 * empty stderr as a command that did not refuse, and the test failed on a
 * parser that was fine. Thirty seconds is the margin.
 *
 * One row starts a server: `dashboard --port` parses its flag and then listens,
 * so the spawn never returns. It keeps a short timeout because it is expected
 * never to return; a refusal happens in the parser, before dispatch, so five
 * seconds is enough to see one. The timeout is not a pass — the flag check
 * reads the refusal message and nothing else, and the separate case below
 * proves every command would print one.
 */
const SPAWN_TIMEOUT_MS = 30_000;
const SERVER_SPAWN_TIMEOUT_MS = 5_000;

/** Rows whose flag starts a server and therefore never returns on its own. */
const SERVER_ROWS = new Set(['dashboard --port']);

interface RunResult {
  status: number | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  /** A fork that never started, as `code: message`; null when the child ran. */
  spawnError: string | null;
  /** The signal that killed the child, when one did. */
  signal: string | null;
}

function run(args: string[], timeoutMs = SPAWN_TIMEOUT_MS): RunResult {
  const result = spawnSync('node', [cli, ...args], { cwd: workdir, encoding: 'utf8', timeout: timeoutMs });
  // `spawnSync` types `error` as `Error`, and only the ErrnoException it
  // really is carries `code`. The cast states what the runtime value is.
  const error = result.error as NodeJS.ErrnoException | undefined;
  return {
    status: result.status,
    stdout: result.stdout ?? '',
    stderr: result.stderr ?? '',
    timedOut: error?.code === 'ETIMEDOUT',
    spawnError: error && error.code !== 'ETIMEDOUT' ? `${error.code ?? 'error'}: ${error.message}` : null,
    signal: result.signal ?? null,
  };
}

function syntaxCheck(shell: string, path: string): { ok: boolean; detail: string } {
  const probe = spawnSync(shell, ['-n', path], { encoding: 'utf8' });
  if (probe.error) return { ok: false, detail: `could not run ${shell}: ${probe.error.message}` };
  return { ok: probe.status === 0, detail: (probe.stderr ?? '').trim() };
}

/** The commands the help text lists, read from the binary rather than a copy. */
function helpCommands(): string[] {
  const { stdout } = run(['--help']);
  const names: string[] = [];
  let inCommands = false;
  for (const line of stdout.split('\n')) {
    if (line.includes('COMMANDS:')) {
      inCommands = true;
      continue;
    }
    if (inCommands && line.trim() === '') break;
    const match = inCommands ? /^\s{2}([a-z][a-z-]*)\s+/.exec(line) : null;
    if (match) names.push(match[1] as string);
  }
  return names;
}

/**
 * The message each parser prints for a flag it does not know. The top-level
 * parser says "Unknown option: --x"; the subcommand parsers in `graph`, `loop`,
 * `benchmark` and `deps` print their own wording.
 */
function refused(stderr: string): boolean {
  return /unknown (option|flag)/i.test(stderr);
}

/**
 * Why a spawn never reached the parser: a fork that failed, a timeout, or a
 * child killed by a signal. An empty stderr from one of those says nothing
 * about the parser. On a loaded runner the suite spawns hundreds of node
 * processes, and one fork can fail or be killed while the parser is fine.
 */
function spawnFailure(result: RunResult): string | null {
  if (result.timedOut) return 'timed out';
  if (result.spawnError) return `spawn failed (${result.spawnError})`;
  if (result.signal) return `killed by ${result.signal}`;
  return null;
}

const SPAWN_ATTEMPTS = 3;

/**
 * Runs one command with a flag and answers whether the parser refused it.
 *
 * A spawn that failed or was killed is retried, because it says nothing about
 * the parser. `failure` is set when every attempt failed that way: the caller
 * reports it as a spawn failure instead of reading the empty stderr as an
 * accepted flag. `timeoutIsAcceptance` is for the row that starts a server and
 * is expected never to return.
 */
function refusal(
  args: string[],
  timeoutMs = SPAWN_TIMEOUT_MS,
  timeoutIsAcceptance = false
): { refused: boolean; failure: string | null } {
  let failure: string | null = null;
  for (let attempt = 0; attempt < SPAWN_ATTEMPTS; attempt++) {
    const result = run(args, timeoutMs);
    if (refused(result.stderr)) return { refused: true, failure: null };
    if (timeoutIsAcceptance && result.timedOut) return { refused: false, failure: null };
    failure = spawnFailure(result);
    if (failure === null) return { refused: false, failure: null };
  }
  return { refused: false, failure };
}

describe('completion scripts', () => {
  it('prints a non-empty script for every shell, and exits 0', () => {
    for (const shell of SHELLS) {
      const { status, stdout } = run(['completion', shell]);
      expect({ shell, status }).toEqual({ shell, status: 0 });
      expect({ shell, length: stdout.length > 200 }).toEqual({ shell, length: true });
    }
  }, 120_000);

  it('refuses an unknown shell instead of printing an empty file', () => {
    const { status, stdout, stderr } = run(['completion', 'cmd.exe']);
    expect(status).toBe(2);
    expect(stdout).toBe('');
    expect(stderr).toContain('no completion for');
  }, 120_000);

  it('asks for a shell when none is named, rather than printing nothing', () => {
    const { status, stdout, stderr } = run(['completion']);
    expect(status).toBe(1);
    expect(stdout).toBe('');
    expect(stderr).toContain('Usage: arniko completion');
  }, 120_000);

  // One case per shell, so a missing interpreter skips the one shell it cannot
  // check instead of quietly passing for all three. `scripts/verify-install.sh`
  // checks all three again inside a container that has them.
  for (const shell of SHELLS) {
    it(`is valid syntax in ${shell}`, (context) => {
      const available = spawnSync(shell, ['--version'], { encoding: 'utf8' }).status === 0;
      if (!available) {
        context.skip();
        return;
      }
      const path = join(workdir, `completion.${shell}`);
      writeFileSync(path, run(['completion', shell]).stdout);
      const parsed = syntaxCheck(shell, path);
      expect({ shell, detail: parsed.detail }).toEqual({ shell, detail: '' });
    }, 120_000);
  }

  it('lists every command the CLI dispatches in its help text', () => {
    const source = readFileSync(join(repoRoot, 'src', 'cli.ts'), 'utf8');
    const start = source.indexOf('switch (args.command)');
    const end = source.indexOf('default:', start);
    const dispatched = [...source.slice(start, end).matchAll(/case '([a-z][a-z-]*)':/g)].map((match) => match[1] ?? '');
    const listed = new Set(helpCommands());
    expect(dispatched.length).toBeGreaterThan(10);
    expect(dispatched.filter((name) => !listed.has(name))).toEqual([]);
  });

  it('offers every command the help text lists', () => {
    const offered = new Set(COMMANDS.map((command) => command.name));
    const listed = helpCommands();
    expect(listed.length).toBeGreaterThan(10);
    const missing = listed.filter((name) => !offered.has(name));
    expect(missing).toEqual([]);
  }, 120_000);

  it('offers no command the CLI has removed', () => {
    const listed = new Set(helpCommands());
    const stale = COMMANDS.map((command) => command.name).filter((name) => !listed.has(name));
    expect(stale).toEqual([]);
  }, 120_000);

  it('offers only flags the parser accepts', () => {
    const refusedFlags: string[] = [];
    const spawnFailures: string[] = [];
    for (const command of COMMANDS) {
      for (const flag of command.flags) {
        const row = `${command.name} ${flag}`;
        const serverRow = SERVER_ROWS.has(row);
        const { refused: wasRefused, failure } = refusal(
          [command.name, flag],
          serverRow ? SERVER_SPAWN_TIMEOUT_MS : SPAWN_TIMEOUT_MS,
          serverRow
        );
        if (wasRefused) refusedFlags.push(row);
        else if (failure) spawnFailures.push(`${row} (${failure})`);
      }
    }
    expect({ refusedFlags, spawnFailures }).toEqual({ refusedFlags: [], spawnFailures: [] });
  }, 600_000);

  it('would notice a flag the parser refuses, so the check above is not vacuous', () => {
    const silent: string[] = [];
    const spawnFailures: string[] = [];
    for (const command of COMMANDS) {
      if (command.flags.length === 0) continue;
      const { refused: wasRefused, failure } = refusal([command.name, '--arniko-not-a-real-flag']);
      if (wasRefused) continue;
      if (failure) spawnFailures.push(`${command.name} (${failure})`);
      else silent.push(command.name);
    }
    expect({ silent, spawnFailures }).toEqual({ silent: [], spawnFailures: [] });
  }, 600_000);

  it('names every path flag in the bash script it completes with', () => {
    const bash = run(['completion', 'bash']).stdout;
    const missing = PATH_FLAGS.filter((flag) => !bash.includes(flag));
    expect(missing).toEqual([]);
  }, 120_000);

  it('adds the global flags to every command', () => {
    for (const command of COMMANDS) {
      expect(flagsFor(command.name)).toEqual(expect.arrayContaining(['--help', '--version']));
    }
  });
});
