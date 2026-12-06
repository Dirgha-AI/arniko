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
 * Short, because one row starts a server: `dashboard --port` parses its flag and
 * then listens, so the spawn never returns. A refusal happens in the parser,
 * before dispatch, so five seconds is enough to see one. The timeout is not a
 * pass — the flag check reads the refusal message and nothing else, and the
 * separate case below proves every command would print one.
 */
function run(args: string[]): { status: number | null; stdout: string; stderr: string; timedOut: boolean } {
  const result = spawnSync('node', [cli, ...args], { cwd: workdir, encoding: 'utf8', timeout: 5_000 });
  return {
    status: result.status,
    stdout: result.stdout ?? '',
    stderr: result.stderr ?? '',
    // `spawnSync` types `error` as `Error`, and only the ErrnoException it
    // really is carries `code`. The cast states what the runtime value is.
    timedOut: (result.error as NodeJS.ErrnoException | undefined)?.code === 'ETIMEDOUT',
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
  return /unknown option/i.test(stderr);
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
  // checks all three again inside a container that has them. The skip is in the
  // test name, because `pnpm test` prints a skipped title and nothing else: a
  // reader has to be able to tell `shell_not_installed` from a suite that never
  // collected the case.
  for (const shell of SHELLS) {
    const available = spawnSync(shell, ['--version'], { encoding: 'utf8' }).status === 0;
    it.skipIf(!available)(`is valid syntax in ${shell}${available ? '' : ' [skipped: shell_not_installed]'}`, () => {
      const path = join(workdir, `completion.${shell}`);
      writeFileSync(path, run(['completion', shell]).stdout);
      const parsed = syntaxCheck(shell, path);
      expect({ shell, detail: parsed.detail }).toEqual({ shell, detail: '' });
    }, 120_000);
  }

  it('regenerates the checked-in scripts byte for byte, so they cannot drift', () => {
    const files = { bash: 'arniko.bash', zsh: '_arniko', fish: 'arniko.fish' } as const;
    for (const shell of SHELLS) {
      const first = run(['completion', shell]).stdout;
      const second = run(['completion', shell]).stdout;
      expect({ shell, deterministic: first === second }).toEqual({ shell, deterministic: true });
      expect({ shell, checkedIn: readFileSync(join(repoRoot, 'packaging', 'completions', files[shell]), 'utf8') })
        .toEqual({ shell, checkedIn: first });
    }
  }, 120_000);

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
    for (const command of COMMANDS) {
      for (const flag of command.flags) {
        const { stderr } = run([command.name, flag]);
        if (refused(stderr)) refusedFlags.push(`${command.name} ${flag}`);
      }
    }
    expect(refusedFlags).toEqual([]);
  }, 600_000);

  it('would notice a flag the parser refuses, so the check above is not vacuous', () => {
    const silent: string[] = [];
    for (const command of COMMANDS) {
      if (command.flags.length === 0) continue;
      const { stderr } = run([command.name, '--arniko-not-a-real-flag']);
      if (!refused(stderr)) silent.push(command.name);
    }
    expect(silent).toEqual([]);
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
