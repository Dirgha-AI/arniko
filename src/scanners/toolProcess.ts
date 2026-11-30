/**
 * Spawning a scanner CLI without letting the shell reinterpret its arguments.
 *
 * On POSIX, `spawn(file, args)` is exact: each argument is one argv entry. On
 * Windows the same call cannot run the launchers npm installs — Node refuses a
 * `.cmd`/`.bat` when `shell` is false (EINVAL), and `CreateProcess` does not
 * read `PATHEXT` when it searches `PATH`. The tempting fix, `shell: true`, hands
 * the argv to `cmd.exe`, where `&`, `|`, `%VAR%` and quotes are syntax: a path
 * someone chose for `--target` becomes a command.
 *
 * This module is the narrow shim that makes both true at once. It resolves the
 * file Windows would execute, and for a batch launcher it builds the command
 * line itself from an argv array with a quoting function that has been checked
 * against `cmd.exe` (every metacharacter stays literal, including `%` and `!`).
 * No string is interpolated from a shell; nothing is ever concatenated from a
 * value the caller did not pass as an argument.
 */

import { spawn, type ChildProcess, type SpawnOptions } from 'node:child_process';
import { statSync } from 'node:fs';
import path from 'node:path';

/** The order `PATHEXT` uses for the launchers a scanner can be installed as. */
const EXECUTABLE_EXTENSIONS = ['.exe', '.cmd', '.bat', '.com'];
const BATCH_EXTENSIONS = ['.cmd', '.bat'];

export interface ResolvedTool {
  /** The path or command name to spawn. */
  file: string;
  /** True when the file needs `cmd.exe` because Windows cannot exec a batch file. */
  batch: boolean;
}

function isFile(candidate: string): boolean {
  try {
    return statSync(candidate).isFile();
  } catch {
    return false;
  }
}

/**
 * Resolves the command a scanner adapter was configured with.
 *
 * An explicit path is tried as written and then with each executable suffix. A
 * bare name is searched in the *same* environment the child will get, which is
 * what makes a test-provided `PATH` shim work on Windows. When nothing matches,
 * the original command is returned and the spawn reports the usual error — a
 * missing tool must still say it is missing, not say it could not be resolved.
 */
export function resolveTool(command: string, env: NodeJS.ProcessEnv = process.env): ResolvedTool {
  if (process.platform !== 'win32') return { file: command, batch: false };

  const bases: string[] = [];
  if (/[/\\]/.test(command) || /^[A-Za-z]:/.test(command)) {
    bases.push(command);
  } else {
    const pathVar = env.PATH ?? env.Path ?? '';
    for (const entry of pathVar.split(path.delimiter)) {
      if (entry) bases.push(path.join(entry, command));
    }
  }

  for (const base of bases) {
    const candidates = EXECUTABLE_EXTENSIONS.map((ext) => (base.toLowerCase().endsWith(ext) ? base : `${base}${ext}`));
    if (!base.includes('.')) candidates.unshift(base);
    for (const candidate of candidates) {
      if (!isFile(candidate)) continue;
      return { file: candidate, batch: BATCH_EXTENSIONS.some((ext) => candidate.toLowerCase().endsWith(ext)) };
    }
  }
  return { file: command, batch: false };
}

/**
 * Quotes one argument for `cmd.exe`, keeping it a single literal argv entry.
 *
 * `"` is doubled so a quote inside a path stays a quote. `%` is taken outside
 * the quoted runs and caret-escaped, because `cmd.exe` expands `%NAME%` even
 * inside quotes while a caret is literal there; splitting the token around it
 * round-trips the exact characters to `CommandLineToArgvW`. `!` is inert with
 * `/v:off`. A control character cannot be represented on a command line, so it
 * is rejected rather than silently rewritten.
 */
export function quoteForCmd(argument: string): string {
  if (/[\r\n\0]/.test(argument)) throw new Error('scanner argument contains a line break or NUL');
  let out = '';
  for (const part of argument.split('%')) {
    out += `${out.length > 0 ? '^%' : ''}"${part.replace(/"/g, '""')}"`;
  }
  return out;
}

/** The command line `cmd.exe /s /c` needs, with every argument kept literal. */
export function cmdCommandLine(command: string, args: readonly string[]): string {
  return `"${[command, ...args].map(quoteForCmd).join(' ')}"`;
}

/**
 * Spawns a tool with no shell on POSIX and with the smallest possible `cmd.exe`
 * shim on Windows. The argv array is the only source of the Windows command
 * line; the caller never supplies a pre-built string.
 */
export function spawnTool(command: string, args: readonly string[], options: SpawnOptions = {}): ChildProcess {
  if (process.platform !== 'win32') return spawn(command, [...args], options);

  const resolved = resolveTool(command, (options.env ?? process.env) as NodeJS.ProcessEnv);
  if (!resolved.batch) return spawn(resolved.file, [...args], options);

  const shell = ((options.env as NodeJS.ProcessEnv | undefined)?.ComSpec ?? process.env.ComSpec ?? 'cmd.exe');
  return spawn(
    shell,
    ['/d', '/s', '/v:off', '/c', cmdCommandLine(resolved.file, args)],
    {
      ...options,
      shell: false,
      windowsHide: true,
      // `cmdCommandLine` is already quoted for CommandLineToArgvW; letting Node
      // quote it a second time would change the command rather than run it.
      windowsVerbatimArguments: true,
    },
  );
}
