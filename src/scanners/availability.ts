/**
 * Asking whether a scanner binary runs, once per process and at the same time.
 *
 * The answer costs 100–130 ms for these tools, because each is an interpreter
 * or a native runtime that has to start before it can print a version. Every
 * adapter asked the question for itself, and a scan asked it inside its
 * concurrency limit, so an `--all` scan paid a chain of interpreter starts
 * before it began any real work.
 *
 * Two properties fix that without changing the question:
 *
 * - **Once per process.** The first caller starts the process and everyone else
 *   awaits the same promise, so a server that scans repeatedly pays for the
 *   probe once, and two adapters sharing a binary cannot run it twice.
 * - **At the same time.** The promise starts when it is asked for, not when it
 *   is awaited, so a caller that asks about every scanner before running any of
 *   them starts all the probes at once.
 *
 * The answer is cached for the life of the process, which is the right window:
 * a binary that is installed at the start of a scan is installed for that scan,
 * and a probe that cached a miss for longer would be the only part of a scan
 * that does not see the machine as it is.
 */

import type { ChildProcess } from 'node:child_process';
import { spawnTool } from './toolProcess.js';

const answers = new Map<string, Promise<boolean>>();

/** Forgets every remembered answer. Tests use it; a scan never needs to. */
export function resetAvailabilityCache(): void {
  answers.clear();
}

/**
 * True when `<command> <args>` runs and exits 0.
 *
 * A binary that hangs is not an available binary, so the answer is bounded. The
 * timeout belongs to the first caller, because the key is the invocation: the
 * same adapter asks again with the same arguments.
 */
export function probeOnce(command: string, args: readonly string[], timeoutMs = 2_000): Promise<boolean> {
  const key = `${command}\u0000${args.join('\u0000')}`;
  const answered = answers.get(key);
  if (answered) return answered;

  const answer = runProbe(command, args, timeoutMs);
  answers.set(key, answer);
  return answer;
}

function runProbe(command: string, args: readonly string[], timeoutMs: number): Promise<boolean> {
  return new Promise((resolve) => {
    let settled = false;
    const settle = (result: boolean) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(result);
    };

    let child: ChildProcess;
    try {
      child = spawnTool(command, args, { stdio: 'ignore', windowsHide: true });
    } catch {
      // Some failures are thrown before a child exists — Windows refuses a
      // batch file that way — so the spawn itself has to be guarded.
      resolve(false);
      return;
    }

    const timer = setTimeout(() => {
      child.kill();
      settle(false);
    }, Math.max(1, timeoutMs));

    child.on('error', () => settle(false));
    child.on('exit', (code) => settle(code === 0));
  });
}
