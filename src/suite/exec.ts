/**
 * Running the rest of the suite.
 *
 * Two rules decide everything here:
 *
 * - **No shell.** The command and its arguments are passed as an argv array, so
 *   a target or a policy path can never become a second command. The repository
 *   already forbids running commands through a shell; this module is the one
 *   place that starts another product's process, so it follows the same rule.
 * - **Fail closed.** When a module is not installed the command refuses with a
 *   named reason and exit 2. It never falls back to "run anyway without the
 *   gate", because an ungated run that reports success is the failure mode the
 *   whole product exists to prevent.
 */

import { spawn } from 'node:child_process';

export interface ExecResult {
  readonly code: number;
  readonly stdout: string;
  readonly stderr: string;
}

export type ExecFn = (
  file: string,
  args: readonly string[],
  options?: { readonly inherit?: boolean; readonly timeoutMs?: number },
) => Promise<ExecResult>;

/** Cap on captured output; a runaway child must not exhaust memory. */
const OUTPUT_CAP = 256 * 1024;

/**
 * Spawn a process with no shell and collect its output.
 *
 * Resolves for any exit code, including non-zero: the caller decides what a
 * code means. Rejects only when the process could not start (for example
 * ENOENT), which is the one case that is not an answer.
 */
export const execNoShell: ExecFn = (file, args, options = {}) =>
  new Promise((resolveP, reject) => {
    const child = spawn(file, [...args], {
      shell: false,
      stdio: options.inherit ? 'inherit' : ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    });
    let stdout = '';
    let stderr = '';
    const timer = options.timeoutMs
      ? setTimeout(() => child.kill('SIGKILL'), options.timeoutMs)
      : undefined;
    child.stdout?.on('data', (chunk: Buffer) => {
      if (stdout.length < OUTPUT_CAP) stdout += chunk.toString('utf8');
    });
    child.stderr?.on('data', (chunk: Buffer) => {
      if (stderr.length < OUTPUT_CAP) stderr += chunk.toString('utf8');
    });
    child.once('error', (error) => {
      if (timer) clearTimeout(timer);
      reject(error);
    });
    child.once('close', (code) => {
      if (timer) clearTimeout(timer);
      resolveP({ code: code ?? 1, stdout, stderr });
    });
  });

export interface GateOutcome {
  readonly code: number;
  readonly message?: string;
}

/**
 * `arniko gate -- <argv>`: run Lokahi with the arguments verbatim and return
 * its exit code.
 *
 * Exit codes are the contract: 0 when Lokahi answered, its own code when it
 * refused or failed, and 2 when it is not installed at all (the fail-closed
 * answer, matching the CLI's usage-error code so a script can tell "the gate
 * said no" from "there was no gate").
 */
export async function runGate(
  argv: readonly string[],
  exec: ExecFn = execNoShell,
): Promise<GateOutcome> {
  try {
    const result = await exec('lokahi', argv, { inherit: true });
    return { code: result.code };
  } catch (error) {
    const code = (error as { code?: string }).code;
    if (code === 'ENOENT') {
      return {
        code: 2,
        message:
          'lokahi is not installed, so no policy decision can be made. Install it with `pip install lokahi`, or run `arniko suite` to see what is available. Nothing was run.',
      };
    }
    return {
      code: 2,
      message: `lokahi could not be started: ${error instanceof Error ? error.message : String(error)}`,
    };
  }
}

export interface DecideOutcome {
  readonly code: number;
  readonly message?: string;
}

/**
 * `arniko decide -- <argv>`: run the decision model the same way.
 *
 * The distribution is `arniko-ddm` (decision 0042). The executable it installs
 * is probed by the registry; here the argv is passed verbatim to `arniko-ddm`.
 */
export async function runDecide(
  argv: readonly string[],
  exec: ExecFn = execNoShell,
): Promise<DecideOutcome> {
  try {
    const result = await exec('arniko-ddm', argv, { inherit: true });
    return { code: result.code };
  } catch (error) {
    const code = (error as { code?: string }).code;
    return {
      code: 2,
      message:
        code === 'ENOENT'
          ? 'the decision model (arniko-ddm) is not installed. Install it with `pip install arniko-ddm`. Nothing was run.'
          : `arniko-ddm could not be started: ${error instanceof Error ? error.message : String(error)}`,
    };
  }
}
