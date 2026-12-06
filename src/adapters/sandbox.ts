/**
 * The process boundary every adapter run sits behind.
 *
 * `src/adapters/run.ts` used to spawn the agent CLI with the scan target as its
 * working directory. The CLI's own `--sandbox read-only` flag was the only
 * containment, which is a promise from another project about the filesystem and
 * says nothing about the network (`src/adapters/codex.ts:25`). That is not a
 * boundary this product can claim (ADR-0030).
 *
 * The backend is bubblewrap (`bwrap`), the unprivileged sandbox Flatpak ships:
 * Apache-2.0-compatible LGPL-2.0-or-later code, invoked as a separate process and
 * never linked into Arniko's own. It is the maintained open-source component
 * that already solves namespaces, mount ordering and pid reaping; writing that
 * again would be building a commodity.
 *
 * What a run gets:
 *
 * - its own network namespace, unless the operator explicitly asks for egress;
 * - a fresh tmpfs root: the directories a runtime needs are mounted read-only,
 *   and anything else does not exist, so a write can only land in the one
 *   writable mount;
 * - a fresh `/tmp`, a fresh `/proc`, a fresh `/dev`;
 * - one writable directory: the caller's copy of the target, at `/work`;
 * - `RLIMIT_CPU` and `RLIMIT_AS` through `prlimit` when that binary is present,
 *   and a `null` in the record when the platform cannot set one;
 * - a new session and `--die-with-parent`, so a parent crash reaps the tree.
 *
 * The sandbox is a boundary, not a secrecy claim: the read-only host is still
 * readable. ADR-0030 states that limit rather than hiding it.
 */

import { spawnSync } from 'node:child_process';
import { cpSync, existsSync, lstatSync, mkdirSync, readdirSync, rmSync } from 'node:fs';
import path from 'node:path';
import { killProcessTree } from '../scanners/execution.js';
import { NETWORK_ENV_VARS } from '../scanners/network-profile.js';
import { spawnTool } from '../scanners/toolProcess.js';
import {
  LIMITS,
  type AgentSandbox,
  type ProcessShape,
  type SandboxAvailability,
  type SandboxExecution,
} from './types.js';

/** Where the disposable copy is mounted inside the sandbox. */
export const WORKSPACE_MOUNT = '/work';

/**
 * Host directories a runtime needs, bound read-only.
 *
 * The root is a fresh tmpfs, not the host. A path that is not in this list does
 * not exist inside the sandbox, which is stricter than mounting `/` read-only.
 * Every entry is `--ro-bind-try`, because a distribution without `/nix` must
 * still start.
 */
const HOST_MOUNTS = [
  '/usr',
  '/bin',
  '/sbin',
  '/lib',
  '/lib32',
  '/lib64',
  '/libx32',
  '/etc',
  '/opt',
  '/root',
  '/home',
  '/var',
  '/run',
  '/nix',
  '/srv',
  '/media',
  '/mnt',
] as const;

const KILL_GRACE_MS = 2_000;

/** The environment a sandboxed child gets: the caller's, without proxy variables. */
export function sandboxEnv(env: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const copy: NodeJS.ProcessEnv = { ...env };
  // A proxy is an outbound path the operator did not choose for this tool, and
  // its URL may carry credentials. The scanner adapters already refuse them.
  for (const name of NETWORK_ENV_VARS) delete copy[name];
  return copy;
}

/**
 * Builds bubblewrap's argv. Exported so the flags can be asserted without a
 * sandbox: a test that only runs on a host with namespaces would leave the
 * `--unshare-net` decision unproven everywhere else.
 */
export function bubblewrapArgs(
  request: Pick<SandboxExecution, 'command' | 'args' | 'workspace' | 'env' | 'network'>,
): string[] {
  const env = sandboxEnv(request.env);
  const args = ['--unshare-all'];
  // `--unshare-all` removes the network namespace; `--share-net` is the only
  // way to keep it, and only an explicit `egress` asks for it.
  if (request.network === 'egress') args.push('--share-net');
  args.push('--die-with-parent', '--new-session', '--clearenv');
  for (const [key, value] of Object.entries(env)) {
    if (typeof value === 'string') args.push('--setenv', key, value);
  }
  // A fresh root, so nothing on the host is writable and only the listed paths
  // exist at all. The installed CLI and its runtime resolve through these
  // read-only binds; `/work` is created in the tmpfs and then covered by the copy.
  args.push('--tmpfs', '/');
  // A run's scratch directory is under the system temp directory by default,
  // so the copy's source has to be reachable when the bind is set up. The
  // read-only host view of `/tmp` is then covered by a fresh one below.
  args.push('--ro-bind-try', '/tmp', '/tmp');
  for (const directory of HOST_MOUNTS) args.push('--ro-bind-try', directory, directory);
  if (request.workspace !== null) {
    args.push('--bind', path.resolve(request.workspace), WORKSPACE_MOUNT, '--chdir', WORKSPACE_MOUNT);
  } else {
    // A probe needs no target. It still gets a cwd it cannot use to write to the host.
    args.push('--chdir', '/tmp');
  }
  args.push('--tmpfs', '/tmp', '--dev', '/dev', '--proc', '/proc');
  args.push('--', request.command, ...request.args);
  return args;
}

/** True when stderr is bubblewrap's own complaint rather than the tool's. */
export function isSandboxSetupError(stderr: string): boolean {
  return stderr.split(/\r?\n/).some((line) => {
    const text = line.trim();
    // `execvp` is bubblewrap reporting the *agent* is not installed. That is a
    // missing binary, not a sandbox that could not start.
    return /^(bwrap|prlimit):\s/i.test(text) && !/^bwrap:\s*execvp\b/i.test(text);
  });
}

/** Spawns a command, collects both streams, and enforces the clock and the cap. */
export function collect(
  bin: string,
  args: readonly string[],
  request: {
    cwd?: string;
    env?: NodeJS.ProcessEnv;
    stdin: string;
    timeoutMs: number;
    maxOutputBytes: number;
  },
): Promise<ProcessShape> {
  const startedAt = Date.now();

  return new Promise<ProcessShape>((resolve) => {
    let stdout = '';
    let stderr = '';
    let timedOut = false;
    let settled = false;
    let outputLimit: string | undefined;
    let timer: NodeJS.Timeout | undefined;
    let graceTimer: NodeJS.Timeout | undefined;
    let deadlineTimer: NodeJS.Timeout | undefined;
    let child: ReturnType<typeof spawnTool>;

    const settle = (exitCode: number | null, signal: NodeJS.Signals | null, spawnError?: string): void => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (graceTimer) clearTimeout(graceTimer);
      if (deadlineTimer) clearTimeout(deadlineTimer);
      resolve({
        stdout,
        stderr,
        exitCode,
        signal,
        timedOut,
        durationMs: Date.now() - startedAt,
        spawnError,
        outputLimit,
      });
    };

    const append = (current: string, chunk: Buffer): string => {
      if (outputLimit) return current;
      const next = current + chunk.toString();
      if (Buffer.byteLength(next, 'utf8') > request.maxOutputBytes) {
        outputLimit = `${bin} wrote more than ${request.maxOutputBytes} bytes to one stream; the run was stopped`;
        killProcessTree(child, 'SIGKILL');
        deadlineTimer = setTimeout(() => settle(null, 'SIGKILL'), KILL_GRACE_MS);
        deadlineTimer.unref?.();
        return current;
      }
      return next;
    };

    try {
      child = spawnTool(bin, [...args], {
        shell: false,
        windowsHide: true,
        cwd: request.cwd,
        env: request.env,
        stdio: ['pipe', 'pipe', 'pipe'],
        // A POSIX process group lets the deadline kill bubblewrap's children too.
        detached: process.platform !== 'win32',
      });
    } catch (error) {
      settle(null, null, error instanceof Error ? error.message : String(error));
      return;
    }

    child.stdin?.on('error', () => {
      // The child may exit before it reads the prompt. The exit status says why.
    });
    child.stdin?.end(request.stdin);

    timer = setTimeout(() => {
      timedOut = true;
      killProcessTree(child, 'SIGTERM');
      graceTimer = setTimeout(() => {
        killProcessTree(child, 'SIGKILL');
        deadlineTimer = setTimeout(() => settle(null, 'SIGKILL'), KILL_GRACE_MS);
        deadlineTimer.unref?.();
      }, KILL_GRACE_MS);
      graceTimer.unref?.();
    }, request.timeoutMs);
    timer.unref?.();

    child.stdout?.on('data', (chunk: Buffer) => {
      stdout = append(stdout, chunk);
    });
    child.stderr?.on('data', (chunk: Buffer) => {
      stderr = append(stderr, chunk);
    });
    child.on('error', (error: Error) => settle(null, null, error.message));
    child.on('close', (code: number | null, signal: NodeJS.Signals | null) => settle(code, signal));
  });
}

function prlimitReady(): boolean {
  if (process.platform !== 'linux') return false;
  const probe = spawnSync('prlimit', ['--version'], {
    encoding: 'utf8',
    timeout: 5_000,
    env: process.env,
  });
  return probe.status === 0;
}

function wrapWithLimits(
  bin: string,
  args: string[],
  limits: SandboxExecution['limits'],
): { bin: string; args: string[] } {
  const options: string[] = [];
  if (limits.cpuSeconds !== null) options.push(`--cpu=${limits.cpuSeconds}`);
  if (limits.addressSpaceBytes !== null) options.push(`--as=${limits.addressSpaceBytes}`);
  if (options.length === 0) return { bin, args };
  return { bin: 'prlimit', args: [...options, '--', bin, ...args] };
}

const SMOKE_ARGS = bubblewrapArgs({
  command: '/bin/true',
  args: [],
  workspace: '/tmp',
  env: { PATH: '/usr/bin:/bin' },
  network: 'none',
});

function firstLine(text: string | null | undefined): string | undefined {
  return text
    ?.split(/\r?\n/)
    .map((line) => line.trim())
    .find((line) => line.length > 0);
}

/**
 * Probes the backend once per process.
 *
 * `bwrap --version` is not enough: a container without user namespaces answers
 * the version and refuses every mount. The probe therefore starts the same kind
 * of sandbox a run uses and answers from that (the lesson of ADR-0025).
 */
export function probeSandboxSync(): SandboxAvailability {
  if (process.platform !== 'linux') {
    return {
      ok: false,
      backend: 'bubblewrap',
      reason: `bubblewrap needs Linux namespaces; ${process.platform} has no backend that can remove the network namespace`,
      limits: { cpu: false, memory: false },
    };
  }

  const version = spawnSync('bwrap', ['--version'], {
    encoding: 'utf8',
    timeout: 5_000,
    env: process.env,
  });
  if (version.error || version.status !== 0) {
    return {
      ok: false,
      backend: 'bubblewrap',
      reason: `bwrap --version ${version.error ? `failed: ${version.error.message}` : `exited ${version.status}: ${firstLine(version.stderr) ?? 'no output'}`}`,
      limits: { cpu: false, memory: false },
    };
  }

  const smoke = spawnSync('bwrap', SMOKE_ARGS, {
    encoding: 'utf8',
    timeout: 15_000,
    env: process.env,
  });
  if (smoke.status !== 0) {
    return {
      ok: false,
      backend: 'bubblewrap',
      reason: `bwrap could not start a sandbox: ${firstLine(smoke.stderr) ?? `exit ${smoke.status ?? 'none'}`}`,
      limits: { cpu: false, memory: false },
    };
  }

  const withLimits = prlimitReady();
  return { ok: true, backend: 'bubblewrap', limits: { cpu: withLimits, memory: withLimits } };
}

async function probe(): Promise<SandboxAvailability> {
  return probeSandboxSync();
}

function createBubblewrapSandbox(): AgentSandbox {
  let availability: Promise<SandboxAvailability> | undefined;

  return {
    backend: 'bubblewrap',
    available(): Promise<SandboxAvailability> {
      availability ??= probe();
      return availability;
    },
    async execute(request: SandboxExecution): Promise<ProcessShape> {
      const args = wrapWithLimits('bwrap', bubblewrapArgs(request), request.limits);
      return collect(args.bin, args.args, {
        // The sandbox's own environment only has to find `bwrap`/`prlimit`.
        // The child's environment is every `--setenv` above.
        env: process.env,
        stdin: request.stdin,
        timeoutMs: request.timeoutMs,
        maxOutputBytes: request.maxOutputBytes,
      });
    },
  };
}

const DEFAULT_SANDBOX = createBubblewrapSandbox();

/** The production backend. One probe per process, shared by every run. */
export function bubblewrapSandbox(): AgentSandbox {
  return DEFAULT_SANDBOX;
}

export type CopyResult =
  | { ok: true; bytes: number; entries: number }
  | { ok: false; reason: string };

function measureTree(source: string, maxBytes: number, maxEntries: number): CopyResult {
  let bytes = 0;
  let entries = 0;
  const stack = [source];
  while (stack.length > 0) {
    const directory = stack.pop()!;
    let items;
    try {
      items = readdirSync(directory, { withFileTypes: true });
    } catch (error) {
      return {
        ok: false,
        reason: `cannot read ${directory}: ${error instanceof Error ? error.message : String(error)}`,
      };
    }
    for (const item of items) {
      entries += 1;
      if (entries > maxEntries) {
        return { ok: false, reason: `the target has more than ${maxEntries} entries` };
      }
      const full = path.join(directory, item.name);
      if (item.isSymbolicLink()) continue;
      if (item.isDirectory()) {
        stack.push(full);
        continue;
      }
      if (!item.isFile()) continue;
      try {
        bytes += lstatSync(full).size;
      } catch (error) {
        return {
          ok: false,
          reason: `cannot stat ${full}: ${error instanceof Error ? error.message : String(error)}`,
        };
      }
      if (bytes > maxBytes) {
        return { ok: false, reason: `the target is larger than the ${maxBytes}-byte copy cap` };
      }
    }
  }
  return { ok: true, bytes, entries };
}

/**
 * Copies the target to a disposable directory.
 *
 * The whole target is copied, symlinks included as symlinks: an agent asked to
 * review a repository must see the same tree, not a filtered one that silently
 * changes what its answer is about. A target past the byte or entry cap is
 * refused before any copying, with the cap named, rather than truncated.
 */
export function prepareWorkspace(
  source: string,
  dest: string,
  maxBytes: number = LIMITS.copyMaxBytes,
  maxEntries: number = LIMITS.copyMaxEntries,
): CopyResult {
  const measured = measureTree(source, maxBytes, maxEntries);
  if (!measured.ok) return measured;

  try {
    mkdirSync(path.dirname(dest), { recursive: true, mode: 0o700 });
    cpSync(source, dest, {
      recursive: true,
      dereference: false,
      verbatimSymlinks: true,
      preserveTimestamps: true,
      force: true,
    });
  } catch (error) {
    return {
      ok: false,
      reason: `the copy failed: ${error instanceof Error ? error.message : String(error)}`,
    };
  }
  return measured;
}

/** Removes the copy, and says so when it could not. */
export function disposeWorkspace(dest: string): { ok: true } | { ok: false; reason: string } {
  try {
    rmSync(dest, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  } catch (error) {
    return { ok: false, reason: error instanceof Error ? error.message : String(error) };
  }
  if (existsSync(dest)) return { ok: false, reason: `${dest} is still present after removal` };
  return { ok: true };
}
