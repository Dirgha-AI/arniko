/**
 * Sandbox.
 *
 * A generated check runs attacker-shaped input against someone's code, so it
 * runs in a container: no network, a read-only mount of the original tree, a
 * writable scratch copy, a memory cap, a pid cap and a wall-clock limit. The
 * only mount the check may write to is the scratch copy, and the process user
 * matches the host user so the scratch tree can be deleted afterwards.
 *
 * Docker is required. There is no weaker fallback that still counts as proof:
 * a result produced without the isolation above is `inconclusive`, because the
 * verdict has to mean something.
 */

import { execFile } from 'child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { basename, join } from 'path';
import type { ExecutionResult } from './types.js';

export interface SandboxImage {
  /** Image reference as built or pulled. */
  tag: string;
  /** Dockerfile used when the image has to be built locally. */
  dockerfile?: string;
  /** Whether docker build (true) or docker pull (false) produces it. */
  build: boolean;
}

/**
 * One image carries both runtimes so a project is never verified against a
 * toolchain it does not have. Pinned to a digest-free minor tag on purpose:
 * the exact image id is recorded in every proof record.
 */
export const NODE_IMAGE: SandboxImage = { tag: 'node:24-bookworm-slim', build: false };

export const PYTHON_IMAGE: SandboxImage = {
  tag: 'arniko-verify-python:3.12',
  build: true,
  dockerfile: [
    'FROM python:3.12-slim',
    'RUN pip install --no-cache-dir pytest==8.3.4',
  ].join('\n'),
};

/**
 * The image a request-level proof runs in.
 *
 * Separate from `PYTHON_IMAGE` because it carries Flask rather than pytest: the
 * target is a web application and has to be started, and the container has no
 * network to install anything at run time. Flask is the only dependency OWASP
 * Python needs to boot — the cases that import `lxml` or `ldap3` do it inside the
 * handler, so a missing one is a 500 on that case and an attempt, not a failure
 * of the run.
 */
export const REQUEST_PYTHON_IMAGE: SandboxImage = {
  tag: 'arniko-verify-request-python:3.12',
  build: true,
  dockerfile: ['FROM python:3.12-slim', 'RUN pip install --no-cache-dir flask==3.1.0'].join('\n'),
};

/** Directories that are never copied into the scratch tree. */
const SKIP_DIRECTORIES = new Set(['node_modules', '.git', 'dist', 'build', 'coverage', 'target', '.venv', 'venv', '__pycache__', '.next']);
const MAX_COPY_BYTES = 200 * 1024 * 1024;

export interface SandboxRequest {
  image: SandboxImage;
  /** Absolute host path of the project under test; mounted read-only. */
  projectRoot: string;
  /** Absolute host path of the writable scratch copy of the project. */
  appDir: string;
  /** Absolute host path holding the generated check. */
  checkDir: string;
  /** Directory holding node_modules for the language runtime, mounted read-only at /deps. */
  frameworkRoot?: string;
  /** Shell command executed with the container's working directory at /work/app. */
  command: string;
  timeoutMs: number;
  memoryMb: number;
}

function docker(args: string[], timeoutMs: number): Promise<{ code: number; stdout: string; stderr: string; timedOut: boolean }> {
  return new Promise((resolve) => {
    execFile(
      'docker',
      args,
      { timeout: timeoutMs, maxBuffer: 16 * 1024 * 1024, killSignal: 'SIGKILL' },
      (error, stdout, stderr) => {
        // execFile reports a killed child through `killed`/`signal`; the exit
        // code is absent in that case, and a timeout must never be read as a
        // plain non-zero exit or it would look like a failing (proving) check.
        const failure = error as (NodeJS.ErrnoException & { killed?: boolean; signal?: string }) | null;
        const timedOut = Boolean(failure && (failure.code === 'ETIMEDOUT' || failure.killed || failure.signal));
        const code = typeof failure?.code === 'number' ? failure.code : error ? 1 : 0;
        resolve({ code, stdout: String(stdout ?? ''), stderr: String(stderr ?? ''), timedOut });
      },
    );
  });
}

let dockerProbe: Promise<{ ok: boolean; reason?: string }> | null = null;

/** The trivial command for an image that can be started without a shell. */
function probeCommand(tag: string): string[] | undefined {
  const name = tag.split(':')[0] ?? '';
  if (name === 'busybox' || name === 'alpine') return ['sh', '-c', 'exit 0'];
  if (name === 'node') return ['node', '-e', '0'];
  if (name === 'python' || name.startsWith('arniko-verify-python')) return ['python3', '-c', 'pass'];
  return undefined;
}

/**
 * Is a docker daemon present *and* able to give a container the limits this
 * sandbox needs? Probed once per process.
 *
 * `docker version` answering is not the question. On a host whose cgroup cannot
 * take limits — a nested container in a threaded cgroup does this — every run
 * fails at container start with an OCI error, and reporting that per finding
 * reads like the finding's own failure rather than the host's. So the probe
 * starts one container with the same flags and reports the refusal here, where
 * it becomes "no sandbox available" and an `inconclusive` verdict, which is what
 * a result produced without the isolation actually is.
 *
 * A host with no local image to start answers yes: nothing here can prove
 * otherwise, and the suites that need one build or pull their own.
 */
export function sandboxAvailable(): Promise<{ ok: boolean; reason?: string }> {
  if (!dockerProbe) {
    dockerProbe = probeSandbox();
  }
  return dockerProbe;
}

async function probeSandbox(): Promise<{ ok: boolean; reason?: string }> {
  const version = await docker(['version', '--format', '{{.Server.Version}}'], 20_000);
  if (version.code !== 0) {
    return { ok: false, reason: `docker daemon unreachable: ${(version.stderr || version.stdout).trim().slice(0, 300)}` };
  }
  const listed = await docker(['images', '--format', '{{.Repository}}:{{.Tag}}'], 20_000);
  const usable = (listed.code === 0 ? listed.stdout : '')
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line.length > 0)
    .map((tag) => ({ tag, command: probeCommand(tag) }))
    .find((one) => one.command);
  if (!usable?.command) return { ok: true };

  const run = await docker(
    ['run', '--rm', '--network', 'none', '--memory', '64m', '--cpus', '1', '--pids-limit', '32', usable.tag, ...usable.command],
    60_000,
  );
  if (run.code === 0) return { ok: true };
  return {
    ok: false,
    reason: `docker refused a container with the sandbox's limits: ${(run.stderr || run.stdout).trim().slice(0, 300)}`,
  };
}

const imageCache = new Map<string, string>();

async function ensureImage(image: SandboxImage): Promise<{ ok: true; id: string } | { ok: false; reason: string }> {
  const cached = imageCache.get(image.tag);
  if (cached) return { ok: true, id: cached };

  const inspect = await docker(['image', 'inspect', '--format', '{{.Id}}', image.tag], 30_000);
  let id = inspect.code === 0 ? inspect.stdout.trim() : '';
  if (!id) {
    if (image.build) {
      const context = mkdtempSync(join(tmpdir(), 'arniko-image-'));
      try {
        writeFileSync(join(context, 'Dockerfile'), `${image.dockerfile ?? ''}\n`);
        const built = await docker(['build', '-t', image.tag, context], 600_000);
        if (built.code !== 0) {
          return { ok: false, reason: `could not build sandbox image ${image.tag}: ${built.stderr.trim().slice(-400)}` };
        }
      } finally {
        rmSync(context, { recursive: true, force: true });
      }
    } else {
      const pulled = await docker(['pull', '--quiet', image.tag], 600_000);
      if (pulled.code !== 0) {
        return { ok: false, reason: `could not pull sandbox image ${image.tag}: ${pulled.stderr.trim().slice(-400)}` };
      }
    }
    const after = await docker(['image', 'inspect', '--format', '{{.Id}}', image.tag], 30_000);
    id = after.code === 0 ? after.stdout.trim() : '';
  }
  if (!id) return { ok: false, reason: `sandbox image ${image.tag} is not present after build or pull` };
  imageCache.set(image.tag, id);
  return { ok: true, id };
}

/**
 * Copy the project into a writable scratch tree, skipping dependency and build
 * directories. A tree too large to copy is refused rather than silently
 * truncated: a check run against a partial copy proves nothing.
 */
export function copyProject(projectRoot: string, destination: string): { ok: true; files: number; bytes: number } | { ok: false; reason: string } {
  let bytes = 0;
  let files = 0;
  try {
    mkdirSync(destination, { recursive: true });
    cpSync(projectRoot, destination, {
      recursive: true,
      dereference: false,
      filter: (source) => {
        const name = basename(source);
        if (SKIP_DIRECTORIES.has(name)) return false;
        try {
          const stats = statSync(source);
          if (stats.isFile()) {
            bytes += stats.size;
            files += 1;
            if (bytes > MAX_COPY_BYTES) return false;
          }
        } catch {
          return false;
        }
        return true;
      },
    });
  } catch (error) {
    return { ok: false, reason: `could not copy the project into scratch: ${(error as Error).message}` };
  }
  if (bytes > MAX_COPY_BYTES) {
    return { ok: false, reason: `the project exceeds ${MAX_COPY_BYTES / 1024 / 1024} MB once dependency directories are skipped` };
  }
  return { ok: true, files, bytes };
}

export function createScratch(runId: string): string {
  return mkdtempSync(join(tmpdir(), `arniko-verify-${runId.slice(0, 8)}-`));
}

export function removeScratch(path: string): void {
  rmSync(path, { recursive: true, force: true });
}

/**
 * Run one check in a container. Every limit that makes the result meaningful
 * is set here, so the record can state them as fields rather than as prose.
 */
export async function runInSandbox(request: SandboxRequest): Promise<{ ok: true; result: ExecutionResult } | { ok: false; reason: string }> {
  const available = await sandboxAvailable();
  if (!available.ok) return { ok: false, reason: `no sandbox available: ${available.reason}` };

  const image = await ensureImage(request.image);
  if (!image.ok) return { ok: false, reason: image.reason };

  const name = `arniko-verify-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
  const mounts = [
    '--mount', `type=bind,src=${request.projectRoot},dst=/src,readonly`,
    '--mount', `type=bind,src=${request.appDir},dst=/work/app`,
    '--mount', `type=bind,src=${request.checkDir},dst=/work/check`,
  ];
  if (request.frameworkRoot) {
    mounts.push('--mount', `type=bind,src=${request.frameworkRoot}/node_modules,dst=/deps/node_modules,readonly`);
  }
  const uid = typeof process.getuid === 'function' ? process.getuid() : 0;
  const gid = typeof process.getgid === 'function' ? process.getgid() : 0;

  const args = [
    'run',
    '--rm',
    '--name', name,
    '--network', 'none',
    '--read-only',
    '--cap-drop', 'ALL',
    '--security-opt', 'no-new-privileges',
    '--memory', `${request.memoryMb}m`,
    '--memory-swap', `${request.memoryMb}m`,
    '--pids-limit', '256',
    '--cpus', '1',
    '--user', `${uid}:${gid}`,
    '--tmpfs', '/tmp:rw,size=64m',
    '--env', 'HOME=/tmp',
    '--workdir', '/work/app',
    ...mounts,
    request.image.tag,
    'sh', '-c', request.command,
  ];

  const startedAt = Date.now();
  const run = await docker(args, request.timeoutMs);
  const durationMs = Date.now() - startedAt;
  if (run.timedOut) {
    await docker(['kill', name], 15_000);
  }

  const stderr = run.stderr;
  if (run.code === 125 && /docker: Error|Cannot connect|permission denied/i.test(stderr)) {
    return { ok: false, reason: `docker refused the run: ${stderr.trim().slice(-400)}` };
  }

  return {
    ok: true,
    result: {
      backend: 'docker',
      image: request.image.tag,
      imageId: image.id,
      argv: args,
      network: 'none',
      readOnlySourceMount: true,
      memoryLimitMb: request.memoryMb,
      wallClockLimitMs: request.timeoutMs,
      exitCode: run.timedOut ? null : run.code,
      timedOut: run.timedOut,
      durationMs,
      stdout: run.stdout,
      stderr,
    },
  };
}

/** Write a generated file into the check directory. */
export function writeCheckFile(checkDir: string, relativePath: string, contents: string): void {
  const path = join(checkDir, relativePath);
  mkdirSync(join(path, '..'), { recursive: true });
  writeFileSync(path, contents);
}

export function checkArtifact(checkDir: string, relativePath: string): string | null {
  const path = join(checkDir, relativePath);
  return existsSync(path) ? readFileSync(path, 'utf8') : null;
}
