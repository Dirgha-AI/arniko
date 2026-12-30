/**
 * Running git, and turning a target into a repository this process may read.
 *
 * Every git call here follows the same two rules:
 *
 * 1. **A non-zero exit is an error, never an empty answer.** An empty result from
 *    a command that failed is indistinguishable from a history that holds no
 *    credential, which is the false-clean class this module exists to avoid.
 * 2. **Nothing git says goes out unscrubbed.** A remote URL can carry a token,
 *    and git repeats it back in its own error messages. `scrubUrl` runs over
 *    every message before it is returned.
 */

import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

/** A buffer large enough for `rev-list --objects` on a repository of any size we accept. */
const MAX_BUFFER = 512 * 1024 * 1024;

const DEFAULT_TIMEOUT_MS = 120_000;

export interface GitOptions {
  cwd?: string;
  input?: string | Buffer;
  maxBuffer?: number;
  timeoutMs?: number;
}

export class GitError extends Error {
  constructor(
    readonly args: readonly string[],
    readonly code: number | null,
    readonly stderr: string,
    message: string
  ) {
    super(message);
    this.name = 'GitError';
  }
}

/**
 * The environment git runs with.
 *
 * `GIT_DIR`, `GIT_WORK_TREE` and `GIT_INDEX_FILE` are removed on purpose. A scan
 * started from a git hook or a CI step inherits them, and any one of them would
 * point every command at the caller's repository instead of the target the scan
 * named. That is a scan answering about a tree it never opened.
 */
function gitEnvironment(): NodeJS.ProcessEnv {
  const environment: NodeJS.ProcessEnv = { ...process.env };
  delete environment['GIT_DIR'];
  delete environment['GIT_WORK_TREE'];
  delete environment['GIT_INDEX_FILE'];
  delete environment['GIT_OBJECT_DIRECTORY'];
  delete environment['GIT_ALTERNATE_OBJECT_DIRECTORIES'];
  return {
    ...environment,
    GIT_TERMINAL_PROMPT: '0',
    GIT_ASKPASS: 'echo',
    GIT_PAGER: 'cat',
    GIT_OPTIONAL_LOCKS: '0',
    LC_ALL: 'C',
  };
}

/** Redacts the userinfo a URL can carry, so a token never reaches a report. */
export function scrubUrl(text: string): string {
  return text.replace(/([a-z][a-z0-9+.-]*:\/\/)[^\s/@]+@/gi, '$1[REDACTED]@');
}

/** The subcommand a call runs, for a message that names the right verb. */
function subcommand(args: readonly string[]): string {
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index] ?? '';
    // `-c key=value` and `-C path` take a value, and that value is not the verb.
    if (arg === '-c' || arg === '-C') {
      index += 1;
      continue;
    }
    if (arg.startsWith('-')) continue;
    return arg;
  }
  return 'git';
}

function firstLine(text: string): string {
  const line = scrubUrl(text.split('\n').find((entry) => entry.trim() !== '') ?? '');
  return line.trim().slice(0, 300);
}

/**
 * Runs one git command and returns its stdout bytes.
 *
 * `GIT_TERMINAL_PROMPT=0` and an empty askpass mean a remote that wants a
 * password fails instead of waiting for a person who is not there. That matters
 * in a pipeline: a scan that hangs reads exactly like a scan that is slow.
 */
export function git(args: string[], options: GitOptions = {}): Buffer {
  // Node reports a missing working directory as ENOENT too, which would make a
  // typed-wrong path read as a machine without git. The two have different
  // fixes, so they are told apart before anything is spawned.
  if (options.cwd !== undefined && !existsSync(options.cwd)) {
    throw new GitError(args, null, '', `the scan target does not exist: ${scrubUrl(options.cwd)}`);
  }
  const result = spawnSync('git', [...args], {
    ...(options.cwd !== undefined ? { cwd: options.cwd } : {}),
    ...(options.input !== undefined ? { input: options.input } : {}),
    maxBuffer: options.maxBuffer ?? MAX_BUFFER,
    timeout: options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
    env: gitEnvironment(),
  });

  const stderr = (result.stderr ?? Buffer.alloc(0)).toString('utf8');
  if (result.error !== undefined) {
    const code = (result.error as NodeJS.ErrnoException).code;
    if (code === 'ENOENT') {
      throw new GitError(args, null, '', 'git is not installed, so no history was read');
    }
    if (code === 'ENOBUFS' || code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER') {
      throw new GitError(
        args,
        null,
        '',
        `git ${subcommand(args)} produced more output than this scan reads; raise the history limits or scan a smaller range`
      );
    }
    const timedOut = code === 'ETIMEDOUT' || /timed? ?out/i.test(result.error.message);
    throw new GitError(
      args,
      null,
      stderr,
      timedOut
        ? `git ${args[0] ?? ''} did not finish within ${options.timeoutMs ?? DEFAULT_TIMEOUT_MS} ms`
        : `git ${args[0] ?? ''} could not run: ${scrubUrl(result.error.message)}`
    );
  }
  if (result.status !== 0) {
    throw new GitError(
      args,
      result.status ?? null,
      stderr,
      `git ${subcommand(args)} exited ${result.status}: ${firstLine(stderr) || 'no message'}`
    );
  }
  return result.stdout ?? Buffer.alloc(0);
}

/** A target that names a repository somewhere else. */
export interface RemoteSource {
  kind: 'remote';
  url: string;
}

/** A target that names a directory on this machine. */
export interface PathSource {
  kind: 'path';
  path: string;
}

export type GitSource = RemoteSource | PathSource;

const URL_SCHEME = /^(?:https?|git|ssh|file):\/\//i;
const SCP_LIKE = /^[^/:]+@[^/:]+:.+/;

/**
 * Whether a target is a URL or a directory.
 *
 * The test is syntactic on purpose. Asking the filesystem would answer for a
 * directory that happens to be named like a URL, and asking git would make a
 * typo in a path look like a remote that needs credentials.
 */
export function classifySource(identifier: string): GitSource {
  if (URL_SCHEME.test(identifier) || SCP_LIKE.test(identifier)) return { kind: 'remote', url: identifier };
  return { kind: 'path', path: identifier };
}

export interface MaterialisedSource {
  /** The repository this scan may read. */
  path: string;
  /** The remote it was cloned from, with any credential removed. */
  remote: string | null;
  /** Removes the clone. A no-op for a directory that was already here. */
  cleanup: () => void;
}

/**
 * Makes `source` readable: a directory is used where it is, a URL is cloned.
 *
 * The clone is bare and complete. A shallow clone would answer "no findings in
 * this history" about a history it never fetched, and a bare one writes no
 * working tree onto the customer's disk.
 */
export function materialiseSource(source: GitSource, options: { timeoutMs?: number } = {}): MaterialisedSource {
  if (source.kind === 'path') return { path: source.path, remote: null, cleanup: () => {} };
  if (source.url.startsWith('-')) {
    throw new GitError(['clone'], null, '', 'the remote repository URL cannot start with a dash');
  }

  const root = mkdtempSync(join(tmpdir(), 'arniko-history-'));
  const target = join(root, 'repo.git');
  const cleanup = (): void => rmSync(root, { recursive: true, force: true });
  try {
    git(['-c', 'credential.helper=', 'clone', '--bare', '--quiet', '--', source.url, target], {
      ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
    });
  } catch (error) {
    cleanup();
    throw new GitError(
      ['clone'],
      error instanceof GitError ? error.code : null,
      '',
      `the remote repository could not be cloned: ${(error as Error).message}`
    );
  }
  return { path: target, remote: scrubUrl(source.url), cleanup };
}
