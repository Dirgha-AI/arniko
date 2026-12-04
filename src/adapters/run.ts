/**
 * Running an allowlisted agent CLI, recording what happened, and refusing to
 * call anything else a run.
 *
 * The flow is deliberately small:
 *
 * 1. Validate the request as data. A field this module does not know is
 *    refused, so `command`, `args`, `argv`, `shell`, `env` and `cwd` cannot
 *    arrive through a workflow file and reach a process.
 * 2. Confine the workspace to the run root. A request cannot point the agent at
 *    a directory the caller did not put on the root.
 * 3. Probe the executable with the adapter's own version argv. A binary that
 *    does not answer is `skipped`, with the probe in the reason.
 * 4. Create one scratch directory for the run and spawn a fixed argv with no
 *    shell. The prompt goes to stdin, never to a command line.
 * 5. Capture both streams under a byte cap, enforce the clock, and write
 *    `stdout.log`, `stderr.log` and `run.json` before answering.
 *
 * The result vocabulary is `ran`, `failed`, `skipped` and `dry-run`. `ran`
 * means a process started and its adapter's own terminal event arrived. It does
 * not mean the agent found anything, and it never means "clean". A dry run
 * creates no directory, starts no process and reports only the plan derived
 * from the allowlist.
 */

import { createHash, randomUUID } from 'node:crypto';
import { mkdirSync, realpathSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { killProcessTree, toolErrorLine } from '../scanners/execution.js';
import { spawnTool } from '../scanners/toolProcess.js';
import { getAdapter, isAgentId } from './registry.js';
import { clipReason } from './text.js';
import {
  AGENT_IDS,
  AGENT_RUN_SCHEMA,
  LIMITS,
  type AgentAdapter,
  type AgentOutput,
  type AgentPlan,
  type AgentRequest,
  type AgentRunRecord,
  type AgentRunResult,
  type AgentRunnerOptions,
  type AgentStreamRecord,
} from './types.js';

/** A request or a runner setting that cannot be honoured. Thrown before any process starts. */
export class AgentRequestError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AgentRequestError';
  }
}

/** The fields a request may carry. Everything else belongs to the runner or the allowlist. */
const REQUEST_FIELDS = new Set(['agent', 'workspace', 'prompt', 'timeoutMs', 'dryRun']);
const RUN_ID = /^[a-z0-9][a-z0-9-]{0,63}$/;
const KILL_GRACE_MS = 2_000;
const MAX_PROBE_OUTPUT = 4_096;

function sha256(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function realDirectory(directory: string, label: string): string {
  let real: string;
  try {
    real = realpathSync(directory);
  } catch {
    throw new AgentRequestError(`${label} is not a readable directory: ${directory}`);
  }
  if (!statSync(real).isDirectory()) {
    throw new AgentRequestError(`${label} is not a directory: ${directory}`);
  }
  return real;
}

/** Checks the request is data, then returns only the fields the runner reads. */
function readRequest(request: unknown): AgentRequest {
  if (!isRecord(request)) throw new AgentRequestError('an agent request must be an object');
  for (const key of Object.keys(request)) {
    if (!REQUEST_FIELDS.has(key)) {
      throw new AgentRequestError(
        `agent request field "${key}" is not allowed: the allowlist owns the binary and every argument`
      );
    }
  }

  const agent = request.agent;
  if (!isAgentId(agent)) {
    throw new AgentRequestError(
      `agent "${String(agent)}" is not on the allowlist (${AGENT_IDS.join(', ')})`
    );
  }

  const workspace = request.workspace;
  if (typeof workspace !== 'string' || workspace.length === 0) {
    throw new AgentRequestError('an agent request needs a workspace path');
  }
  if (!path.isAbsolute(workspace)) {
    throw new AgentRequestError(`workspace must be absolute: ${workspace}`);
  }

  const prompt = request.prompt;
  if (typeof prompt !== 'string' || prompt.length === 0) {
    throw new AgentRequestError('an agent request needs a non-empty prompt');
  }
  if (prompt.includes('\0')) throw new AgentRequestError('the prompt contains a NUL character');
  const bytes = Buffer.byteLength(prompt, 'utf8');
  if (bytes > LIMITS.promptBytes) {
    throw new AgentRequestError(
      `the prompt is ${bytes} bytes, past the ${LIMITS.promptBytes}-byte prompt limit`
    );
  }

  const timeoutMs = request.timeoutMs;
  if (timeoutMs !== undefined) {
    if (
      typeof timeoutMs !== 'number' ||
      !Number.isInteger(timeoutMs) ||
      timeoutMs < LIMITS.timeoutMinMs ||
      timeoutMs > LIMITS.timeoutMaxMs
    ) {
      throw new AgentRequestError(
        `timeoutMs must be an integer between ${LIMITS.timeoutMinMs} and ${LIMITS.timeoutMaxMs}`
      );
    }
  }

  const dryRun = request.dryRun;
  if (dryRun !== undefined && typeof dryRun !== 'boolean') {
    throw new AgentRequestError('dryRun must be a boolean');
  }

  return { agent, workspace, prompt, ...(timeoutMs === undefined ? {} : { timeoutMs }), ...(dryRun === undefined ? {} : { dryRun }) };
}

/** The workspace must resolve to the root itself or a directory under it. */
function confineWorkspace(root: string, workspace: string): string {
  const real = realDirectory(workspace, 'workspace');
  const relative = path.relative(root, real);
  if (relative === '') return real;
  if (relative.startsWith('..') || path.isAbsolute(relative)) {
    throw new AgentRequestError(`workspace ${real} is outside the run root ${root}`);
  }
  return real;
}

function readMaxOutput(value: number | undefined): number {
  if (value === undefined) return LIMITS.outputBytes;
  if (
    !Number.isInteger(value) ||
    value < LIMITS.outputMinBytes ||
    value > LIMITS.outputMaxBytes
  ) {
    throw new AgentRequestError(
      `maxOutputBytes must be an integer between ${LIMITS.outputMinBytes} and ${LIMITS.outputMaxBytes}`
    );
  }
  return value;
}

interface ProcessShape {
  stdout: string;
  stderr: string;
  exitCode: number | null;
  signal: NodeJS.Signals | null;
  timedOut: boolean;
  durationMs: number;
  spawnError?: string;
  outputLimit?: string;
}

interface ProbeAnswer {
  ok: boolean;
  version: string | null;
  reason: string;
}

function versionLine(stdout: string, stderr: string): string | null {
  for (const stream of [stdout, stderr]) {
    for (const line of stream.split(/\r?\n/)) {
      const text = line.trim();
      if (text.length > 0) return clipReason(text, LIMITS.versionChars);
    }
  }
  return null;
}

/** Asks the adapter's own version argv. A probe that hangs is not an available binary. */
function probeBinary(
  binary: string,
  args: readonly string[],
  env: NodeJS.ProcessEnv
): Promise<ProbeAnswer> {
  const invoked = `${binary} ${args.join(' ')}`;
  return new Promise((resolve) => {
    let stdout = '';
    let stderr = '';
    let settled = false;
    let timer: NodeJS.Timeout | undefined;
    let child: ReturnType<typeof spawnTool>;

    const settle = (answer: ProbeAnswer): void => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      resolve(answer);
    };

    try {
      child = spawnTool(binary, [...args], {
        shell: false,
        windowsHide: true,
        stdio: ['ignore', 'pipe', 'pipe'],
        env,
      });
    } catch (error) {
      resolve({
        ok: false,
        version: null,
        reason: `${invoked} could not be started: ${error instanceof Error ? error.message : String(error)}`,
      });
      return;
    }

    timer = setTimeout(() => {
      try {
        child.kill();
      } catch {
        // already gone
      }
      settle({ ok: false, version: null, reason: `${invoked} did not answer within ${LIMITS.probeMs}ms` });
    }, LIMITS.probeMs);
    timer.unref?.();

    child.stdout?.on('data', (chunk: Buffer) => {
      if (Buffer.byteLength(stdout) < MAX_PROBE_OUTPUT) stdout += chunk.toString().slice(0, MAX_PROBE_OUTPUT);
    });
    child.stderr?.on('data', (chunk: Buffer) => {
      if (Buffer.byteLength(stderr) < MAX_PROBE_OUTPUT) stderr += chunk.toString().slice(0, MAX_PROBE_OUTPUT);
    });
    child.on('error', (error: Error) => {
      settle({ ok: false, version: null, reason: `${invoked} could not be started: ${error.message}` });
    });
    child.on('close', (code: number | null) => {
      if (code === 0) {
        settle({ ok: true, version: versionLine(stdout, stderr), reason: `${invoked} exited 0` });
        return;
      }
      const detail = toolErrorLine(stderr);
      settle({
        ok: false,
        version: null,
        reason: `${invoked} exited ${code ?? 'none'}${detail ? `: ${detail}` : ''}`,
      });
    });
  });
}

/** Spawns the fixed argv with no shell, captures both streams under the cap, and enforces the clock. */
function runProcess(
  binary: string,
  args: readonly string[],
  request: { prompt: string; cwd: string; env: NodeJS.ProcessEnv; timeoutMs: number; maxOutputBytes: number }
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
        outputLimit = `${binary} wrote more than ${request.maxOutputBytes} bytes to one stream; the run was stopped`;
        killProcessTree(child, 'SIGKILL');
        deadlineTimer = setTimeout(() => settle(null, 'SIGKILL'), KILL_GRACE_MS);
        deadlineTimer.unref?.();
        return current;
      }
      return next;
    };

    try {
      child = spawnTool(binary, [...args], {
        shell: false,
        windowsHide: true,
        cwd: request.cwd,
        env: request.env,
        stdio: ['pipe', 'pipe', 'pipe'],
        detached: process.platform !== 'win32',
      });
    } catch (error) {
      settle(null, null, error instanceof Error ? error.message : String(error));
      return;
    }

    child.stdin?.on('error', () => {
      // The child may exit before it reads the prompt. That is a run that
      // failed for its own reason, and the exit status and stderr say why.
    });
    child.stdin?.end(request.prompt);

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

function streamRecord(text: string, file: AgentStreamRecord['file']): AgentStreamRecord {
  return { bytes: Buffer.byteLength(text, 'utf8'), sha256: sha256(text), file };
}

function readOutput(adapter: AgentAdapter, stdout: string): AgentOutput {
  if (stdout.trim().length === 0) {
    throw new Error(`${adapter.binary} exited 0 having written no output`);
  }
  if (!adapter.parse) throw new Error(`${adapter.id} has no output reader`);
  return adapter.parse(stdout);
}

function skip(agent: AgentRequest['agent'], reason: string): AgentRunResult {
  return {
    status: 'skipped',
    agent,
    executed: false,
    skipReason: 'policy_excluded',
    reason: clipReason(reason, LIMITS.reasonChars),
    scratchDir: null,
    record: null,
  };
}

/**
 * Runs one request, or reports why it did not run.
 *
 * A dry run and a skip are the only answers that start nothing. Every other
 * answer has a scratch directory, and every process run has a `run.json` beside
 * its two logs. The caller owns that directory; it is never deleted here.
 */
export async function runAgent(
  request: AgentRequest,
  options: AgentRunnerOptions
): Promise<AgentRunResult> {
  if (!isRecord(options) || typeof options.root !== 'string' || options.root.length === 0) {
    throw new AgentRequestError('runAgent needs a root directory');
  }

  const wanted = readRequest(request);
  const adapter = getAdapter(wanted.agent);
  if (!adapter) throw new AgentRequestError(`agent "${wanted.agent}" is not on the allowlist`);

  const root = realDirectory(options.root, 'run root');
  const cwd = confineWorkspace(root, wanted.workspace);
  const timeoutMs = wanted.timeoutMs ?? LIMITS.timeoutDefaultMs;
  const prompt = { bytes: Buffer.byteLength(wanted.prompt, 'utf8'), sha256: sha256(wanted.prompt) };
  const maxOutputBytes = readMaxOutput(options.maxOutputBytes);
  const scratchRoot = path.resolve(options.scratchRoot ?? path.join(tmpdir(), 'arniko-agent-runs'));
  const id = options.id ?? randomUUID();
  if (!RUN_ID.test(id)) {
    throw new AgentRequestError(
      'run id must be lowercase letters, digits and hyphens, starting with a letter or digit, at most 64 characters'
    );
  }
  const env = options.env ?? process.env;
  const startedAt = (options.now ?? (() => new Date()))().toISOString();

  const binary = adapter.binary;
  const versionArgs = adapter.versionArgs;
  const args = adapter.args;
  const parse = adapter.parse;

  if (adapter.state !== 'reference' || !binary || !versionArgs || !args || !parse) {
    return skip(
      wanted.agent,
      `${adapter.id} is a planned adapter, so no binary was started: ${adapter.note}`
    );
  }

  const plan: AgentPlan = {
    agent: wanted.agent,
    binary,
    args,
    cwd,
    timeoutMs,
    stdin: prompt,
    scratchDir: null,
  };

  if (wanted.dryRun === true) {
    return {
      status: 'dry-run',
      agent: wanted.agent,
      executed: false,
      plan,
      scratchDir: null,
      record: null,
    };
  }

  const probe = await probeBinary(binary, versionArgs, env);
  if (!probe.ok) {
    return {
      status: 'skipped',
      agent: wanted.agent,
      executed: false,
      skipReason: 'binary_missing',
      reason: clipReason(probe.reason, LIMITS.reasonChars),
      scratchDir: null,
      record: null,
    };
  }

  const scratchDir = path.join(scratchRoot, id);
  try {
    mkdirSync(scratchRoot, { recursive: true, mode: 0o700 });
  } catch (error) {
    throw new Error(
      `could not create the scratch root ${scratchRoot}: ${error instanceof Error ? error.message : String(error)}`
    );
  }
  try {
    mkdirSync(scratchDir, { mode: 0o700 });
  } catch (error) {
    if (isRecord(error) && error.code === 'EEXIST') {
      throw new AgentRequestError(`run ${id} already has a scratch directory at ${scratchDir}`);
    }
    throw new Error(
      `could not create the scratch directory ${scratchDir}: ${error instanceof Error ? error.message : String(error)}`
    );
  }

  const shape = await runProcess(binary, args, {
    prompt: wanted.prompt,
    cwd,
    env,
    timeoutMs,
    maxOutputBytes,
  });

  let failure: AgentOutput['failure'] = null;
  let output: AgentOutput | null = null;
  if (shape.spawnError) {
    failure = { kind: 'internal', reason: `${binary} could not be started: ${shape.spawnError}` };
  } else if (shape.outputLimit) {
    failure = { kind: 'internal', reason: shape.outputLimit };
  } else if (shape.timedOut) {
    const detail = toolErrorLine(shape.stderr);
    failure = {
      kind: 'timeout',
      reason: `${binary} timed out after ${Math.round(timeoutMs / 100) / 10}s${detail ? `: ${detail}` : ''}`,
    };
  } else if (shape.signal) {
    failure = { kind: 'crash', reason: `${binary} was killed by ${shape.signal} before it finished` };
  } else if (shape.exitCode !== 0) {
    const detail = toolErrorLine(shape.stderr);
    failure = {
      kind: 'exit_nonzero',
      reason: `${binary} exited with code ${shape.exitCode ?? 'none'}${detail ? `: ${detail}` : ''}`,
    };
  } else if (shape.stdout.trim().length === 0) {
    failure = { kind: 'parse_error', reason: `${binary} exited 0 having written no output` };
  } else {
    try {
      output = readOutput(adapter, shape.stdout);
      failure = output.failure;
    } catch (error) {
      failure = {
        kind: 'parse_error',
        reason: `${binary} wrote output the adapter cannot read: ${error instanceof Error ? error.message : String(error)}`,
      };
    }
  }

  const reason = failure ? clipReason(failure.reason, LIMITS.reasonChars) : null;
  const writable: AgentRunRecord = {
    schema: AGENT_RUN_SCHEMA,
    id,
    agent: wanted.agent,
    binary,
    args,
    cwd,
    prompt,
    timeoutMs,
    version: probe.version,
    startedAt,
    durationMs: shape.durationMs,
    exitCode: shape.exitCode,
    signal: shape.signal,
    timedOut: shape.timedOut,
    status: failure ? 'failed' : 'ran',
    failureKind: failure?.kind ?? null,
    reason,
    stdout: streamRecord(shape.stdout, 'stdout.log'),
    stderr: streamRecord(shape.stderr, 'stderr.log'),
    finalMessage: failure ? null : (output?.finalMessage ?? null),
  };

  try {
    writeFileSync(path.join(scratchDir, 'stdout.log'), shape.stdout, { mode: 0o600 });
    writeFileSync(path.join(scratchDir, 'stderr.log'), shape.stderr, { mode: 0o600 });
    writeFileSync(path.join(scratchDir, 'run.json'), `${JSON.stringify(writable, null, 2)}\n`, {
      mode: 0o600,
    });
  } catch (error) {
    return {
      status: 'failed',
      agent: wanted.agent,
      executed: true,
      failureKind: 'internal',
      reason: clipReason(
        `the run finished but its scratch record could not be written: ${error instanceof Error ? error.message : String(error)}`,
        LIMITS.reasonChars
      ),
      durationMs: shape.durationMs,
      finalMessage: null,
      stdout: shape.stdout,
      stderr: shape.stderr,
      scratchDir,
      record: null,
    };
  }

  if (failure) {
    return {
      status: 'failed',
      agent: wanted.agent,
      executed: true,
      failureKind: failure.kind,
      reason: reason ?? failure.reason,
      durationMs: shape.durationMs,
      finalMessage: null,
      stdout: shape.stdout,
      stderr: shape.stderr,
      scratchDir,
      record: writable,
    };
  }

  return {
    status: 'ran',
    agent: wanted.agent,
    executed: true,
    failureKind: null,
    reason: null,
    durationMs: shape.durationMs,
    finalMessage: output?.finalMessage ?? null,
    stdout: shape.stdout,
    stderr: shape.stderr,
    scratchDir,
    record: writable,
  };
}
