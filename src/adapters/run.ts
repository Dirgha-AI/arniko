/**
 * Running an allowlisted agent CLI inside a disposable sandbox, recording what
 * happened, and refusing to call anything else a run.
 *
 * The flow is deliberately small:
 *
 * 1. Validate the request as data. A field this module does not know is
 *    refused, so `command`, `args`, `argv`, `shell`, `env`, `cwd` and `network`
 *    cannot arrive through a workflow file and reach a process.
 * 2. Confine the workspace to the run root. A request cannot point the agent at
 *    a directory the caller did not put on the root.
 * 3. Ask the sandbox backend whether it can run here. A backend that cannot
 *    start is `failed`/`adapter_error`, before anything is copied or spawned.
 * 4. Probe the executable with the adapter's own version argv, inside the same
 *    sandbox a run uses. A binary that does not answer is `skipped`.
 * 5. Create one scratch directory, copy the target into it, and run the fixed
 *    argv with no shell and no network unless the operator asked for egress.
 *    The prompt goes to stdin, never to a command line.
 * 6. Delete the copy whether the run succeeded, failed or timed out, then write
 *    `stdout.log`, `stderr.log` and `run.json` before answering.
 *
 * The result vocabulary is `ran`, `failed`, `skipped` and `dry-run`. `ran`
 * means a sandboxed process started and its adapter's own terminal event
 * arrived. It does not mean the agent found anything, and it never means
 * "clean". A dry run creates no directory, starts no process and reports only
 * the plan derived from the allowlist.
 */

import { createHash, randomUUID } from 'node:crypto';
import { mkdirSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { toolErrorLine } from '../scanners/execution.js';
import { getAdapter, isAgentId } from './registry.js';
import {
  bubblewrapSandbox,
  disposeWorkspace,
  isSandboxSetupError,
  prepareWorkspace,
} from './sandbox.js';
import { clipReason } from './text.js';
import {
  AGENT_IDS,
  AGENT_RUN_SCHEMA,
  LIMITS,
  SANDBOX_NETWORKS,
  type AgentFailureKind,
  type AgentOutput,
  type AgentPlan,
  type AgentRequest,
  type AgentRunRecord,
  type AgentRunResult,
  type AgentRunnerOptions,
  type AgentSandbox,
  type AgentStreamRecord,
  type ProcessShape,
  type SandboxFacts,
  type SandboxNetwork,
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

/** A ceiling is either a positive integer or the explicit `null` that says "not enforced here". */
function readLimit(
  value: number | null | undefined,
  fallback: number,
  label: string
): number | null {
  if (value === null) return null;
  if (value === undefined) return fallback;
  if (typeof value !== 'number' || !Number.isInteger(value) || value <= 0) {
    throw new AgentRequestError(`${label} must be a positive integer or null`);
  }
  return value;
}

function readNetwork(value: SandboxNetwork | undefined): SandboxNetwork {
  if (value === undefined) return 'none';
  if (!SANDBOX_NETWORKS.includes(value)) {
    throw new AgentRequestError(`network must be one of ${SANDBOX_NETWORKS.join(', ')}`);
  }
  return value;
}

interface ProbeAnswer {
  ok: boolean;
  version: string | null;
  reason: string;
  /** The sandbox failed, so no statement about the binary can be made. */
  sandboxFailure: boolean;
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

/** Asks the adapter's own version argv, inside the sandbox. A probe that hangs is not an available binary. */
async function probeBinary(
  binary: string,
  args: readonly string[],
  request: {
    sandbox: AgentSandbox;
    env: NodeJS.ProcessEnv;
    network: SandboxNetwork;
    limits: SandboxFacts;
  }
): Promise<ProbeAnswer> {
  const invoked = `${binary} ${args.join(' ')}`;
  const shape = await request.sandbox.execute({
    command: binary,
    args,
    workspace: null,
    env: request.env,
    stdin: '',
    timeoutMs: LIMITS.probeMs,
    maxOutputBytes: MAX_PROBE_OUTPUT,
    network: request.network,
    limits: {
      cpuSeconds: request.limits.cpuSeconds,
      addressSpaceBytes: request.limits.addressSpaceBytes,
    },
  });

  if (shape.spawnError) {
    return {
      ok: false,
      version: null,
      sandboxFailure: true,
      reason: `${request.sandbox.backend} could not start ${invoked}: ${shape.spawnError}`,
    };
  }
  if (shape.timedOut) {
    return {
      ok: false,
      version: null,
      sandboxFailure: false,
      reason: `${invoked} did not answer within ${LIMITS.probeMs}ms`,
    };
  }
  if (shape.exitCode === 0) {
    return { ok: true, version: versionLine(shape.stdout, shape.stderr), reason: `${invoked} exited 0`, sandboxFailure: false };
  }
  if (isSandboxSetupError(shape.stderr)) {
    return {
      ok: false,
      version: null,
      sandboxFailure: true,
      reason: `${request.sandbox.backend} could not start ${invoked}: ${toolErrorLine(shape.stderr) ?? 'no error output'}`,
    };
  }
  const detail = toolErrorLine(shape.stderr);
  return {
    ok: false,
    version: null,
    sandboxFailure: false,
    reason: `${invoked} exited ${shape.exitCode ?? 'none'}${detail ? `: ${detail}` : ''}`,
  };
}

function streamRecord(text: string, file: AgentStreamRecord['file']): AgentStreamRecord {
  return { bytes: Buffer.byteLength(text, 'utf8'), sha256: sha256(text), file };
}

function readOutput(adapter: { binary: string | null; parse?: (stdout: string) => AgentOutput }, stdout: string): AgentOutput {
  if (stdout.trim().length === 0) {
    throw new Error(`${adapter.binary ?? 'the agent'} exited 0 having written no output`);
  }
  if (!adapter.parse) throw new Error(`${adapter.binary ?? 'the agent'} has no output reader`);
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

/** The sandbox layer failed. It is not a finding, not a skip and not a clean scan. */
function sandboxFailure(agent: AgentRequest['agent'], reason: string): AgentRunResult {
  return {
    status: 'failed',
    agent,
    executed: false,
    failureKind: 'adapter_error',
    reason: clipReason(reason, LIMITS.reasonChars),
    durationMs: 0,
    finalMessage: null,
    stdout: '',
    stderr: '',
    scratchDir: null,
    record: null,
  };
}


/**
 * Runs one request, or reports why it did not run.
 *
 * A dry run and a skip are the only answers that start nothing. Every answer
 * that starts a process has a scratch directory, and the disposable copy inside
 * it is always deleted, including when the run fails. The caller owns the
 * scratch directory and its logs; it never owns a copy of the target.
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

  const sandbox = options.sandbox ?? bubblewrapSandbox();
  const network = readNetwork(options.network);
  const requested: SandboxFacts = {
    backend: sandbox.backend,
    network,
    cpuSeconds: readLimit(options.limits?.cpuSeconds, LIMITS.cpuSecondsDefault, 'cpuSeconds'),
    addressSpaceBytes: readLimit(
      options.limits?.addressSpaceBytes,
      LIMITS.addressSpaceBytesDefault,
      'addressSpaceBytes'
    ),
  };

  const binary = adapter.binary;
  const versionArgs = adapter.versionArgs;
  const args = adapter.args;

  if (adapter.state !== 'reference' || !binary || !versionArgs || !args || !adapter.parse) {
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
    sandbox: requested,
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

  const availability = await sandbox.available(env);
  if (!availability.ok) {
    return sandboxFailure(
      wanted.agent,
      `${availability.backend} is not available on this host: ${availability.reason ?? 'no reason given'}`
    );
  }
  // Record what this platform can actually enforce, never what was requested.
  const limits: SandboxFacts = {
    ...requested,
    cpuSeconds: availability.limits.cpu ? requested.cpuSeconds : null,
    addressSpaceBytes: availability.limits.memory ? requested.addressSpaceBytes : null,
  };

  const probe = await probeBinary(binary, versionArgs, { sandbox, env, network, limits });
  if (probe.sandboxFailure) return sandboxFailure(wanted.agent, probe.reason);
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

  const copy = path.join(scratchDir, 'workspace');
  const prepared = prepareWorkspace(cwd, copy);
  if (!prepared.ok) {
    // Nothing ran, and no evidence exists to keep. The copy is the target; it
    // must not be left behind when it could not even be made.
    rmSync(scratchDir, { recursive: true, force: true });
    return sandboxFailure(
      wanted.agent,
      `the target could not be copied into the sandbox: ${prepared.reason}`
    );
  }

  let shape: ProcessShape;
  try {
    shape = await sandbox.execute({
      command: binary,
      args,
      workspace: copy,
      env,
      stdin: wanted.prompt,
      timeoutMs,
      maxOutputBytes,
      network,
      limits: {
        cpuSeconds: limits.cpuSeconds,
        addressSpaceBytes: limits.addressSpaceBytes,
      },
    });
  } catch (error) {
    disposeWorkspace(copy);
    rmSync(scratchDir, { recursive: true, force: true });
    return sandboxFailure(
      wanted.agent,
      `${sandbox.backend} could not run ${binary}: ${error instanceof Error ? error.message : String(error)}`
    );
  }

  const disposal = disposeWorkspace(copy);

  let failure: { kind: AgentFailureKind; reason: string } | null = null;
  if (shape.spawnError) {
    failure = {
      kind: 'adapter_error',
      reason: `${sandbox.backend} could not start: ${shape.spawnError}`,
    };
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
  } else if (shape.exitCode !== 0 && isSandboxSetupError(shape.stderr)) {
    failure = {
      kind: 'adapter_error',
      reason: `${sandbox.backend} failed: ${toolErrorLine(shape.stderr) ?? 'no error output'}`,
    };
  } else if (shape.exitCode !== 0) {
    const detail = toolErrorLine(shape.stderr);
    failure = {
      kind: 'exit_nonzero',
      reason: `${binary} exited with code ${shape.exitCode ?? 'none'}${detail ? `: ${detail}` : ''}`,
    };
  } else if (shape.stdout.trim().length === 0) {
    failure = { kind: 'parse_error', reason: `${binary} exited 0 having written no output` };
  }

  let output: AgentOutput | null = null;
  if (!failure) {
    try {
      output = readOutput(adapter, shape.stdout);
      if (output.failure) failure = output.failure;
    } catch (error) {
      failure = {
        kind: 'parse_error',
        reason: `${binary} wrote output the adapter cannot read: ${error instanceof Error ? error.message : String(error)}`,
      };
    }
  }

  if (!disposal.ok) {
    // The agent may have answered, but a copy of the target survived the run.
    // That is a sandbox failure, and the record says so instead of quietly
    // keeping an answer the caller cannot account for.
    failure = {
      kind: 'adapter_error',
      reason: `the sandbox copy at ${copy} could not be removed: ${disposal.reason}`,
    };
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
    sandbox: { ...limits, copyBytes: prepared.bytes },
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
      executed: shape.spawnError === undefined,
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
