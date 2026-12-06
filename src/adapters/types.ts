/**
 * The port an agent-backed scanning adapter implements.
 *
 * Arniko does not run a model. It runs an installed coding-agent CLI over a
 * workspace and captures what that CLI said. The distinction matters: the
 * output is an agent's own text, not a finding, and this module never turns one
 * into the other. A caller that wants findings reads them from `src/scanners`;
 * a caller that wants a second pair of eyes reads the final message here.
 *
 * A request is data. It cannot name a binary, an argument, a shell, an
 * environment or a working directory outside the run root. The allowlist in
 * `registry.ts` owns all of that, because a workflow file must not be able to
 * make the runner start an arbitrary process (ADR-0028).
 */

import type { FailureKind, SkipReason } from '../contract/types.js';

/** The agent CLIs the port knows. The list is closed on purpose. */
export const AGENT_IDS = ['codex', 'claude-code', 'grok-build'] as const;
export type AgentId = (typeof AGENT_IDS)[number];

/**
 * How an adapter run stopped.
 *
 * `adapter_error` is this module's own member: the sandbox layer failed before
 * the agent could be blamed for anything — the backend is missing, the copy
 * could not be made, or the copy could not be removed. It is deliberately not
 * part of `FailureKind` in `arniko.findings/2`, because an advisory is not a
 * scanner report and its failure must not enter the findings vocabulary.
 */
export type AgentFailureKind = FailureKind | 'adapter_error';

/** Whether a sandboxed process may reach the network. `none` is the default. */
export const SANDBOX_NETWORKS = ['none', 'egress'] as const;
export type SandboxNetwork = (typeof SANDBOX_NETWORKS)[number];

/** What the sandbox enforced for one run. A `null` limit was not enforceable. */
export interface SandboxFacts {
  backend: string;
  network: SandboxNetwork;
  /** `RLIMIT_CPU` seconds, or null when the platform could not set it. */
  cpuSeconds: number | null;
  /** `RLIMIT_AS` bytes, or null when the platform could not set it. */
  addressSpaceBytes: number | null;
}

/** What a caller may ask for. Every field is data; none names a command. */
export interface AgentRequest {
  agent: AgentId;
  /** Absolute path to the directory the agent may read. It must sit under the run root. */
  workspace: string;
  /** The task, written to the child's stdin. It is never an argv entry and never a shell string. */
  prompt: string;
  /** How long the agent may run. Bounded by `LIMITS`. */
  timeoutMs?: number;
  /** Report the plan and start nothing, not even the version probe. */
  dryRun?: boolean;
}

/** The bounds the runner enforces. A request past one is refused, never clamped. */
export const LIMITS = {
  /** A prompt is an instruction, not a corpus. */
  promptBytes: 64 * 1024,
  timeoutMinMs: 1_000,
  timeoutMaxMs: 30 * 60 * 1000,
  timeoutDefaultMs: 10 * 60 * 1000,
  /** The output a run may produce before it is stopped and called failed. */
  outputBytes: 8 * 1024 * 1024,
  outputMinBytes: 1_024,
  outputMaxBytes: 64 * 1024 * 1024,
  /** A version probe either answers quickly or the binary is not usable. */
  probeMs: 2_000,
  /** The version line a record keeps. */
  versionChars: 200,
  /** A failure reason is a sentence for an operator, not a transcript. */
  reasonChars: 500,
  /** The most a target may weigh before it is copied into the sandbox, and the most entries. */
  copyMaxBytes: 2 * 1024 * 1024 * 1024,
  copyMaxEntries: 200_000,
  /** Default resource ceilings, applied only where the platform can enforce them. */
  cpuSecondsDefault: 600,
  addressSpaceBytesDefault: 4 * 1024 * 1024 * 1024,
} as const;

/** The document written beside the captured streams, and its version. */
export const AGENT_RUN_SCHEMA = 'arniko.agent-run/2';

/** What the agent would do. A dry run returns this and executes none of it. */
export interface AgentPlan {
  agent: AgentId;
  binary: string;
  args: readonly string[];
  /** The host directory the sandbox would copy. The child's own cwd is `/work`. */
  cwd: string;
  timeoutMs: number;
  /** The prompt travels on stdin, so the plan carries its digest and never its text. */
  stdin: { bytes: number; sha256: string };
  /** What the sandbox would enforce, derived from the runner's settings. */
  sandbox: SandboxFacts;
  /** A dry run creates no directory, so the plan says so rather than naming one. */
  scratchDir: null;
}

/** The record written to the scratch directory after a process ran, or failed to. */
export interface AgentRunRecord {
  schema: typeof AGENT_RUN_SCHEMA;
  id: string;
  agent: AgentId;
  binary: string;
  args: readonly string[];
  cwd: string;
  prompt: { bytes: number; sha256: string };
  timeoutMs: number;
  /** The binary's own version line, from the probe that admitted the run. */
  version: string | null;
  startedAt: string;
  durationMs: number;
  exitCode: number | null;
  signal: string | null;
  timedOut: boolean;
  status: 'ran' | 'failed';
  failureKind: AgentFailureKind | null;
  reason: string | null;
  /** The backend and the limits that were actually enforced, and the size of the copy. */
  sandbox: SandboxFacts & { copyBytes: number };
  stdout: AgentStreamRecord;
  stderr: AgentStreamRecord;
  /** The last agent message, when the adapter's terminal event carried one. */
  finalMessage: string | null;
}

export interface AgentStreamRecord {
  bytes: number;
  sha256: string;
  file: 'stdout.log' | 'stderr.log';
}

/** The adapter's reading of its own output. A stream it cannot read throws. */
export interface AgentOutput {
  /** The agent's last message, or null when its terminal event carried none. */
  finalMessage: string | null;
  /** The agent's own reported failure, with the kind a consumer should record. */
  failure: { kind: FailureKind; reason: string } | null;
}

/** One entry in the allowlist. `args` and the prompt handling are fixed here. */
export interface AgentAdapter {
  id: AgentId;
  label: string;
  /**
   * `reference` adapters have a verified invocation and an output reader.
   * `planned` adapters have neither, so a request for one is skipped and never
   * guessed at.
   */
  state: 'reference' | 'planned';
  /** The executable name, resolved through the child's `PATH`. Null while planned. */
  binary: string | null;
  /** The version probe's argv. Null while planned. */
  versionArgs: readonly string[] | null;
  /** The fixed argv. The prompt is appended on stdin, never here. Null while planned. */
  args: readonly string[] | null;
  /** Reads the adapter's machine output and throws on a shape it cannot trust. */
  parse?: (stdout: string) => AgentOutput;
  /** What an operator should know when the adapter is planned. */
  note: string;
}

/** What one collected process run produced. Shared by the sandbox and the runner. */
export interface ProcessShape {
  stdout: string;
  stderr: string;
  exitCode: number | null;
  signal: NodeJS.Signals | null;
  timedOut: boolean;
  durationMs: number;
  /** The process never started; the message says why. */
  spawnError?: string;
  /** The process was stopped because its output crossed the cap. */
  outputLimit?: string;
}

/** One execution the sandbox is asked to perform. Every field is the caller's, not a request's. */
export interface SandboxExecution {
  /** The allowlisted binary, resolved through the sandbox's PATH. */
  command: string;
  args: readonly string[];
  /**
   * The host directory to mount read-write at `/work`, or null for a probe that
   * needs no workspace. The copy is made by the caller and belongs to it.
   */
  workspace: string | null;
  env: NodeJS.ProcessEnv;
  stdin: string;
  timeoutMs: number;
  maxOutputBytes: number;
  network: SandboxNetwork;
  /** The ceilings to apply, or null for each one the platform cannot enforce. */
  limits: { cpuSeconds: number | null; addressSpaceBytes: number | null };
}

/** Why a backend can or cannot run here, and which limits it can actually set. */
export interface SandboxAvailability {
  ok: boolean;
  backend: string;
  reason?: string;
  /** What the platform can enforce, independent of the current request. */
  limits: { cpu: boolean; memory: boolean };
}

/**
 * The process boundary an adapter runs behind.
 *
 * Production uses `bubblewrapSandbox()` from `src/adapters/sandbox.ts`. The
 * runner accepts another implementation only so its own tests can drive the
 * process paths on a host where no sandbox exists; nothing in a request or a
 * scan config can choose one.
 */
export interface AgentSandbox {
  readonly backend: string;
  available(env: NodeJS.ProcessEnv): Promise<SandboxAvailability>;
  execute(request: SandboxExecution): Promise<ProcessShape>;
}

/** The runner's deployment settings. None of these can come from a request. */
export interface AgentRunnerOptions {
  /** The directory a request's workspace must sit inside. */
  root: string;
  /** Where run directories are written. Defaults under the system temp directory. */
  scratchRoot?: string;
  /** The environment the child gets. Defaults to the parent's. */
  env?: NodeJS.ProcessEnv;
  /** A caller-supplied run id. Used by tests and by a retry that must not double-apply. */
  id?: string;
  /** A caller-supplied clock. Used by tests; production reads the wall clock. */
  now?: () => Date;
  /** The output cap. Bounded by `LIMITS`; tests set it low. */
  maxOutputBytes?: number;
  /** `none` removes the network namespace; `egress` keeps it. Defaults to `none`. */
  network?: SandboxNetwork;
  /** Resource ceilings. Defaults apply only where the platform can enforce them. */
  limits?: { cpuSeconds?: number | null; addressSpaceBytes?: number | null };
  /** Test seam for the process boundary. Production leaves this unset. */
  sandbox?: AgentSandbox;
}

export type AgentRunResult =
  | {
      status: 'skipped';
      agent: AgentId;
      executed: false;
      skipReason: SkipReason;
      reason: string;
      scratchDir: null;
      record: null;
    }
  | {
      status: 'dry-run';
      agent: AgentId;
      executed: false;
      plan: AgentPlan;
      scratchDir: null;
      record: null;
    }
  | {
      status: 'ran';
      agent: AgentId;
      executed: true;
      failureKind: null;
      reason: null;
      durationMs: number;
      finalMessage: string | null;
      stdout: string;
      stderr: string;
      scratchDir: string;
      record: AgentRunRecord;
    }
  | {
      status: 'failed';
      agent: AgentId;
      /** False when the sandbox failed before the agent started. */
      executed: boolean;
      failureKind: AgentFailureKind;
      reason: string;
      durationMs: number;
      finalMessage: null;
      stdout: string;
      stderr: string;
      scratchDir: string | null;
      record: AgentRunRecord | null;
    };
