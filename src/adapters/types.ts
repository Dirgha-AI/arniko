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
} as const;

/** The document written beside the captured streams, and its version. */
export const AGENT_RUN_SCHEMA = 'arniko.agent-run/1';

/** What the agent would do. A dry run returns this and executes none of it. */
export interface AgentPlan {
  agent: AgentId;
  binary: string;
  args: readonly string[];
  cwd: string;
  timeoutMs: number;
  /** The prompt travels on stdin, so the plan carries its digest and never its text. */
  stdin: { bytes: number; sha256: string };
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
  failureKind: FailureKind | null;
  reason: string | null;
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
      executed: true;
      failureKind: FailureKind;
      reason: string;
      durationMs: number;
      finalMessage: null;
      stdout: string;
      stderr: string;
      scratchDir: string | null;
      record: AgentRunRecord | null;
    };
