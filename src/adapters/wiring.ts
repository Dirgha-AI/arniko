/**
 * The adapter port in a scan.
 *
 * `runAgent` runs one allowlisted CLI. This module decides whether that is
 * allowed at all, builds the request from a scan, and turns the answer into an
 * **advisory**: a record kept beside a scan's findings, never among them.
 *
 * The rules it enforces for the scan fan-out:
 *
 * 1. Off unless the operator set `adapters.enabled: true`. A scan with no such
 *    config never calls this module, so the deterministic scanners are the
 *    product and the agent is an extra pair of eyes.
 * 2. The config is data from a closed shape: an `agents` list of ids, a
 *    timeout, and a scratch root. A field this module does not know - `command`,
 *    `args`, `shell`, `env`, `binary` - is refused by name before any process is
 *    considered, so a workflow layer cannot smuggle an executable through it.
 * 3. An id that is not on the registry's allowlist is refused with the list
 *    named. A planned adapter is skipped by the port, which is what makes
 *    "planned" an honest state rather than a guessed invocation.
 * 4. The workspace is the scan target, resolved and confined to itself. A
 *    container, model or remote target has no directory here, so the advisory
 *    says so and nothing starts.
 * 5. The prompt is this module's constant, on stdin. It carries no config
 *    text, so enabling an agent cannot execute anything through its words.
 *
 * An advisory has `provenance.contributesFindings: false` and is not appended to
 * the findings array. A scan's verdict therefore cannot move because an agent
 * spoke; a reader sees the agent's message with the run id, the binary, the
 * argv, the prompt digest and the scratch directory that support it (ADR-0029).
 */

import { createHash } from 'node:crypto';
import { realpathSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { getAdapter, isAgentId } from './registry.js';
import { runAgent } from './run.js';
import { clipReason } from './text.js';
import {
  AGENT_IDS,
  AGENT_RUN_SCHEMA,
  LIMITS,
  SANDBOX_NETWORKS,
  type AgentFailureKind,
  type AgentRunResult,
  type SandboxFacts,
  type SandboxNetwork,
} from './types.js';

/** The document written beside a scan's scanners, and its version. */
export const ADVISORY_SCHEMA = 'arniko.adapter-advisory/2';

/**
 * What the agent is asked. It is a fixed sentence, not a template: nothing from
 * a scan request or a workflow can change the bytes the child receives.
 */
export const ADAPTER_PROMPT =
  'Review this workspace for security defects. Name each suspected defect with its file and line. ' +
  'Your message is advice to a human reviewer, not a finding, and it will not be treated as evidence. ' +
  'Do not modify the workspace.';

/** How long a scan waits for one advisory before it gives up on the agent. */
export const ADAPTER_TIMEOUT_DEFAULT_MS = 120_000;

/** A scan may ask for a handful of agents, not a batch. */
export const MAX_REQUESTED_AGENTS = 8;

const CONFIG_FIELDS = new Set(['enabled', 'agents', 'timeoutMs', 'scratchRoot', 'network']);

/** What an operator may configure. The shape is closed, like the request. */
export interface AdapterWiringConfig {
  /** Off unless this is exactly `true`. */
  enabled?: boolean;
  /** Allowlisted ids. An id outside `AGENT_IDS` is refused, never run. */
  agents?: string[];
  /** Bounded by `LIMITS`; refused rather than clamped. */
  timeoutMs?: number;
  /** An absolute directory. Each run writes its own subdirectory inside it. */
  scratchRoot?: string;
  /** `none` (the default) removes the network namespace; `egress` keeps it. */
  network?: SandboxNetwork;
}

/** What supports an advisory: the run, not a claim about the code. */
export interface AdapterProvenance {
  source: 'agent-adapter';
  kind: 'advisory';
  agent: string;
  /** Always false. An advisory never enters the findings array. */
  contributesFindings: false;
  /** The port's run-record schema, when a run produced one. */
  schema: typeof AGENT_RUN_SCHEMA | null;
  binary: string | null;
  argv: readonly string[] | null;
  version: string | null;
  runId: string | null;
  prompt: { bytes: number; sha256: string };
  /** Null when no process started, or the record could not be written. */
  scratchDir: string | null;
  /** The backend and limits the run record carries. Null when no record exists. */
  sandbox: SandboxFacts | null;
}

/** One agent's answer, or the reason it did not answer. */
export interface AdapterAdvisory {
  schema: typeof ADVISORY_SCHEMA;
  /** The requested id. `configuration` names a refusal about the config itself. */
  agent: string;
  status: 'ran' | 'failed' | 'skipped' | 'refused';
  executed: boolean;
  /** Null unless the status is `failed`. `adapter_error` is the sandbox layer. */
  failureKind: AgentFailureKind | null;
  durationMs: number | null;
  finalMessage: string | null;
  reason: string | null;
  provenance: AdapterProvenance;
}

export interface AdapterScanRequest {
  /** The raw config value. Validated here rather than trusted. */
  config: unknown;
  scanId: string;
  targetType: string;
  targetId: string;
}

function promptDigest(): { bytes: number; sha256: string } {
  return {
    bytes: Buffer.byteLength(ADAPTER_PROMPT, 'utf8'),
    sha256: createHash('sha256').update(ADAPTER_PROMPT, 'utf8').digest('hex'),
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function provenance(agent: string, overrides: Partial<AdapterProvenance> = {}): AdapterProvenance {
  return {
    source: 'agent-adapter',
    kind: 'advisory',
    agent,
    contributesFindings: false,
    schema: null,
    binary: null,
    argv: null,
    version: null,
    runId: null,
    prompt: promptDigest(),
    scratchDir: null,
    sandbox: null,
    ...overrides,
  };
}

function advisory(
  agent: string,
  status: AdapterAdvisory['status'],
  reason: string | null,
  extra: Partial<AdapterAdvisory> = {}
): AdapterAdvisory {
  return {
    schema: ADVISORY_SCHEMA,
    agent,
    status,
    executed: false,
    failureKind: null,
    durationMs: null,
    finalMessage: null,
    reason: reason === null ? null : clipReason(reason, LIMITS.reasonChars),
    provenance: provenance(agent),
    ...extra,
  };
}

/** A refusal about the configuration itself, naming no process. */
function configRefusal(reason: string): AdapterAdvisory {
  return advisory('configuration', 'refused', reason);
}

function refusedAgent(id: string, reason: string): AdapterAdvisory {
  return advisory(id, 'refused', reason);
}

/**
 * Maps the port's answer onto the advisory vocabulary.
 *
 * A run that started keeps the record's own facts: binary, argv, version, run
 * id, prompt digest and scratch directory. A run that did not start keeps the
 * registry's fixed plan, so an operator can see what would have run, and null
 * for every fact only the process could have produced.
 */
function fromRun(result: AgentRunResult, id: string, runId: string): AdapterAdvisory {
  const registered = getAdapter(id);
  const record = result.record;
  return {
    schema: ADVISORY_SCHEMA,
    agent: id,
    status: result.status === 'dry-run' ? 'skipped' : result.status,
    executed: result.executed,
    failureKind: result.status === 'failed' ? result.failureKind : null,
    durationMs: 'durationMs' in result ? result.durationMs : null,
    finalMessage: result.status === 'ran' ? result.finalMessage : null,
    reason: 'reason' in result ? result.reason : null,
    provenance: provenance(id, {
      schema: record?.schema ?? null,
      binary: record?.binary ?? registered?.binary ?? null,
      argv: record?.args ?? registered?.args ?? null,
      version: record?.version ?? null,
      runId: record?.id ?? (result.executed ? runId : null),
      prompt: record?.prompt ?? promptDigest(),
      scratchDir: result.scratchDir,
      sandbox: record
        ? {
            backend: record.sandbox.backend,
            network: record.sandbox.network,
            cpuSeconds: record.sandbox.cpuSeconds,
            addressSpaceBytes: record.sandbox.addressSpaceBytes,
          }
        : null,
    }),
  };
}

/** Every key the config may carry; anything else is a refusal, named. */
function unknownFields(config: Record<string, unknown>): string[] {
  return Object.keys(config).filter((key) => !CONFIG_FIELDS.has(key)).sort();
}

/**
 * Runs the configured agents against one scan's target and returns advisories.
 *
 * The function does not throw. A bad config, an unknown id, a target that is not
 * a directory, a missing binary or a failed run each produce an advisory with a
 * reason, because a scan whose deterministic scanners worked must not fail
 * because its optional second opinion did. The advisory says what happened; the
 * scan's own verdict is untouched.
 */
export async function collectAdapterAdvisories(
  request: AdapterScanRequest
): Promise<AdapterAdvisory[]> {
  const { config } = request;
  if (!isRecord(config) || config.enabled !== true) return [];

  const unknown = unknownFields(config);
  if (unknown.length > 0) {
    return [
      configRefusal(
        `adapter config field${unknown.length === 1 ? '' : 's'} ${unknown
          .map((key) => `"${key}"`)
          .join(', ')} ${unknown.length === 1 ? 'is' : 'are'} not allowed: the allowlist owns the binary and every argument`
      ),
    ];
  }

  const ids = config.agents;
  if (
    !Array.isArray(ids) ||
    ids.length === 0 ||
    ids.some((id) => typeof id !== 'string' || id.length === 0)
  ) {
    return [
      configRefusal('adapter config needs a non-empty "agents" array of allowlisted ids'),
    ];
  }
  const unique = [...new Set(ids as string[])];
  if (unique.length > MAX_REQUESTED_AGENTS) {
    return [
      configRefusal(
        `adapter config names ${unique.length} agents; at most ${MAX_REQUESTED_AGENTS} may run in one scan`
      ),
    ];
  }

  const timeoutMs = config.timeoutMs ?? ADAPTER_TIMEOUT_DEFAULT_MS;
  if (
    typeof timeoutMs !== 'number' ||
    !Number.isInteger(timeoutMs) ||
    timeoutMs < LIMITS.timeoutMinMs ||
    timeoutMs > LIMITS.timeoutMaxMs
  ) {
    return [
      configRefusal(
        `timeoutMs must be an integer between ${LIMITS.timeoutMinMs} and ${LIMITS.timeoutMaxMs}`
      ),
    ];
  }

  const scratchRoot = config.scratchRoot ?? path.join(tmpdir(), 'arniko-agent-runs');
  if (typeof scratchRoot !== 'string' || scratchRoot.length === 0 || !path.isAbsolute(scratchRoot)) {
    return [configRefusal('scratchRoot must be an absolute path')];
  }

  const network = config.network;
  if (network !== undefined && !SANDBOX_NETWORKS.includes(network as SandboxNetwork)) {
    return [
      configRefusal(
        `network must be ${SANDBOX_NETWORKS.map((value) => `"${value}"`).join(' or ')}; a test that reaches no network is the default and a typo does not widen it`
      ),
    ];
  }

  if (request.targetType !== 'repository') {
    return unique.map((id) =>
      advisory(
        id,
        'skipped',
        `agent "${id}" needs a code workspace; this scan's target is ${request.targetType}, so no process was started`
      )
    );
  }

  let workspace: string;
  try {
    workspace = realpathSync(path.resolve(request.targetId));
  } catch {
    return unique.map((id) =>
      advisory(
        id,
        'skipped',
        `agent "${id}" could not start: ${request.targetId} is not a readable directory`
      )
    );
  }
  let isDirectory = false;
  try {
    isDirectory = statSync(workspace).isDirectory();
  } catch {
    // The target disappeared between the realpath and the stat. It is still a
    // target with no workspace, so the advisory says so rather than failing a
    // scan whose scanners already finished.
    isDirectory = false;
  }
  if (!isDirectory) {
    return unique.map((id) =>
      advisory(
        id,
        'skipped',
        `agent "${id}" could not start: ${request.targetId} is not a directory`
      )
    );
  }

  const advisories: AdapterAdvisory[] = [];
  for (const id of unique) {
    if (!isAgentId(id)) {
      advisories.push(
        refusedAgent(
          id,
          `agent "${id}" is not on the allowlist (${AGENT_IDS.join(', ')}), so no process was started`
        )
      );
      continue;
    }

    const runId = `${request.scanId}-${id}`;
    try {
      const result = await runAgent(
        { agent: id, workspace, prompt: ADAPTER_PROMPT, timeoutMs },
        {
          root: workspace,
          scratchRoot,
          id: runId,
          network: network as SandboxNetwork | undefined,
        }
      );
      advisories.push(fromRun(result, id, runId));
    } catch (error) {
      advisories.push(
        refusedAgent(
          id,
          `${id} was refused before it could run: ${
            error instanceof Error ? error.message : String(error)
          }`
        )
      );
    }
  }

  return advisories;
}
