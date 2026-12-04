/**
 * The external agent adapter port.
 *
 * `ADAPTERS` is the allowlist, `runAgent` is the runner, and `AgentRequest` is
 * the only shape a caller may pass. Nothing here reads a workflow file; a
 * workflow layer validates a step and hands this module a request.
 */

export { ADAPTERS, getAdapter, isAgentId } from './registry.js';
export { runAgent, AgentRequestError } from './run.js';
export {
  WORKSPACE_MOUNT,
  bubblewrapArgs,
  bubblewrapSandbox,
  disposeWorkspace,
  isSandboxSetupError,
  prepareWorkspace,
  probeSandboxSync,
  sandboxEnv,
} from './sandbox.js';
export {
  ADAPTER_PROMPT,
  ADAPTER_TIMEOUT_DEFAULT_MS,
  ADVISORY_SCHEMA,
  MAX_REQUESTED_AGENTS,
  collectAdapterAdvisories,
  type AdapterAdvisory,
  type AdapterProvenance,
  type AdapterScanRequest,
  type AdapterWiringConfig,
} from './wiring.js';
export { CODEX_ARGS, parseCodexStream } from './codex.js';
export {
  AGENT_IDS,
  AGENT_RUN_SCHEMA,
  LIMITS,
  SANDBOX_NETWORKS,
  type AgentAdapter,
  type AgentFailureKind,
  type AgentId,
  type AgentOutput,
  type AgentPlan,
  type AgentRequest,
  type AgentRunRecord,
  type AgentRunResult,
  type AgentRunnerOptions,
  type AgentSandbox,
  type AgentStreamRecord,
  type SandboxExecution,
  type SandboxFacts,
  type SandboxNetwork,
  type ProcessShape,
  type SandboxAvailability,
} from './types.js';
