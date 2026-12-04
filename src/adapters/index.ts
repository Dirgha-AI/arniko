/**
 * The external agent adapter port.
 *
 * `ADAPTERS` is the allowlist, `runAgent` is the runner, and `AgentRequest` is
 * the only shape a caller may pass. Nothing here reads a workflow file; a
 * workflow layer validates a step and hands this module a request.
 */

export { ADAPTERS, getAdapter, isAgentId } from './registry.js';
export { runAgent, AgentRequestError } from './run.js';
export { CODEX_ARGS, parseCodexStream } from './codex.js';
export {
  AGENT_IDS,
  AGENT_RUN_SCHEMA,
  LIMITS,
  type AgentAdapter,
  type AgentId,
  type AgentOutput,
  type AgentPlan,
  type AgentRequest,
  type AgentRunRecord,
  type AgentRunResult,
  type AgentRunnerOptions,
  type AgentStreamRecord,
} from './types.js';
