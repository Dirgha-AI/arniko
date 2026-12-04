/**
 * The closed allowlist of agent CLIs.
 *
 * A request names an id from this table and nothing else. The executable, the
 * version probe, the argv and the output reader all live here, so a workflow
 * file cannot choose a binary or an argument. Adding an adapter means adding a
 * row here with a verified invocation, a parser for its own output and tests
 * against a fake binary.
 *
 * `claude-code` and `grok-build` are planned. They have no binary, no argv and
 * no parser in this table, because a flag guessed from a blog post is not a
 * verified invocation. A request for a planned adapter is `skipped` with a
 * reason naming the gap rather than run against a template nobody checked.
 */

import { codexAdapter } from './codex.js';
import type { AgentAdapter, AgentId } from './types.js';

/** Every adapter the port knows, implemented or planned. */
export const ADAPTERS: readonly AgentAdapter[] = Object.freeze([
  codexAdapter,
  {
    id: 'claude-code',
    label: 'Claude Code',
    state: 'planned',
    binary: null,
    versionArgs: null,
    args: null,
    note: 'Headless `claude -p` is the candidate. Its argv is verified when the adapter is implemented.',
  },
  {
    id: 'grok-build',
    label: 'Grok Build',
    state: 'planned',
    binary: null,
    versionArgs: null,
    args: null,
    note: 'The candidate CLI and its non-interactive flags are verified when the adapter is implemented.',
  },
] satisfies AgentAdapter[]);

const BY_ID = new Map<AgentId, AgentAdapter>(ADAPTERS.map((adapter) => [adapter.id, adapter]));

/** The adapter for an id, or undefined when the id is not on the allowlist. */
export function getAdapter(id: string): AgentAdapter | undefined {
  return BY_ID.get(id as AgentId);
}

/** True when the string is one of the allowlisted ids. */
export function isAgentId(value: unknown): value is AgentId {
  return typeof value === 'string' && BY_ID.has(value as AgentId);
}
