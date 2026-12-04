/**
 * The Codex adapter: the port's one reference implementation.
 *
 * Codex is the reference because its non-interactive mode has a machine stream.
 * `codex exec` takes the task on stdin (`-`), streams progress to stderr, and
 * writes JSON Lines to stdout when `--json` is set. The last `agent_message`
 * item is the agent's answer.
 *
 * The argv is fixed here. `--sandbox read-only` keeps the run from writing to
 * the workspace, `--ephemeral` keeps session rollout files out of the home
 * directory, and `--skip-git-repo-check` lets the port scan a directory that is
 * not a checkout. The prompt is not in the argv, so no prompt text reaches a
 * shell or a parser that reads leading hyphens as flags.
 *
 * Source: OpenAI's "Non-interactive mode" page, read 2026-12-05. The flags are
 * the ones that page documents for `codex exec`.
 */

import { clipReason } from './text.js';
import { LIMITS, type AgentAdapter, type AgentOutput } from './types.js';

/** The flags the reference adapter runs with. The prompt is the child's stdin. */
export const CODEX_ARGS = [
  'exec',
  '--sandbox',
  'read-only',
  '--ephemeral',
  '--skip-git-repo-check',
  '--json',
  '-',
] as const;

interface CodexEvent {
  type: string;
  message?: unknown;
  error?: unknown;
  item?: unknown;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function messageOf(event: CodexEvent): string | null {
  if (isRecord(event.error) && typeof event.error.message === 'string') return event.error.message;
  if (typeof event.message === 'string') return event.message;
  if (isRecord(event.item) && typeof event.item.text === 'string') return event.item.text;
  return null;
}

/**
 * Reads Codex's JSON Lines stream.
 *
 * Every non-blank line must be a JSON object: a line the adapter cannot read is
 * a broken report, not an event it may skip. The stream is `ran` only after
 * `turn.completed`. A `turn.failed` or `error` event is the agent's own failure
 * report and wins even if the process exited 0.
 */
export function parseCodexStream(stdout: string): AgentOutput {
  const lines = stdout.split(/\r?\n/);
  let completed = false;
  let finalMessage: string | null = null;
  let failure: AgentOutput['failure'] = null;
  let seen = 0;

  for (const [index, line] of lines.entries()) {
    if (line.trim().length === 0) continue;
    seen += 1;

    let value: unknown;
    try {
      value = JSON.parse(line) as unknown;
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      throw new Error(`line ${index + 1} is not JSON: ${detail}`);
    }
    if (!isRecord(value) || typeof value.type !== 'string') {
      throw new Error(`line ${index + 1} is JSON but not a Codex event`);
    }

    const event = value as unknown as CodexEvent;
    if (event.type === 'turn.completed') completed = true;

    if (event.type === 'turn.failed' || event.type === 'error') {
      const detail = messageOf(event);
      failure = {
        // The process can exit 0 after a failed turn, so this is not an exit code.
        // `internal` says the run failed for a reason the child did not express.
        kind: 'internal',
        reason: detail
          ? `codex reported ${event.type}: ${clipReason(detail, LIMITS.reasonChars)}`
          : `codex reported ${event.type} with no message`,
      };
    }

    if (event.type === 'item.completed') {
      if (!isRecord(event.item)) throw new Error(`line ${index + 1} has an item.completed event with no item`);
      if (event.item.type === 'agent_message') {
        if (typeof event.item.text !== 'string') {
          throw new Error(`line ${index + 1} has an agent_message item with no text`);
        }
        finalMessage = event.item.text;
      }
    }
  }

  if (seen === 0) throw new Error('the stream carried no events');
  if (failure) return { finalMessage, failure };
  if (!completed) throw new Error('the stream ended without a turn.completed event');
  return { finalMessage, failure: null };
}

export const codexAdapter: AgentAdapter = {
  id: 'codex',
  label: 'Codex',
  state: 'reference',
  binary: 'codex',
  versionArgs: ['--version'],
  args: CODEX_ARGS,
  parse: parseCodexStream,
  note: 'Reference adapter. Non-interactive `codex exec` with a read-only sandbox and a JSON Lines stream.',
};
