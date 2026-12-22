/**
 * The reviewer seam, and its two implementations.
 *
 * A reviewer is given a brief and returns candidates. It is not given a shell, a
 * network client or a write handle: the `ReadTool` list below is the whole of its
 * surface, and the provider driver only turns an answer into validated
 * candidates. Everything that decides a state lives in `verify.ts` and
 * `outcome.ts`, because a model proposes and the deterministic layer judges.
 *
 * `none` is a real implementation, not a stub. It reports itself unavailable, and
 * the run writes a deterministic receipt that cannot say "passed" on scanner
 * output alone. That is the phase-1 posture in
 * `mission-control/ARNIKO-VS-OPENQODEX-PARITY.md` §8.3, rule 3.
 *
 * The provider transport is injected. This module opens no socket and reads no
 * API key: a deployment wires its own client, and a test wires a function. The
 * repository's rule is that no model output enters the contract above `present`,
 * so the transport is the only thing this seam trusts, and it trusts it to return
 * text, not a verdict.
 */

import { ModelAnswerSchema, type ModelFinding } from './types.js';
import type { ReviewBrief } from './brief.js';

/** What a reviewer may do. Read-only by construction. */
export type ReviewToolName = 'read' | 'grep' | 'list' | 'graph';

export interface ReviewTool {
  readonly name: ReviewToolName;
  readonly description: string;
}

export const REVIEW_TOOLS: readonly ReviewTool[] = [
  { name: 'read', description: 'read a file from the frozen snapshot, by repo-relative path' },
  { name: 'grep', description: 'search the frozen snapshot for a literal string or a pattern' },
  { name: 'list', description: 'list the paths the change touched and the snapshot holds' },
  { name: 'graph', description: 'ask the code graph for callers, callees and a recorded path' },
];

/** An answer's accounting. Tokens are what the driver reported; null is "not reported". */
export interface Usage {
  inputTokens: number | null;
  outputTokens: number | null;
  elapsedMs: number;
}

export interface Answer {
  /** Candidates the driver proposed. Never a verdict. */
  findings: ModelFinding[];
  summary: string | null;
  /** False when the text was not the document this build asked for. */
  accepted: boolean;
  /** Why an answer was rejected, or null. Required whenever `accepted` is false. */
  reason: string | null;
  usage: Usage;
}

export interface ReviewSession {
  ask(prompt: string, tools?: readonly ReviewTool[]): Promise<Answer>;
  usage(): Usage;
  close(): Promise<void>;
}

export interface Reviewer {
  /** `none`, or `provider:<model>`. */
  readonly id: string;
  readonly isolation: 'process' | 'sandbox' | 'in-process';
  readonly model: string | null;
  readonly available: boolean;
  /** Why it is unavailable, in a sentence. Null for an available reviewer. */
  readonly reason: string | null;
  start(brief: ReviewBrief, signal?: AbortSignal): Promise<ReviewSession>;
}

export class ReviewUsageError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ReviewUsageError';
  }
}

export class ReviewUnavailableError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ReviewUnavailableError';
  }
}

/** The transport a deployed provider driver supplies. No network lives here. */
export interface ProviderRequest {
  model: string;
  system: string;
  prompt: string;
  signal?: AbortSignal;
}

export interface ProviderResponse {
  text: string;
  inputTokens?: number | null;
  outputTokens?: number | null;
}

export interface ProviderTransport {
  complete(request: ProviderRequest): Promise<ProviderResponse>;
}

const SYSTEM_PROMPT = [
  'You review a change for security defects.',
  'Answer only with a JSON document of this shape:',
  '{"findings":[{"title":"...","severity":"critical|high|medium|low|info","file":"path","line":1,"quote":"verbatim source text","message":"...","cwe":"CWE-89"}],"summary":"..."}',
  'Every finding must quote text that exists verbatim in the brief or the file it names.',
  'Do not claim that a defect is reachable or exploitable. Say what you see; the verifier decides the state.',
].join('\n');

/** The JSON document in a model's answer, with a fenced block tolerated. */
export function extractJson(text: string): unknown {
  const trimmed = text.trim();
  const fenced = /```(?:json)?\s*([\s\S]*?)```/i.exec(trimmed);
  const body = fenced?.[1]?.trim() ?? trimmed;
  const start = body.indexOf('{');
  const end = body.lastIndexOf('}');
  if (start === -1 || end === -1 || end <= start) return null;
  try {
    return JSON.parse(body.slice(start, end + 1));
  } catch {
    return null;
  }
}

function emptyUsage(): Usage {
  return { inputTokens: null, outputTokens: null, elapsedMs: 0 };
}

function addUsage(total: Usage, next: Usage): Usage {
  return {
    inputTokens:
      total.inputTokens === null && next.inputTokens === null
        ? null
        : (total.inputTokens ?? 0) + (next.inputTokens ?? 0),
    outputTokens:
      total.outputTokens === null && next.outputTokens === null
        ? null
        : (total.outputTokens ?? 0) + (next.outputTokens ?? 0),
    elapsedMs: total.elapsedMs + next.elapsedMs,
  };
}

/**
 * `--reviewer none`: there is no advisory reviewer.
 *
 * `start` throws rather than returning an empty answer, because an empty answer
 * would be indistinguishable from a reviewer that read the change and found
 * nothing. The run checks `available` first and never calls this.
 */
export function noneReviewer(): Reviewer {
  const reason = 'advisory review unavailable: no reviewer is configured (--reviewer none)';
  return {
    id: 'none',
    isolation: 'in-process',
    model: null,
    available: false,
    reason,
    async start(): Promise<ReviewSession> {
      throw new ReviewUnavailableError(reason);
    },
  };
}

export interface ProviderReviewerOptions {
  model: string;
  transport: ProviderTransport;
}

/**
 * A provider/model reviewer.
 *
 * The session prepends the brief to every question, so a driver cannot silently
 * review a different change than the receipt names. One response is one answer:
 * there is no retry loop, because a retry that eventually produced JSON would be
 * a second, unrecorded question.
 */
export function providerReviewer(options: ProviderReviewerOptions): Reviewer {
  const model = options.model.trim();
  if (model === '') throw new ReviewUsageError('a provider reviewer needs a model name, e.g. provider:gpt-4.1');

  return {
    id: `provider:${model}`,
    isolation: 'in-process',
    model,
    available: true,
    reason: null,
    async start(brief: ReviewBrief, signal?: AbortSignal): Promise<ReviewSession> {
      let usage = emptyUsage();
      let closed = false;
      return {
        async ask(prompt: string, tools: readonly ReviewTool[] = REVIEW_TOOLS): Promise<Answer> {
          if (closed) throw new ReviewUnavailableError('the review session is closed');
          const started = Date.now();
          const toolLine = `Tools available: ${tools.map((tool) => tool.name).join(', ')}.`;
          const response = await options.transport.complete({
            model,
            system: SYSTEM_PROMPT,
            prompt: `${brief.text}\n\n${toolLine}\n\n${prompt}`,
            ...(signal ? { signal } : {}),
          });
          const elapsedMs = Date.now() - started;
          const answerUsage: Usage = {
            inputTokens: response.inputTokens ?? null,
            outputTokens: response.outputTokens ?? null,
            elapsedMs,
          };
          usage = addUsage(usage, answerUsage);

          const parsed = ModelAnswerSchema.safeParse(extractJson(response.text));
          if (!parsed.success) {
            const issue = parsed.error.issues[0];
            return {
              findings: [],
              summary: null,
              accepted: false,
              reason: `the reviewer's answer is not a ${'{'}findings, summary{'}'} document: ${
                issue?.path.join('.') ?? '(root)'
              } ${issue?.message ?? 'does not validate'}`,
              usage: answerUsage,
            };
          }

          return {
            findings: parsed.data.findings,
            summary: parsed.data.summary ?? null,
            accepted: true,
            reason: null,
            usage: answerUsage,
          };
        },
        usage(): Usage {
          return usage;
        },
        async close(): Promise<void> {
          closed = true;
        },
      };
    },
  };
}

export type ReviewerSpec = { kind: 'none' } | { kind: 'provider'; model: string };

/** The reviewer a command-line `--reviewer <spec>` names. */
export function parseReviewerSpec(spec: string): ReviewerSpec {
  const value = spec.trim();
  if (value === '' || value === 'none') return { kind: 'none' };
  const match = /^(?:provider|model):(.+)$/.exec(value);
  if (match?.[1]) return { kind: 'provider', model: match[1].trim() };
  throw new ReviewUsageError(
    `"${spec}" is not a reviewer this build knows: use none, or provider:<model> (this build ships the none driver and the provider seam)`,
  );
}

/**
 * Build a reviewer from a spec. A provider spec without a transport is a usage
 * error, not a silent fall back to none: a run that asked for a model and got a
 * deterministic receipt would report the wrong thing. The CLI builds the
 * transport from ARNIKO_REVIEW_BASE_URL; a library caller passes its own.
 */
export function createReviewer(spec: string, options: { transport?: ProviderTransport } = {}): Reviewer {
  const parsed = parseReviewerSpec(spec);
  if (parsed.kind === 'none') return noneReviewer();
  if (!options.transport) {
    throw new ReviewUsageError(
      `--reviewer ${spec} needs a provider transport; the CLI builds one from ARNIKO_REVIEW_BASE_URL, or use --reviewer none`,
    );
  }
  return providerReviewer({ model: parsed.model, transport: options.transport });
}
