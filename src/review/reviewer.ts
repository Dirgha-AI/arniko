/**
 * The reviewer seam.
 *
 * A reviewer is given a brief and returns candidates. It is not given a shell, a
 * network client beyond the configured provider transport, or a write handle:
 * the `ReadTool` list below is the whole of its surface, and the provider driver
 * only turns an answer into validated candidates. Everything that decides a
 * state lives in `verify.ts` and `outcome.ts`, because a model proposes and the
 * deterministic layer judges.
 *
 * `none` is a real implementation, not a stub. It reports itself unavailable, and
 * the run writes a deterministic receipt that cannot say "passed" on scanner
 * output alone. That is the phase-1 posture in
 * `mission-control/ARNIKO-VS-OPENQODEX-PARITY.md` §8.3, rule 3.
 *
 * The fetch transport below is deliberately narrow: it opens a socket only when
 * a provider reviewer asks a question, reads its key from the environment, and
 * returns text. It does not decide reachability, quotes or verdicts.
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

export interface FetchProviderTransportOptions {
  /** OpenAI-compatible base URL, for example `https://provider.example/v1`. */
  baseUrl: string;
  /** Optional bearer key. Read from the environment by the CLI; never logged. */
  apiKey?: string | null;
  /** Injectable for tests. Defaults to `globalThis.fetch`. */
  fetchImpl?: typeof fetch;
  /** Per-question timeout when the caller supplies no signal. Defaults to 120s. */
  timeoutMs?: number;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function numberOrNull(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

function chatCompletionsUrl(baseUrl: string): string {
  const value = baseUrl.trim();
  if (!value) {
    throw new ReviewUsageError('a provider reviewer needs ARNIKO_REVIEWER_BASE_URL');
  }
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new ReviewUsageError('ARNIKO_REVIEWER_BASE_URL is not a valid URL');
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new ReviewUsageError('ARNIKO_REVIEWER_BASE_URL must use http or https');
  }
  if (url.username || url.password || url.search || url.hash) {
    throw new ReviewUsageError(
      'ARNIKO_REVIEWER_BASE_URL must not contain credentials, a query string, or a fragment',
    );
  }
  const pathname = url.pathname.replace(/\/+$/, '');
  url.pathname = pathname.endsWith('/chat/completions') ? pathname : `${pathname}/chat/completions`;
  url.search = '';
  url.hash = '';
  return url.toString();
}

function messageContent(message: Record<string, unknown>): string | null {
  const content = message.content;
  if (typeof content === 'string') return content;
  if (!Array.isArray(content)) return null;
  const parts: string[] = [];
  for (const part of content) {
    const record = asRecord(part);
    if (!record || typeof record.text !== 'string') return null;
    parts.push(record.text);
  }
  return parts.join('');
}

/**
 * An OpenAI-compatible chat-completions transport built on `fetch` only.
 *
 * It returns the model's text and usage. It does not parse findings: that is the
 * strict model-answer schema in `providerReviewer`, and the quote check below it.
 */
export function createFetchProviderTransport(options: FetchProviderTransportOptions): ProviderTransport {
  const endpoint = chatCompletionsUrl(options.baseUrl);
  const doFetch = options.fetchImpl ?? globalThis.fetch;
  if (typeof doFetch !== 'function') {
    throw new ReviewUsageError('this runtime has no fetch implementation for a provider reviewer');
  }
  const timeoutMs = options.timeoutMs ?? 120_000;
  const apiKey = options.apiKey?.trim() || null;

  return {
    async complete(request: ProviderRequest): Promise<ProviderResponse> {
      const headers: Record<string, string> = {
        'content-type': 'application/json',
        accept: 'application/json',
      };
      if (apiKey) headers.authorization = `Bearer ${apiKey}`;

      const signal =
        request.signal ??
        (typeof AbortSignal.timeout === 'function' ? AbortSignal.timeout(timeoutMs) : undefined);

      let response: Response;
      try {
        response = await doFetch(endpoint, {
          method: 'POST',
          headers,
          body: JSON.stringify({
            model: request.model,
            messages: [
              { role: 'system', content: request.system },
              { role: 'user', content: request.prompt },
            ],
            temperature: 0,
          }),
          ...(signal ? { signal } : {}),
        });
      } catch (error) {
        throw new ReviewUnavailableError(
          `provider transport failed: ${error instanceof Error ? error.message : String(error)}`,
        );
      }

      if (!response.ok) {
        throw new ReviewUnavailableError(`provider transport failed: HTTP ${response.status}`);
      }

      let payload: unknown;
      try {
        payload = await response.json();
      } catch {
        throw new ReviewUnavailableError('provider transport returned invalid JSON');
      }

      const root = asRecord(payload);
      const choices = Array.isArray(root?.choices) ? root.choices : null;
      const firstChoice = choices?.length ? asRecord(choices[0]) : null;
      const message = firstChoice ? asRecord(firstChoice.message) : null;
      const text = message ? messageContent(message) : null;
      if (!text) {
        throw new ReviewUnavailableError('provider transport returned no assistant message content');
      }

      const usage = root ? asRecord(root.usage) : null;
      return {
        text,
        inputTokens: numberOrNull(usage?.prompt_tokens),
        outputTokens: numberOrNull(usage?.completion_tokens),
      };
    },
  };
}

/**
 * The CLI's environment transport.
 *
 * Returns `null` when no base URL is configured, so `createReviewer` keeps its
 * existing refusal. A present but invalid base URL is a usage error.
 */
export function createFetchProviderTransportFromEnv(
  env: Record<string, string | undefined> = globalThis.process?.env ?? {},
): ProviderTransport | null {
  const baseUrl = env.ARNIKO_REVIEWER_BASE_URL?.trim() || '';
  if (!baseUrl) return null;
  return createFetchProviderTransport({
    baseUrl,
    apiKey: env.ARNIKO_REVIEWER_API_KEY?.trim() || null,
  });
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
    `"${spec}" is not a reviewer this build knows: use none, or provider:<model> with ARNIKO_REVIEWER_BASE_URL set`,
  );
}

/**
 * Build a reviewer from a spec. A provider spec without a transport is a usage
 * error, not a silent fall back to none: a run that asked for a model and got a
 * deterministic receipt would report the wrong thing.
 */
export function createReviewer(spec: string, options: { transport?: ProviderTransport } = {}): Reviewer {
  const parsed = parseReviewerSpec(spec);
  if (parsed.kind === 'none') return noneReviewer();
  if (!options.transport) {
    throw new ReviewUsageError(
      `--reviewer ${spec} needs a provider transport; set ARNIKO_REVIEWER_BASE_URL or use --reviewer none`,
    );
  }
  return providerReviewer({ model: parsed.model, transport: options.transport });
}
