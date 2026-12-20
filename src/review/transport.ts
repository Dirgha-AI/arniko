/**
 * The HTTP transport a provider reviewer is driven through.
 *
 * `reviewer.ts` opens no socket and reads no key: it turns a brief into a
 * request and an answer into validated candidates. This file is the one place a
 * review talks to a model endpoint, and it is injected into the reviewer rather
 * than imported by it, so a test can drive the whole seam with a fake `fetch`.
 *
 * The wire format is the OpenAI-compatible chat-completions document. Only
 * three things leave here: the model's text, its token counts when it reports
 * them, and an error that names a status and a bounded reason. The API key is a
 * request header; it is never part of a message, and every reason is scrubbed
 * of it before it becomes an error.
 */

import {
  ReviewUsageError,
  type ProviderRequest,
  type ProviderResponse,
  type ProviderTransport,
} from './reviewer.js';

/** One completion may take this long by default. */
export const DEFAULT_TIMEOUT_MS = 120_000;
/** A model answer is a JSON document; a megabyte is generous and still bounded. */
export const DEFAULT_MAX_RESPONSE_BYTES = 1_048_576;
/** A reason is a sentence. The full provider body never travels into an error. */
const MAX_REASON_LENGTH = 240;

/** Every refusal this transport makes, so a caller can name it. */
export class ProviderTransportError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ProviderTransportError';
  }
}

/** The endpoint did not answer inside the wall clock. */
export class ProviderTimeoutError extends ProviderTransportError {
  readonly timeoutMs: number;

  constructor(timeoutMs: number) {
    super(`the review provider did not answer within ${timeoutMs} ms`);
    this.name = 'ProviderTimeoutError';
    this.timeoutMs = timeoutMs;
  }
}

/** The caller's own signal ended the request; this is not a provider failure. */
export class ProviderAbortError extends ProviderTransportError {
  constructor() {
    super('the review request was cancelled');
    this.name = 'ProviderAbortError';
  }
}

/** A non-2xx status, kept as a field, with a bounded reason beside it. */
export class ProviderHttpError extends ProviderTransportError {
  readonly status: number;

  constructor(status: number, reason: string) {
    super(`the review provider answered HTTP ${status}: ${reason}`);
    this.name = 'ProviderHttpError';
    this.status = status;
  }
}

/** A 2xx answer this transport cannot read, or one over the size cap. */
export class ProviderResponseError extends ProviderTransportError {
  constructor(message: string) {
    super(message);
    this.name = 'ProviderResponseError';
  }
}

export interface ChatCompletionsTransportOptions {
  /** The API root, e.g. `https://api.openai.com/v1`. A trailing slash is tolerated. */
  baseUrl: string;
  /** Sent as `Authorization: Bearer <key>`. Optional: a local endpoint may want none. */
  apiKey?: string;
  /** Injected by a test; the global `fetch` in the CLI. */
  fetch?: typeof globalThis.fetch;
  /** Wall clock for one request and its body. */
  timeoutMs?: number;
  /** The most body bytes one answer may carry. */
  maxResponseBytes?: number;
}

function positive(value: number, name: string): number {
  if (!Number.isFinite(value) || value <= 0) {
    throw new ReviewUsageError(`${name} must be a positive number; got ${value}`);
  }
  return value;
}

function reasonOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/**
 * A bounded, single-line reason with the key removed.
 *
 * Applied to every text a provider wrote before it can reach an error, so a
 * body that echoes the credential cannot put it in a log or a receipt.
 */
function redact(value: string, secret: string): string {
  const withoutSecret = secret === '' ? value : value.split(secret).join('[REDACTED]');
  return withoutSecret.replace(/\s+/g, ' ').trim().slice(0, MAX_REASON_LENGTH);
}

/**
 * The sentence a provider gave for refusing, or the body as the bounded reason.
 *
 * A JSON error document is read for `error.message` (OpenAI's shape) or
 * `message`; anything else is the body itself. The caller truncates either, so
 * the full body never travels into an error.
 */
function providerReason(body: string): string {
  if (body.trim() === '') return 'no reason given';
  try {
    const parsed = JSON.parse(body) as { error?: unknown; message?: unknown } | null;
    const error = parsed?.error;
    const message =
      typeof error === 'string'
        ? error
        : typeof error === 'object' && error !== null && typeof (error as { message?: unknown }).message === 'string'
          ? (error as { message: string }).message
          : typeof parsed?.message === 'string'
            ? parsed.message
            : null;
    if (message !== null && message.trim() !== '') return message;
  } catch {
    // Not JSON: the body is the reason, and the caller bounds it.
  }
  return body;
}

/**
 * Reads a body as text, refusing past the cap.
 *
 * The cap is enforced while the stream is read, not after: a response that
 * would exhaust memory is cancelled at the limit instead of being materialised
 * and then judged too large. A response without a stream (a test double, or an
 * empty body) is read whole and measured, which is all it can be.
 */
async function readCapped(response: Response, limit: number): Promise<string> {
  const declared = response.headers.get('content-length');
  if (declared !== null && Number(declared) > limit) {
    throw new ProviderResponseError(
      `the review provider's answer declares ${declared} bytes, over the cap of ${limit}`,
    );
  }
  if (!response.body) {
    const text = await response.text();
    if (Buffer.byteLength(text, 'utf8') > limit) {
      throw new ProviderResponseError(`the review provider's answer is over the cap of ${limit} bytes and was refused`);
    }
    return text;
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > limit) {
      await reader.cancel().catch(() => undefined);
      throw new ProviderResponseError(`the review provider's answer is over the cap of ${limit} bytes and was refused`);
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString('utf8');
}

interface ChatCompletion {
  choices?: Array<{ message?: { content?: unknown } }>;
  usage?: { prompt_tokens?: unknown; completion_tokens?: unknown };
}

/**
 * The one document this transport accepts: `choices[0].message.content` is a
 * non-empty string. A 200 with no content is a refusal, not an empty answer,
 * because an empty answer is indistinguishable from a model that found nothing.
 */
function parseAnswer(body: string): ProviderResponse {
  let parsed: ChatCompletion;
  try {
    parsed = JSON.parse(body) as ChatCompletion;
  } catch {
    throw new ProviderResponseError('the review provider answered with a body that is not JSON');
  }
  if (parsed === null || typeof parsed !== 'object') {
    throw new ProviderResponseError('the review provider answered with a body that is not an object');
  }
  const content = parsed.choices?.[0]?.message?.content;
  if (typeof content !== 'string' || content.trim() === '') {
    throw new ProviderResponseError('the review provider answered without choices[0].message.content');
  }
  const prompt = parsed.usage?.prompt_tokens;
  const completion = parsed.usage?.completion_tokens;
  return {
    text: content,
    inputTokens: typeof prompt === 'number' ? prompt : null,
    outputTokens: typeof completion === 'number' ? completion : null,
  };
}

/**
 * An OpenAI-compatible chat-completions transport.
 *
 * `temperature: 0` because a review is a reading of a change, not a piece of
 * writing: the same brief should produce the same claim. The caller's signal
 * and a wall clock are combined, and the wall clock wins the report when both
 * have fired, because a hang is the fact worth naming.
 */
export function chatCompletionsTransport(options: ChatCompletionsTransportOptions): ProviderTransport {
  const baseUrl = options.baseUrl.trim().replace(/\/+$/, '');
  if (baseUrl === '') {
    throw new ReviewUsageError(
      'a provider transport needs a base URL, e.g. ARNIKO_REVIEW_BASE_URL=https://api.openai.com/v1',
    );
  }
  const apiKey = options.apiKey?.trim() ?? '';
  const send = options.fetch ?? globalThis.fetch;
  const timeoutMs = positive(options.timeoutMs ?? DEFAULT_TIMEOUT_MS, 'the review provider timeout');
  const maxResponseBytes = positive(options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES, 'the review response cap');
  const url = `${baseUrl}/chat/completions`;
  const headers: Record<string, string> = { 'content-type': 'application/json', accept: 'application/json' };
  if (apiKey !== '') headers.authorization = `Bearer ${apiKey}`;

  return {
    async complete(request: ProviderRequest): Promise<ProviderResponse> {
      const timeout = AbortSignal.timeout(timeoutMs);
      const signal = request.signal ? AbortSignal.any([request.signal, timeout]) : timeout;
      let response: Response;
      let body: string;
      try {
        response = await send(url, {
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
          signal,
        });
        body = await readCapped(response, maxResponseBytes);
      } catch (error) {
        if (timeout.aborted) throw new ProviderTimeoutError(timeoutMs);
        if (request.signal?.aborted) throw new ProviderAbortError();
        if (error instanceof ProviderTransportError) throw error;
        throw new ProviderTransportError(`the review provider could not be reached: ${redact(reasonOf(error), apiKey)}`);
      }
      if (!response.ok) {
        throw new ProviderHttpError(response.status, redact(providerReason(body), apiKey));
      }
      return parseAnswer(body);
    },
  };
}
