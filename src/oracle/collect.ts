/**
 * The HTTP collector and the timing sampler.
 *
 * This is the only module in `src/oracle/` that touches the network. It sends
 * one request through the scope predicate first, records a redacted transcript
 * with a recomputable body digest, and never fabricates a response: a denied
 * request, a transport error and a timeout each produce an outcome with no
 * transcript and an error naming the cause.
 */

import { digestBody } from './evidence.js';
import type {
  CollectedResponse,
  CollectionOutcome,
  CollectionRequest,
  CollectorOptions,
  EvidenceSink,
  HttpCollector,
  TimingResult,
  TimingSample,
  TimingSampler,
} from './observation.js';
import type { ScopeReason, ScopeRequest, ScopeVerdict } from '../scope/types.js';
import type { Transcript } from './types.js';

const DEFAULT_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_BODY_BYTES = 1024 * 1024;

/** Header names whose values are credentials. Matched case-insensitively. */
const SENSITIVE_HEADER = /authorization|cookie|set-cookie|token|api[-_]?key|secret/i;
const REDACTED_VALUE = '[redacted]';

function redactHeaders(headers: Readonly<Record<string, string>>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [name, value] of Object.entries(headers)) {
    out[name] = SENSITIVE_HEADER.test(name) ? REDACTED_VALUE : value;
  }
  return out;
}

/** A tiny in-memory evidence sink. Refs are stable for the life of the sink. */
export class MemoryEvidenceSink implements EvidenceSink {
  private readonly blobs = new Map<string, Uint8Array>();
  private next = 1;

  async put(bytes: Uint8Array): Promise<string> {
    const ref = `memory://evidence/${this.next++}`;
    this.blobs.set(ref, Uint8Array.from(bytes));
    return ref;
  }

  get(ref: string): Uint8Array | undefined {
    const bytes = this.blobs.get(ref);
    return bytes === undefined ? undefined : Uint8Array.from(bytes);
  }

  get size(): number {
    return this.blobs.size;
  }
}

/** A collection outcome that also exposes the parsed response (including `truncated`). */
export interface CollectedOutcome extends CollectionOutcome {
  readonly response?: CollectedResponse;
}

export interface HttpCollectorImpl extends HttpCollector {
  send(request: CollectionRequest, options: CollectorOptions): Promise<CollectedOutcome>;
}

function denyVerdict(reason: ScopeReason, detail: string): ScopeVerdict {
  return { decision: 'deny', reason, detail };
}

function decodeBody(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('utf8');
}

interface ReadBodyResult {
  readonly bytes: Uint8Array;
  readonly truncated: boolean;
}

async function readBody(response: Response, maxBodyBytes: number): Promise<ReadBodyResult> {
  const body = response.body as ReadableStream<Uint8Array> | null | undefined;
  if (body && typeof body.getReader === 'function') {
    const reader = body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    let truncated = false;

    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.length === 0) continue;
      const remaining = maxBodyBytes - total;
      if (value.length > remaining) {
        if (remaining > 0) {
          chunks.push(value.subarray(0, remaining));
          total += remaining;
        }
        truncated = true;
        await reader.cancel().catch(() => undefined);
        break;
      }
      chunks.push(value);
      total += value.length;
      if (total >= maxBodyBytes) {
        const next = await reader.read();
        if (!next.done) {
          if (next.value && next.value.length > 0) truncated = true;
          await reader.cancel().catch(() => undefined);
        }
        break;
      }
    }

    const bytes = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.length;
    }
    return { bytes, truncated };
  }

  const raw = new Uint8Array(await response.arrayBuffer());
  if (raw.length > maxBodyBytes) {
    return { bytes: raw.subarray(0, maxBodyBytes), truncated: true };
  }
  return { bytes: raw, truncated: false };
}

function collectResponseHeaders(response: Response): Record<string, string> {
  const out: Record<string, string> = {};
  const headers = response.headers as unknown as
    | { forEach?: (callback: (value: string, name: string) => void) => void }
    | Record<string, string>
    | undefined;
  if (!headers) return out;
  if (typeof (headers as { forEach?: unknown }).forEach === 'function') {
    (headers as { forEach: (callback: (value: string, name: string) => void) => void }).forEach((value, name) => {
      out[name.toLowerCase()] = value;
    });
    return out;
  }
  for (const [name, value] of Object.entries(headers as Record<string, string>)) {
    out[name.toLowerCase()] = value;
  }
  return out;
}

function errorMessage(error: unknown): string {
  if (error instanceof Error && error.message.length > 0) return error.message;
  return String(error);
}

async function send(request: CollectionRequest, options: CollectorOptions): Promise<CollectedOutcome> {
  let url: URL;
  try {
    url = new URL(request.url);
  } catch {
    const verdict = denyVerdict('insecure-forbidden', `url ${JSON.stringify(request.url)} is not a valid absolute URL`);
    return { request, verdict, error: `invalid url: ${JSON.stringify(request.url)}` };
  }

  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    const verdict = denyVerdict(
      'insecure-forbidden',
      `scheme ${url.protocol} is not allowed; only http and https may be requested`,
    );
    return { request, verdict, error: `unsupported scheme: ${url.protocol}` };
  }

  const insecure = url.protocol === 'http:';
  const scopeRequest: ScopeRequest = {
    method: request.method,
    host: url.hostname.toLowerCase(),
    path: `${url.pathname}${url.search}`,
    port: url.port.length > 0 ? Number(url.port) : insecure ? 80 : 443,
    insecure,
  };

  const verdict = options.inScope(scopeRequest);
  if (verdict.decision === 'deny') {
    return {
      request,
      verdict,
      error: `scope denied: ${verdict.reason}: ${verdict.detail}`,
    };
  }

  const timeoutMs = request.timeoutMs ?? options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxBodyBytes = Math.max(
    0,
    Math.floor(request.maxBodyBytes ?? options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES),
  );
  const fetchImpl = options.fetchImpl ?? fetch;
  const sink = options.sink ?? new MemoryEvidenceSink();

  const controller = new AbortController();
  let timedOut = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeoutPromise = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
      reject(new Error(`timeout after ${timeoutMs}ms`));
    }, timeoutMs);
  });

  const started = performance.now();
  const work = (async () => {
    const response = await fetchImpl(request.url, {
      method: request.method,
      headers: request.headers ? { ...request.headers } : undefined,
      body: request.body,
      redirect: 'manual',
      signal: controller.signal,
    });
    const { bytes, truncated } = await readBody(response, maxBodyBytes);
    return { response, bytes, truncated };
  })();
  // A timed-out fetch may still reject later; it must not become an unhandled rejection.
  work.catch(() => undefined);

  let completed: { response: Response; bytes: Uint8Array; truncated: boolean };
  try {
    completed = await Promise.race([work, timeoutPromise]);
  } catch (error) {
    if (timer !== undefined) clearTimeout(timer);
    const message = timedOut
      ? `timeout after ${timeoutMs}ms`
      : /timeout/i.test(errorMessage(error))
        ? errorMessage(error)
        : `fetch failed: ${errorMessage(error)}`;
    return { request, verdict, error: message };
  }
  if (timer !== undefined) clearTimeout(timer);
  const elapsedMs = Math.max(0, performance.now() - started);

  const { response, bytes, truncated } = completed;
  const responseHeaders = redactHeaders(collectResponseHeaders(response));
  let evidenceRef: string;
  try {
    evidenceRef = await sink.put(bytes);
  } catch (error) {
    return { request, verdict, error: `evidence sink failed: ${errorMessage(error)}` };
  }

  const bodyDigest = digestBody(bytes);
  const transcript: Transcript = {
    request: {
      method: request.method,
      url: request.url,
      headers: redactHeaders(request.headers ?? {}),
      ...(request.body !== undefined ? { bodyDigest: digestBody(request.body) } : {}),
    },
    response: {
      status: response.status,
      headers: responseHeaders,
      bodyDigest,
    },
    evidenceRef,
  };

  const collectedResponse: CollectedResponse = {
    status: response.status,
    headers: responseHeaders,
    bodyText: decodeBody(bytes),
    bodyDigest,
    bodyBytes: bytes.length,
    truncated,
  };

  return {
    request,
    verdict,
    transcript,
    elapsedMs,
    response: collectedResponse,
  };
}

export function createHttpCollector(): HttpCollectorImpl {
  return {
    send,
  };
}

/** The collector passed to a timing sampler, or a fresh one when omitted. */
export function createTimingSampler(collector: HttpCollector = createHttpCollector()): TimingSampler {
  return {
    async sample(
      request: CollectionRequest,
      count: number,
      options: CollectorOptions,
    ): Promise<TimingResult> {
      const samples: TimingSample[] = [];
      const failures: string[] = [];
      const total = Number.isFinite(count) ? Math.max(0, Math.floor(count)) : 0;
      for (let index = 0; index < total; index += 1) {
        const outcome = await collector.send(request, options);
        if (outcome.transcript !== undefined && typeof outcome.elapsedMs === 'number') {
          samples.push({ elapsedMs: outcome.elapsedMs, outcome });
        } else {
          failures.push(outcome.error ?? `sample ${index + 1} did not complete`);
        }
      }
      const elapsed = samples.map((sample) => sample.elapsedMs).sort((a, b) => a - b);
      let medianMs: number | null = null;
      if (elapsed.length > 0) {
        const middle = Math.floor(elapsed.length / 2);
        if (elapsed.length % 2 === 1) {
          medianMs = elapsed[middle] ?? null;
        } else {
          medianMs = ((elapsed[middle - 1] ?? 0) + (elapsed[middle] ?? 0)) / 2;
        }
      }
      return { samples, medianMs, failures };
    },
  };
}
