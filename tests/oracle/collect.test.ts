/**
 * The HTTP collector and timing sampler: scope before send, no fabricated
 * responses, redacted transcripts, bounded bodies and an honest median.
 *
 * Every request goes to 127.0.0.1 and every fetch is injected; no socket is
 * opened by this file.
 */

import { describe, expect, it, vi } from 'vitest';
import {
  MemoryEvidenceSink,
  createHttpCollector,
  createTimingSampler,
} from '../../src/oracle/collect.js';
import { digestBody } from '../../src/oracle/evidence.js';
import type {
  CollectionOutcome,
  CollectionRequest,
  CollectorOptions,
  EvidenceSink,
  HttpCollector,
} from '../../src/oracle/observation.js';
import type { ScopeRequest, ScopeVerdict } from '../../src/scope/types.js';

const ALLOW: ScopeVerdict = { decision: 'allow', mandateDigest: `sha256:${'a'.repeat(64)}` };
const DENY: ScopeVerdict = {
  decision: 'deny',
  reason: 'host-not-listed',
  detail: '127.0.0.1 is not in the mandate',
};

const URL = 'https://127.0.0.1/api/items?page=2';

function request(overrides: Partial<CollectionRequest> = {}): CollectionRequest {
  return {
    probeId: 'probe-1',
    method: 'GET',
    url: URL,
    ...overrides,
  };
}

function options(overrides: Partial<CollectorOptions> = {}): CollectorOptions {
  return {
    inScope: () => ALLOW,
    ...overrides,
  };
}

function fakeFetch(
  handler: (input: string | URL | Request, init?: RequestInit) => Promise<Response>,
): typeof fetch & ReturnType<typeof vi.fn> {
  return vi.fn(handler) as unknown as typeof fetch & ReturnType<typeof vi.fn>;
}

describe('http collector', () => {
  it('sends an allowed request and records a transcript with digest, evidence and elapsed time', async () => {
    const fetchImpl = fakeFetch(async () => new Response('hello', { status: 200, headers: { 'Content-Type': 'text/plain' } }));
    const scopeRequest = vi.fn<(request: ScopeRequest) => ScopeVerdict>(() => ALLOW);
    const sink = new MemoryEvidenceSink();

    const outcome = await createHttpCollector().send(request(), options({ inScope: scopeRequest, fetchImpl, sink }));

    expect(scopeRequest).toHaveBeenCalledWith({
      method: 'GET',
      host: '127.0.0.1',
      path: '/api/items?page=2',
      port: 443,
      insecure: false,
    });
    expect(outcome.verdict).toEqual(ALLOW);
    expect(outcome.error).toBeUndefined();
    expect(outcome.transcript).toBeDefined();
    const transcript = outcome.transcript;
    if (!transcript) return;
    expect(transcript.request.method).toBe('GET');
    expect(transcript.request.url).toBe(URL);
    expect(transcript.response.status).toBe(200);
    expect(transcript.response.headers['content-type']).toBe('text/plain');
    expect(transcript.response.bodyDigest).toBe(digestBody('hello'));
    expect(transcript.response.bodyDigest).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(transcript.evidenceRef).toBe('memory://evidence/1');
    expect(Buffer.from(sink.get(transcript.evidenceRef) ?? new Uint8Array()).toString('utf8')).toBe('hello');
    expect(typeof outcome.elapsedMs).toBe('number');
    expect(outcome.elapsedMs ?? -1).toBeGreaterThanOrEqual(0);
    expect(outcome.response?.bodyText).toBe('hello');
    expect(outcome.response?.bodyBytes).toBe(5);
    expect(outcome.response?.truncated).toBe(false);
  });

  it('uses the injected sink for evidence bytes', async () => {
    const put = vi.fn(async (_bytes: Uint8Array) => 'evidence:custom/7');
    const sink: EvidenceSink = { put };
    const fetchImpl = fakeFetch(async () => new Response('stored', { status: 201 }));
    const outcome = await createHttpCollector().send(request(), options({ fetchImpl, sink }));

    expect(outcome.transcript?.evidenceRef).toBe('evidence:custom/7');
    expect(put).toHaveBeenCalledTimes(1);
    expect(Buffer.from(put.mock.calls[0]?.[0] ?? new Uint8Array()).toString('utf8')).toBe('stored');
  });

  it('defaults the port and insecure flag from the scheme', async () => {
    const fetchImpl = fakeFetch(async () => new Response('ok', { status: 200 }));
    const scopeRequest = vi.fn<(request: ScopeRequest) => ScopeVerdict>(() => ALLOW);
    await createHttpCollector().send(
      request({ url: 'http://127.0.0.1/plain' }),
      options({ inScope: scopeRequest, fetchImpl }),
    );
    expect(scopeRequest).toHaveBeenCalledWith({
      method: 'GET',
      host: '127.0.0.1',
      path: '/plain',
      port: 80,
      insecure: true,
    });
  });

  it('denies without calling fetch, and returns no transcript and no elapsed time', async () => {
    const fetchImpl = fakeFetch(async () => new Response('should not happen'));
    const scopeRequest = vi.fn(() => DENY);
    const outcome = await createHttpCollector().send(
      request(),
      options({ inScope: scopeRequest, fetchImpl }),
    );

    expect(scopeRequest).toHaveBeenCalledTimes(1);
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(outcome.verdict).toEqual(DENY);
    expect(outcome.transcript).toBeUndefined();
    expect(outcome.elapsedMs).toBeUndefined();
    expect(outcome.error).toContain('host-not-listed');
  });

  it('reports a timeout with an error, no transcript and no elapsed time', async () => {
    const fetchImpl = fakeFetch(
      (_input, init) =>
        new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => reject(new Error('aborted')));
        }),
    );
    const outcome = await createHttpCollector().send(
      request({ timeoutMs: 20 }),
      options({ fetchImpl }),
    );

    expect(outcome.transcript).toBeUndefined();
    expect(outcome.elapsedMs).toBeUndefined();
    expect(outcome.error).toBeDefined();
    expect(outcome.error?.toLowerCase()).toContain('timeout');
  });

  it('reports a fetch failure with the cause and no fabricated response', async () => {
    const fetchImpl = fakeFetch(async () => {
      throw new Error('ECONNREFUSED');
    });
    const outcome = await createHttpCollector().send(request(), options({ fetchImpl }));

    expect(outcome.transcript).toBeUndefined();
    expect(outcome.elapsedMs).toBeUndefined();
    expect(outcome.error).toContain('ECONNREFUSED');
    expect(outcome.response).toBeUndefined();
  });

  it('truncates a body at maxBodyBytes and says so', async () => {
    const fetchImpl = fakeFetch(async () => new Response('abcdefghij', { status: 200 }));
    const sink = new MemoryEvidenceSink();
    const outcome = await createHttpCollector().send(
      request({ maxBodyBytes: 4 }),
      options({ fetchImpl, sink }),
    );

    expect(outcome.response?.truncated).toBe(true);
    expect(outcome.response?.bodyText).toBe('abcd');
    expect(outcome.response?.bodyBytes).toBe(4);
    expect(outcome.transcript?.response.bodyDigest).toBe(digestBody('abcd'));
    const ref = outcome.transcript?.evidenceRef ?? '';
    expect(Buffer.from(sink.get(ref) ?? new Uint8Array()).toString('utf8')).toBe('abcd');
  });

  it('does not mark a body of exactly maxBodyBytes as truncated', async () => {
    const fetchImpl = fakeFetch(async () => new Response('abcd', { status: 200 }));
    const outcome = await createHttpCollector().send(
      request({ maxBodyBytes: 4 }),
      options({ fetchImpl }),
    );

    expect(outcome.response?.truncated).toBe(false);
    expect(outcome.response?.bodyText).toBe('abcd');
    expect(outcome.response?.bodyBytes).toBe(4);
  });

  it('redacts Authorization, Cookie and other credential header values in the transcript', async () => {
    const fetchImpl = fakeFetch(async () =>
      new Response('ok', {
        status: 200,
        headers: {
          'Set-Cookie': 'session=secret-session',
          'X-Secret': 'top-secret',
          'X-Trace': 'kept',
        },
      }),
    );
    const outcome = await createHttpCollector().send(
      request({
        headers: {
          Authorization: 'Bearer super-secret',
          Cookie: 'sid=abc123',
          'X-Api-Key': 'key-123',
          'X-Api_Key': 'key-456',
          Accept: 'application/json',
        },
      }),
      options({ fetchImpl }),
    );

    const sent = fetchImpl.mock.calls[0]?.[1] as RequestInit | undefined;
    expect((sent?.headers as Record<string, string>)?.Authorization).toBe('Bearer super-secret');

    const transcript = outcome.transcript;
    expect(transcript).toBeDefined();
    if (!transcript) return;
    expect(transcript.request.headers.authorization ?? transcript.request.headers.Authorization).toBe('[redacted]');
    expect(transcript.request.headers.Cookie).toBe('[redacted]');
    expect(transcript.request.headers['X-Api-Key']).toBe('[redacted]');
    expect(transcript.request.headers['X-Api_Key']).toBe('[redacted]');
    expect(transcript.request.headers.Accept).toBe('application/json');
    expect(transcript.response.headers['set-cookie']).toBe('[redacted]');
    expect(transcript.response.headers['x-secret']).toBe('[redacted]');
    expect(transcript.response.headers['x-trace']).toBe('kept');
    expect(JSON.stringify(transcript)).not.toContain('super-secret');
    expect(JSON.stringify(transcript)).not.toContain('sid=abc123');
    expect(JSON.stringify(transcript)).not.toContain('secret-session');
  });

  it("always passes redirect: 'manual' so a redirect is a response, never followed", async () => {
    const fetchImpl = fakeFetch(async () =>
      new Response('', { status: 302, headers: { Location: 'https://127.0.0.1/other' } }),
    );
    const outcome = await createHttpCollector().send(request(), options({ fetchImpl }));

    expect(fetchImpl).toHaveBeenCalledTimes(1);
    const sent = fetchImpl.mock.calls[0]?.[1] as RequestInit | undefined;
    expect(sent?.redirect).toBe('manual');
    expect(outcome.transcript?.response.status).toBe(302);
    expect(outcome.transcript?.response.headers.location).toBe('https://127.0.0.1/other');
  });

  it('refuses a non-http(s) scheme without calling scope or fetch', async () => {
    const fetchImpl = fakeFetch(async () => new Response('should not happen'));
    const scopeRequest = vi.fn(() => ALLOW);
    const outcome = await createHttpCollector().send(
      request({ url: 'ftp://127.0.0.1/file' }),
      options({ inScope: scopeRequest, fetchImpl }),
    );

    expect(scopeRequest).not.toHaveBeenCalled();
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(outcome.transcript).toBeUndefined();
    expect(outcome.elapsedMs).toBeUndefined();
    expect(outcome.error).toBeDefined();
    expect(outcome.verdict.decision).toBe('deny');
  });

  it('refuses a malformed URL without calling scope or fetch', async () => {
    const fetchImpl = fakeFetch(async () => new Response('should not happen'));
    const scopeRequest = vi.fn(() => ALLOW);
    const outcome = await createHttpCollector().send(
      request({ url: 'not a url' }),
      options({ inScope: scopeRequest, fetchImpl }),
    );

    expect(scopeRequest).not.toHaveBeenCalled();
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(outcome.transcript).toBeUndefined();
    expect(outcome.error).toBeDefined();
  });
});

describe('timing sampler', () => {
  it('samples sequentially, computes the median of 3 completed samples and lists failures', async () => {
    const base = request();
    const transcript = (elapsedMs: number): CollectionOutcome => ({
      request: base,
      verdict: ALLOW,
      transcript: {
        request: { method: 'GET', url: URL, headers: {} },
        response: { status: 200, headers: {}, bodyDigest: digestBody('ok') },
        evidenceRef: `evidence:${elapsedMs}`,
      },
      elapsedMs,
    });
    const outcomes: CollectionOutcome[] = [
      transcript(10),
      transcript(30),
      { request: base, verdict: DENY, error: 'scope denied: host-not-listed: nope' },
      transcript(20),
    ];
    let calls = 0;
    const collector: HttpCollector = {
      async send() {
        const next = outcomes[calls];
        calls += 1;
        if (!next) throw new Error('unexpected call');
        return next;
      },
    };

    const result = await createTimingSampler(collector).sample(base, 4, options());

    expect(calls).toBe(4);
    expect(result.samples.map((sample) => sample.elapsedMs)).toEqual([10, 30, 20]);
    expect(result.medianMs).toBe(20);
    expect(result.failures).toHaveLength(1);
    expect(result.failures[0]).toContain('host-not-listed');
  });

  it('returns null median when no sample completes', async () => {
    const base = request();
    const collector: HttpCollector = {
      async send() {
        return { request: base, verdict: DENY, error: 'scope denied: host-not-listed: nope' };
      },
    };
    const result = await createTimingSampler(collector).sample(base, 3, options());
    expect(result.samples).toEqual([]);
    expect(result.medianMs).toBeNull();
    expect(result.failures).toHaveLength(3);
  });

  it('uses the injected fetch through the default collector and omits failed samples', async () => {
    let call = 0;
    const fetchImpl = fakeFetch(async () => {
      call += 1;
      if (call === 2) throw new Error('boom');
      return new Response('ok', { status: 200 });
    });

    const result = await createTimingSampler().sample(request(), 3, options({ fetchImpl }));

    expect(call).toBe(3);
    expect(result.samples).toHaveLength(2);
    expect(result.failures).toHaveLength(1);
    expect(result.failures[0]).toContain('boom');
    expect(result.medianMs).not.toBeNull();
    expect(result.medianMs ?? -1).toBeGreaterThanOrEqual(0);
  });
});
