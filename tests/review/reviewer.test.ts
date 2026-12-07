/**
 * The reviewer seam: none is unavailable, provider is a validated answer.
 *
 * The provider transport is a function here. No network, no key, no retry: what
 * is asserted is that prose, unknown keys and malformed JSON are rejected with a
 * reason instead of becoming findings.
 */

import { describe, expect, it } from 'vitest';
import {
  ReviewUnavailableError,
  ReviewUsageError,
  createFetchProviderTransport,
  createFetchProviderTransportFromEnv,
  createReviewer,
  extractJson,
  noneReviewer,
  parseReviewerSpec,
  providerReviewer,
} from '../../src/review/reviewer.js';
import { buildBrief } from '../../src/review/brief.js';
import type { ReviewBrief } from '../../src/review/brief.js';
import type { ReviewUnit } from '../../src/review/types.js';

const unit: ReviewUnit = {
  path: 'src/app.ts',
  language: 'ts',
  syntax: 'parsed',
  lines: 3,
  addedLines: [3],
  removedLines: 0,
  symbols: ['function find'],
  candidates: 0,
};

const brief: ReviewBrief = buildBrief({
  change: { base: 'a', head: 'b', dirty: false, files: 1, added: 1, removed: 0, modified: 0 },
  unit,
  candidates: [],
  conventions: ['cite a line'],
});

describe('noneReviewer', () => {
  it('is explicitly unavailable and refuses to start', async () => {
    const reviewer = noneReviewer();
    expect(reviewer.available).toBe(false);
    expect(reviewer.reason).toContain('advisory review unavailable');
    await expect(reviewer.start(brief)).rejects.toBeInstanceOf(ReviewUnavailableError);
  });
});

describe('providerReviewer', () => {
  it('accepts a valid answer and counts what the transport reported', async () => {
    const reviewer = providerReviewer({
      model: 'test-model',
      transport: {
        async complete() {
          return {
            text: JSON.stringify({
              findings: [
                {
                  title: 'SQL built by concatenation',
                  severity: 'high',
                  file: 'src/app.ts',
                  line: 3,
                  quote: '  return db.query(userInput);',
                  cwe: 'CWE-89',
                },
              ],
              summary: 'one',
            }),
            inputTokens: 10,
            outputTokens: 4,
          };
        },
      },
    });
    expect(reviewer.id).toBe('provider:test-model');
    const session = await reviewer.start(brief);
    const answer = await session.ask('review');
    expect(answer.accepted).toBe(true);
    expect(answer.findings).toHaveLength(1);
    expect(answer.findings[0]?.cwe).toBe('CWE-89');
    expect(answer.usage.inputTokens).toBe(10);
    await session.close();
  });

  it('tolerates a fenced JSON block', () => {
    expect(extractJson('```json\n{"findings":[],"summary":"x"}\n```')).toEqual({ findings: [], summary: 'x' });
  });

  it('rejects prose with a reason and no findings', async () => {
    const reviewer = providerReviewer({
      model: 'test-model',
      transport: { async complete() { return { text: 'I found a problem.' }; } },
    });
    const session = await reviewer.start(brief);
    const answer = await session.ask('review');
    expect(answer.accepted).toBe(false);
    expect(answer.findings).toEqual([]);
    expect(answer.reason).toContain('not a');
  });

  it('rejects an answer with an unknown key rather than dropping it', async () => {
    const reviewer = providerReviewer({
      model: 'test-model',
      transport: {
        async complete() {
          return { text: JSON.stringify({ findings: [{ title: 'x', severity: 'high', file: 'a.ts', line: 1, quote: 'x', severty: 'high' }] }) };
        },
      },
    });
    const session = await reviewer.start(brief);
    const answer = await session.ask('review');
    expect(answer.accepted).toBe(false);
    expect(answer.reason).toContain('severty');
  });
});

describe('createFetchProviderTransport', () => {
  function jsonResponse(body: unknown, status = 200): Response {
    return new Response(JSON.stringify(body), {
      status,
      headers: { 'content-type': 'application/json' },
    });
  }

  it('posts a chat-completions request and returns content plus usage', async () => {
    let seenUrl = '';
    let seenInit: RequestInit | undefined;
    const transport = createFetchProviderTransport({
      baseUrl: 'https://provider.invalid/v1/',
      apiKey: 'test-key',
      fetchImpl: async (input: RequestInfo | URL, init?: RequestInit) => {
        seenUrl = String(input);
        seenInit = init;
        return jsonResponse({
          choices: [{ message: { content: '{"findings":[],"summary":"ok"}' } }],
          usage: { prompt_tokens: 12, completion_tokens: 3 },
        });
      },
    });

    const response = await transport.complete({ model: 'test-model', system: 'system', prompt: 'review' });

    expect(seenUrl).toBe('https://provider.invalid/v1/chat/completions');
    expect(seenInit?.method).toBe('POST');
    expect((seenInit?.headers as Record<string, string>).authorization).toBe('Bearer test-key');
    const body = JSON.parse(String(seenInit?.body)) as {
      model: string;
      temperature: number;
      messages: Array<{ role: string; content: string }>;
    };
    expect(body.model).toBe('test-model');
    expect(body.temperature).toBe(0);
    expect(body.messages).toEqual([
      { role: 'system', content: 'system' },
      { role: 'user', content: 'review' },
    ]);
    expect(response.text).toContain('"findings"');
    expect(response.inputTokens).toBe(12);
    expect(response.outputTokens).toBe(3);
  });

  it('reports HTTP failure without leaking the response body', async () => {
    const transport = createFetchProviderTransport({
      baseUrl: 'https://provider.invalid/v1',
      fetchImpl: async () => new Response('secret-body', { status: 503 }),
    });
    let message = '';
    try {
      await transport.complete({ model: 'test-model', system: 's', prompt: 'p' });
    } catch (error) {
      message = error instanceof Error ? error.message : String(error);
    }
    expect(message).toContain('HTTP 503');
    expect(message).not.toContain('secret-body');
  });

  it('rejects a completion with no assistant content', async () => {
    const transport = createFetchProviderTransport({
      baseUrl: 'https://provider.invalid/v1',
      fetchImpl: async () => jsonResponse({ choices: [{ message: { content: 42 } }] }),
    });
    await expect(
      transport.complete({ model: 'test-model', system: 's', prompt: 'p' }),
    ).rejects.toBeInstanceOf(ReviewUnavailableError);
  });

  it('builds a transport from the environment and refuses an invalid base URL', () => {
    expect(createFetchProviderTransportFromEnv({})).toBeNull();
    expect(
      createFetchProviderTransportFromEnv({ ARNIKO_REVIEWER_BASE_URL: 'https://provider.invalid/v1' }),
    ).not.toBeNull();
    expect(() => createFetchProviderTransport({ baseUrl: 'not a url' })).toThrow(ReviewUsageError);
    expect(() =>
      createFetchProviderTransport({ baseUrl: 'https://user:pass@provider.invalid/v1' }),
    ).toThrow(ReviewUsageError);
  });
});

describe('createReviewer', () => {
  it('parses the two specs this build knows', () => {
    expect(parseReviewerSpec('none')).toEqual({ kind: 'none' });
    expect(parseReviewerSpec('provider:gpt-4.1')).toEqual({ kind: 'provider', model: 'gpt-4.1' });
  });

  it('refuses a provider spec with no transport instead of falling back to none', () => {
    expect(() => createReviewer('provider:gpt-4.1')).toThrow(ReviewUsageError);
  });

  it('refuses a spec it does not know', () => {
    expect(() => createReviewer('claude')).toThrow(ReviewUsageError);
  });
});
