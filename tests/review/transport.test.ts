/**
 * The provider transport: one HTTP call, bounded, and never a leak.
 *
 * `fetch` is a function here, so the wire document and every refusal are
 * asserted against a response the test wrote. No socket, no key, no retry: the
 * transport is one request and one answer, and a failure is a named error
 * rather than an empty completion.
 */

import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { normaliseScan } from '../../src/contract/normalise.js';
import type { ContractDocument } from '../../src/contract/types.js';
import { buildBrief, type ReviewBrief } from '../../src/review/brief.js';
import { providerReviewer } from '../../src/review/reviewer.js';
import { receiptJson } from '../../src/review/receipt.js';
import { runReview, type ReviewScan } from '../../src/review/run.js';
import {
  ProviderAbortError,
  ProviderHttpError,
  ProviderResponseError,
  ProviderTimeoutError,
  chatCompletionsTransport,
} from '../../src/review/transport.js';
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

type Handler = (url: string, init: RequestInit) => Response | Promise<Response>;

/** A `fetch` whose answer the test writes. */
function fakeFetch(handler: Handler): typeof globalThis.fetch {
  return (async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    return handler(url, init ?? {});
  }) as typeof globalThis.fetch;
}

/** A well-formed chat-completions answer. */
function completion(content: string, usage?: { prompt_tokens: number; completion_tokens: number }): Response {
  return new Response(
    JSON.stringify({
      choices: [{ message: { role: 'assistant', content } }],
      ...(usage ? { usage } : {}),
    }),
    { status: 200, headers: { 'content-type': 'application/json' } },
  );
}

const request = { model: 'test-model', system: 'system', prompt: 'prompt' };

describe('chatCompletionsTransport', () => {
  it('sends the brief and returns the model text to the session', async () => {
    const sent: Array<{ url: string; init: RequestInit }> = [];
    const transport = chatCompletionsTransport({
      baseUrl: 'https://models.test/v1/',
      apiKey: 'sk-test',
      fetch: fakeFetch((url, init) => {
        sent.push({ url, init });
        return completion(JSON.stringify({ findings: [], summary: 'nothing to report' }), {
          prompt_tokens: 11,
          completion_tokens: 5,
        });
      }),
    });
    const reviewer = providerReviewer({ model: 'test-model', transport });
    const session = await reviewer.start(brief);
    const answer = await session.ask('Review src/app.ts.');
    await session.close();

    const first = sent[0];
    expect(first?.url).toBe('https://models.test/v1/chat/completions');
    expect(new Headers(first?.init.headers).get('authorization')).toBe('Bearer sk-test');
    const body = JSON.parse(String(first?.init.body)) as {
      model: string;
      temperature: number;
      messages: Array<{ role: string; content: string }>;
    };
    expect(body.model).toBe('test-model');
    expect(body.temperature).toBe(0);
    expect(body.messages.map((message) => message.role)).toEqual(['system', 'user']);
    expect(body.messages[1]?.content).toContain('Review brief: src/app.ts');
    expect(body.messages[1]?.content).toContain('Review src/app.ts.');

    expect(answer.accepted).toBe(true);
    expect(answer.summary).toBe('nothing to report');
    expect(answer.usage.inputTokens).toBe(11);
    expect(answer.usage.outputTokens).toBe(5);
  });

  it('names a 500 as an HTTP failure without carrying the body', async () => {
    const payload = `payload-${'x'.repeat(1000)}`;
    const transport = chatCompletionsTransport({
      baseUrl: 'https://models.test/v1',
      fetch: fakeFetch(
        () =>
          new Response(JSON.stringify({ error: { message: 'upstream exploded' }, payload }), {
            status: 500,
          }),
      ),
    });
    const error = await transport.complete(request).catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(ProviderHttpError);
    expect((error as ProviderHttpError).status).toBe(500);
    expect((error as Error).message).toContain('HTTP 500');
    expect((error as Error).message).toContain('upstream exploded');
    expect((error as Error).message).not.toContain(payload);
  });

  it('turns a hanging endpoint into a named timeout', async () => {
    const transport = chatCompletionsTransport({
      baseUrl: 'https://models.test/v1',
      timeoutMs: 25,
      fetch: fakeFetch(
        (_url, init) =>
          new Promise<Response>((_resolve, reject) => {
            init.signal?.addEventListener('abort', () => reject(init.signal?.reason), { once: true });
          }),
      ),
    });
    await expect(transport.complete(request)).rejects.toBeInstanceOf(ProviderTimeoutError);
  });

  it('reports the caller cancellation as an abort, not a timeout', async () => {
    const controller = new AbortController();
    const transport = chatCompletionsTransport({
      baseUrl: 'https://models.test/v1',
      timeoutMs: 60_000,
      fetch: fakeFetch(
        (_url, init) =>
          new Promise<Response>((_resolve, reject) => {
            init.signal?.addEventListener('abort', () => reject(init.signal?.reason), { once: true });
          }),
      ),
    });
    const pending = transport.complete({ ...request, signal: controller.signal });
    controller.abort();
    await expect(pending).rejects.toBeInstanceOf(ProviderAbortError);
  });

  it('refuses an answer past the size cap', async () => {
    const transport = chatCompletionsTransport({
      baseUrl: 'https://models.test/v1',
      maxResponseBytes: 128,
      fetch: fakeFetch(() => new Response('x'.repeat(512), { status: 200 })),
    });
    const error = await transport.complete(request).catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(ProviderResponseError);
    expect((error as Error).message).toContain('cap of 128 bytes');
  });

  it('refuses a 200 without choices[0].message.content instead of an empty answer', async () => {
    for (const body of [
      { choices: [{ message: { role: 'assistant' } }] },
      { choices: [{ message: { content: '   ' } }] },
      { choices: [] },
    ]) {
      const transport = chatCompletionsTransport({
        baseUrl: 'https://models.test/v1',
        fetch: fakeFetch(() => new Response(JSON.stringify(body), { status: 200 })),
      });
      await expect(transport.complete(request)).rejects.toThrow(/choices\[0\]\.message\.content/);
    }
  });

  it('never puts the API key in an error', async () => {
    const apiKey = 'sk-live-never-in-an-error-1234567890';
    const transport = chatCompletionsTransport({
      baseUrl: 'https://models.test/v1',
      apiKey,
      fetch: fakeFetch(
        () =>
          new Response(JSON.stringify({ error: { message: `Incorrect API key provided: ${apiKey}` } }), {
            status: 401,
          }),
      ),
    });
    const error = await transport.complete(request).catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(ProviderHttpError);
    expect((error as Error).message).toContain('HTTP 401');
    expect((error as Error).message).toContain('[REDACTED]');
    expect((error as Error).message).not.toContain(apiKey);
  });
});

const worked: string[] = [];

afterEach(() => {
  for (const dir of worked.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function git(cwd: string, args: string[]): string {
  return execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
}

/** A repository with two commits and one changed file. */
function repository(): string {
  const dir = mkdtempSync(join(tmpdir(), 'arniko-review-transport-'));
  worked.push(dir);
  git(dir, ['init', '-q']);
  mkdirSync(join(dir, 'src'), { recursive: true });
  writeFileSync(join(dir, 'src/app.ts'), 'export const enabled = true;\n');
  git(dir, ['add', '-A']);
  git(dir, ['-c', 'user.email=review@test', '-c', 'user.name=Review', 'commit', '-qm', 'base']);
  writeFileSync(join(dir, 'src/app.ts'), 'export function find(input: string) {\n  return input;\n}\n');
  git(dir, ['add', '-A']);
  git(dir, ['-c', 'user.email=review@test', '-c', 'user.name=Review', 'commit', '-qm', 'head']);
  return dir;
}

async function document(): Promise<ContractDocument> {
  return normaliseScan({
    scanId: 'review_test',
    status: 'completed',
    target: 'snapshot',
    findings: [],
    scanners: [{ tool: 'opengrep', status: 'completed', durationMs: 5, findings: 0 }],
    startedAt: new Date('2026-12-04T00:00:00.000Z'),
    completedAt: new Date('2026-12-04T00:00:01.000Z'),
    durationMs: 1000,
  });
}

function scanOf(scanned: ContractDocument): ReviewScan {
  return async () => ({ document: scanned });
}

describe('the provider transport in a review', () => {
  it('does not write the API key into a receipt', async () => {
    const apiKey = 'sk-live-never-in-a-receipt-1234567890';
    const repo = repository();
    const run = await runReview({
      repo,
      base: 'HEAD~1',
      head: 'HEAD',
      all: false,
      reviewer: providerReviewer({
        model: 'test-model',
        transport: chatCompletionsTransport({
          baseUrl: 'https://models.test/v1',
          apiKey,
          fetch: fakeFetch(() => completion(JSON.stringify({ findings: [], summary: 'nothing' }))),
        }),
      }),
      scan: scanOf(await document()),
      graph: () => null,
    });

    const receipt = receiptJson(run.receipt);
    expect(receipt).not.toContain(apiKey);
    expect(receipt).toContain('provider:test-model');
  });
});
