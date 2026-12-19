/**
 * The reflected-XSS pack and the runner's `contains` path (decision 0036).
 *
 * A canary cannot tell an escaped reflection from an unescaped one, so the
 * pack declares `expectedDifference: contains` with the exact script payload
 * as `expectedLiteral`. The tests prove three things:
 *
 * 1. The pack loads through `src/dast/load.ts` and its probe carries the
 *    declared expectation and literal unchanged into `runProbe`.
 * 2. Against a tiny inline loopback server, unescaped reflection is `proved`,
 *    the HTML-escaped twin is never `proved` (it is `inconclusive`, because
 *    the literal is absent while the body still differs from the baseline),
 *    and no reflection is `not-proved` (identical bodies).
 * 3. A `contains` probe with no literal fails fast with
 *    `inconclusive/step-errored` before any request is sent.
 */

import { createServer, type Server } from 'node:http';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { dastPackDirectory, loadDastPack } from '../../src/dast/load.js';
import { createHttpCollector } from '../../src/oracle/collect.js';
import { verifyEvidence } from '../../src/oracle/evidence.js';
import { runProbe } from '../../src/oracle/runner.js';
import type { CollectionRequest, HttpCollector } from '../../src/oracle/observation.js';
import type { AttackProbe } from '../../src/oracle/types.js';
import type { Mandate, ScopeRequest, ScopeVerdict } from '../../src/scope/types.js';

const LITERAL = '<script>arniko-xss-51c8</script>';

const ALLOW: ScopeVerdict = { decision: 'allow', mandateDigest: `sha256:${'a'.repeat(64)}` };

const MANDATE: Mandate = {
  version: 1,
  id: 'mandate-w2b',
  authorisedBy: { name: 'Tester', keyId: 'key-1' },
  issuedAt: '2026-12-19T00:00:00.000Z',
  notBefore: '2026-12-19T00:00:00.000Z',
  notAfter: '2026-12-20T00:00:00.000Z',
  selectors: [{ kind: 'host', value: '127.0.0.1' }],
  methods: ['GET'],
  paths: [],
  ports: [80],
  allowInsecure: true,
  blastRadius: 'read-only',
  rateLimitPerMinute: 60,
  signature: 'sig',
};

type Mode = 'vulnerable' | 'hardened' | 'absence';

const servers: Server[] = [];

afterEach(async () => {
  for (const server of servers.splice(0)) {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

async function loopbackServer(mode: Mode): Promise<{ port: number; close: () => Promise<void> }> {
  const server = createServer((request, response) => {
    const url = new URL(request.url ?? '/', 'http://127.0.0.1');
    const term = url.searchParams.get('q') ?? '';
    let body: string;
    if (mode === 'vulnerable') {
      body = `<html><body><h1>Results for ${term}</h1></body></html>`;
    } else if (mode === 'hardened') {
      body = `<html><body><h1>Results for ${escapeHtml(term)}</h1></body></html>`;
    } else {
      body = '<html><body><h1>Search is not available.</h1></body></html>';
    }
    response.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    response.end(body);
  });
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (address === null || typeof address === 'string') throw new Error('loopback server did not bind a port');
  return {
    port: address.port,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

function runOptions(port: number) {
  const fetchImpl: typeof fetch = async (input, init) => {
    const raw = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    const original = new URL(raw);
    const target = new URL(`${original.pathname}${original.search}`, `http://127.0.0.1:${port}`);
    return fetch(target, init);
  };
  return {
    mandate: MANDATE,
    inScope: (_request: ScopeRequest): ScopeVerdict => ALLOW,
    collector: createHttpCollector(),
    fetchImpl,
  };
}

describe('rules/dast/reflected-xss pack', () => {
  const pack = loadDastPack(join(dastPackDirectory(), 'reflected-xss'));

  it('loads through load.ts and declares a contains differential probe with the exact literal', () => {
    expect(pack.class).toBe('reflected-xss');
    expect(pack.probes.length).toBeGreaterThan(0);
    expect(pack.fixtures.vulnerable.files.length).toBeGreaterThan(0);
    expect(pack.fixtures.hardened.files.length).toBeGreaterThan(0);
    expect(pack.fixtures.absence.files.length).toBeGreaterThan(0);
    for (const probe of pack.probes) {
      expect(probe.oracle).toBe('differential');
      expect(probe.oracle).not.toBe('canary');
      expect(probe.expectedDifference).toBe('contains');
      expect(probe.expectedLiteral).toBe(LITERAL);
      expect(probe.comparison).toBeDefined();
    }
  });

  it('proves the vulnerable fixture: the payload is echoed unescaped', async () => {
    const server = await loopbackServer('vulnerable');
    try {
      for (const probe of pack.probes) {
        const run = await runProbe(probe, {
          ...runOptions(server.port),
          now: () => new Date('2026-12-19T10:00:00.000Z'),
        });
        expect(run.result.outcome, probe.id).toBe('proved');
        expect(run.evidence, probe.id).not.toBeNull();
        if (run.evidence) expect(verifyEvidence(run.evidence), probe.id).toMatchObject({ ok: true });
        expect(run.probe.expectedDifference).toBe('contains');
        expect(run.probe.expectedLiteral).toBe(LITERAL);
      }
    } finally {
      await server.close();
    }
  });

  it('never proves the hardened twin: the escaped payload lacks the exact literal', async () => {
    const server = await loopbackServer('hardened');
    try {
      for (const probe of pack.probes) {
        const run = await runProbe(probe, runOptions(server.port));
        // The escaped body does not contain the literal, so contains cannot
        // prove. The escaped body also differs from the benign baseline, so
        // the oracle does not claim the byte-identical "not-proved" either:
        // decision 0036 calls escaped output inconclusive, never proved.
        expect(run.result, probe.id).toMatchObject({
          outcome: 'inconclusive',
          reason: 'no-discriminating-difference',
        });
        expect(run.result.outcome, probe.id).not.toBe('proved');
        expect(run.evidence, probe.id).toBeNull();
      }
    } finally {
      await server.close();
    }
  });

  it('does not prove the absence fixture: the query term is never reflected', async () => {
    const server = await loopbackServer('absence');
    try {
      for (const probe of pack.probes) {
        const run = await runProbe(probe, runOptions(server.port));
        expect(run.result.outcome, probe.id).toBe('not-proved');
        expect(run.evidence, probe.id).not.toBeNull();
      }
    } finally {
      await server.close();
    }
  });

  it('fails fast with step-errored before sending when a contains probe has no literal', async () => {
    const probe: AttackProbe = {
      ...(pack.probes[0] as AttackProbe),
      id: 'contains-without-literal',
      expectedDifference: 'contains',
    };
    delete (probe as { expectedLiteral?: string }).expectedLiteral;
    const calls: CollectionRequest[] = [];
    const collector: HttpCollector = {
      async send(request) {
        calls.push(request);
        throw new Error('collector must not be called for a contains probe without a literal');
      },
    };

    const run = await runProbe(probe, {
      mandate: MANDATE,
      inScope: () => ALLOW,
      collector,
    });

    expect(run.result).toMatchObject({ outcome: 'inconclusive', reason: 'step-errored' });
    if (run.result.outcome === 'inconclusive') {
      expect(run.result.detail).toMatch(/expectedLiteral/);
    }
    expect(run.evidence).toBeNull();
    expect(calls).toHaveLength(0);
  });
});
