/**
 * The runner joins probes, stubbed collectors, the pure oracles and the
 * evidence builder. Every network edge is stubbed: no test here opens a
 * socket. A proved verdict must carry evidence verifyEvidence recomputes; a
 * denied request must never reach a collector; a throwing collector must
 * never become a proof.
 */

import { describe, expect, it } from 'vitest';
import { createOracleRunner, runProbe } from '../../src/oracle/runner.js';
import { digestBody, verifyEvidence } from '../../src/oracle/evidence.js';
import { medianElapsedMs } from '../../src/oracle/timing.js';
import type {
  CollectionOutcome,
  CollectionRequest,
  CollectorOptions,
  DifferentialCollector,
  HttpCollector,
  OobAddress,
  OobCallback,
  OobListener,
  TimingSampler,
} from '../../src/oracle/observation.js';
import type { AttackProbe, Transcript } from '../../src/oracle/types.js';
import type { Mandate, ScopeRequest, ScopeVerdict } from '../../src/scope/types.js';

const ALLOW: ScopeVerdict = { decision: 'allow', mandateDigest: `sha256:${'a'.repeat(64)}` };
const DENY: ScopeVerdict = {
  decision: 'deny',
  reason: 'path-not-permitted',
  detail: 'path /items/1 is outside the mandate permitted paths',
};

const MANDATE: Mandate = {
  version: 1,
  id: 'mandate-e1d',
  authorisedBy: { name: 'Tester', keyId: 'key-1' },
  issuedAt: '2026-12-19T00:00:00.000Z',
  notBefore: '2026-12-19T00:00:00.000Z',
  notAfter: '2026-12-20T00:00:00.000Z',
  selectors: [{ kind: 'host', value: 'api.example.com' }],
  methods: ['GET', 'POST'],
  paths: [],
  ports: [443],
  allowInsecure: false,
  blastRadius: 'read-only',
  rateLimitPerMinute: 60,
  signature: 'sig',
};

const BODY_A = digestBody('{"ok":true}');
const BODY_B = digestBody('{"error":"boom"}');

function allowScope(): { calls: ScopeRequest[]; inScope: (request: ScopeRequest) => ScopeVerdict } {
  const calls: ScopeRequest[] = [];
  return {
    calls,
    inScope: (request: ScopeRequest) => {
      calls.push(request);
      return ALLOW;
    },
  };
}

function denyScope(): { calls: ScopeRequest[]; inScope: (request: ScopeRequest) => ScopeVerdict } {
  const calls: ScopeRequest[] = [];
  return {
    calls,
    inScope: (request: ScopeRequest) => {
      calls.push(request);
      return DENY;
    },
  };
}

function transcript(
  overrides: {
    method?: string;
    url?: string;
    requestHeaders?: Record<string, string>;
    status?: number;
    headers?: Record<string, string>;
    bodyDigest?: string;
    evidenceRef?: string;
  } = {},
): Transcript {
  return {
    request: {
      method: overrides.method ?? 'GET',
      url: overrides.url ?? 'https://api.example.com/items/1',
      headers: overrides.requestHeaders ?? { accept: 'application/json' },
    },
    response: {
      status: overrides.status ?? 200,
      headers: overrides.headers ?? { 'content-type': 'application/json' },
      bodyDigest: overrides.bodyDigest ?? BODY_A,
    },
    evidenceRef: overrides.evidenceRef ?? 'evidence:test-1',
  };
}

function outcomeFor(
  request: CollectionRequest,
  transcriptValue: Transcript | undefined,
  extra: Partial<CollectionOutcome> = {},
): CollectionOutcome {
  return {
    request,
    verdict: ALLOW,
    elapsedMs: 12,
    ...(transcriptValue !== undefined ? { transcript: transcriptValue } : {}),
    ...extra,
  };
}

function stubCollector(
  respond: (
    request: CollectionRequest,
    options: CollectorOptions,
    index: number,
  ) => CollectionOutcome | Promise<CollectionOutcome>,
): { collector: HttpCollector; calls: CollectionRequest[] } {
  const calls: CollectionRequest[] = [];
  return {
    calls,
    collector: {
      async send(request, options) {
        const index = calls.length;
        calls.push(request);
        return respond(request, options, index);
      },
    },
  };
}

function stubTiming(
  valuesFor: (request: CollectionRequest, count: number, index: number) => number[],
): { sampler: TimingSampler; calls: Array<{ request: CollectionRequest; count: number }> } {
  const calls: Array<{ request: CollectionRequest; count: number }> = [];
  return {
    calls,
    sampler: {
      async sample(request, count) {
        const index = calls.length;
        calls.push({ request, count });
        // The sampler is asked for a number of samples, so the stub answers
        // exactly that many: a stub returning more would hide how many the
        // runner asked for, which is what these tests are about.
        const values = valuesFor(request, count, index).slice(0, count);
        const samples = values.map((elapsedMs, sampleIndex) => ({
          elapsedMs,
          outcome: outcomeFor(
            request,
            transcript({
              method: request.method,
              url: request.url,
              bodyDigest: digestBody(`sample-${index}-${sampleIndex}`),
            }),
            { elapsedMs },
          ),
        }));
        return {
          samples,
          medianMs: samples.length > 0 ? medianElapsedMs(samples.map((sample) => sample.elapsedMs)) : null,
          failures: [],
        };
      },
    },
  };
}

function stubOob(callback: OobCallback | null): { oob: OobListener; waitCalls: Array<{ correlationId: string; windowMs: number }> } {
  const waitCalls: Array<{ correlationId: string; windowMs: number }> = [];
  const address: OobAddress = {
    correlationId: 'corr-e1d',
    host: 'oob.arniko.example',
    issuedAt: '2026-12-19T10:00:00.000Z',
  };
  return {
    waitCalls,
    oob: {
      async issue() {
        return address;
      },
      async waitFor(correlationId, windowMs) {
        waitCalls.push({ correlationId, windowMs });
        return callback;
      },
      async close() {},
    },
  };
}

function differentialProbe(): AttackProbe {
  return {
    id: 'diff-1',
    class: 'bola',
    oracle: 'differential',
    request: { method: 'GET', path: '/items/1' },
    comparison: { method: 'GET', path: '/items/0' },
  };
}

function assertVerifiableEvidence(run: Awaited<ReturnType<typeof runProbe>>): void {
  expect(run.result.outcome).toBe('proved');
  expect(run.evidence).not.toBeNull();
  const evidence = run.evidence;
  if (!evidence) return;
  if (run.result.outcome === 'proved') {
    expect(run.result.evidence).toBe(evidence);
  }
  expect(evidence.transcripts.length).toBeGreaterThanOrEqual(1);
  expect(evidence.transcriptDigest).toMatch(/^sha256:[0-9a-f]{64}$/);
  expect(verifyEvidence(evidence)).toMatchObject({ ok: true });
}

describe('runProbe: scope first', () => {
  it('returns request-blocked-by-scope and never calls a collector when denied', async () => {
    const scope = denyScope();
    const { collector, calls } = stubCollector(() => {
      throw new Error('collector must not be called for a denied request');
    });
    const run = await runProbe(differentialProbe(), {
      mandate: MANDATE,
      inScope: scope.inScope,
      collector,
    });

    expect(run.result).toMatchObject({
      outcome: 'inconclusive',
      reason: 'request-blocked-by-scope',
    });
    expect(run.evidence).toBeNull();
    expect(calls).toHaveLength(0);
    expect(scope.calls.length).toBeGreaterThanOrEqual(1);
  });

  it('blocks when the comparison request is denied even if the probe request is allowed', async () => {
    const scopeCalls: ScopeRequest[] = [];
    const { collector, calls } = stubCollector(() => {
      throw new Error('collector must not be called');
    });
    const run = await runProbe(differentialProbe(), {
      mandate: MANDATE,
      inScope: (request) => {
        scopeCalls.push(request);
        return request.path === '/items/0' ? DENY : ALLOW;
      },
      collector,
    });

    expect(run.result).toMatchObject({
      outcome: 'inconclusive',
      reason: 'request-blocked-by-scope',
    });
    expect(run.evidence).toBeNull();
    expect(calls).toHaveLength(0);
    expect(scopeCalls).toHaveLength(2);
  });
});

describe('runProbe: differential', () => {
  it('proves a structural difference and returns verifiable evidence', async () => {
    const scope = allowScope();
    const { collector, calls } = stubCollector((request) => {
      const isBaseline = request.url.endsWith('/items/0');
      return outcomeFor(
        request,
        transcript({
          method: request.method,
          url: request.url,
          status: isBaseline ? 200 : 500,
          bodyDigest: isBaseline ? BODY_A : BODY_B,
          requestHeaders: { accept: 'application/json', authorization: 'Bearer super-secret' },
        }),
      );
    });

    const run = await runProbe(differentialProbe(), {
      mandate: MANDATE,
      inScope: scope.inScope,
      collector,
      now: () => new Date('2026-12-19T10:00:00.000Z'),
    });

    assertVerifiableEvidence(run);
    expect(run.evidence?.oracle).toBe('differential');
    expect(run.evidence?.transcripts).toHaveLength(2);
    expect(run.evidence?.scopeVerdicts).toHaveLength(2);
    expect(run.evidence?.executedAt).toBe('2026-12-19T10:00:00.000Z');
    expect(run.evidence?.replayCommand).not.toContain('super-secret');
    expect(scope.calls.map((call) => call.path)).toEqual(['/items/1', '/items/0']);
    expect(calls).toHaveLength(2);
    expect(calls[0]?.url).toBe('https://api.example.com/items/0');
    expect(calls[1]?.url).toBe('https://api.example.com/items/1');
  });

  it('uses an injected differential collector when one is supplied', async () => {
    const compareCalls: Array<{ baseline: CollectionRequest; candidate: CollectionRequest }> = [];
    const differential: DifferentialCollector = {
      async compare(baseline, candidate) {
        compareCalls.push({ baseline, candidate });
        return {
          baseline: outcomeFor(baseline, transcript({ url: baseline.url, bodyDigest: BODY_A })),
          candidate: outcomeFor(
            candidate,
            transcript({ url: candidate.url, status: 500, bodyDigest: BODY_B }),
          ),
        };
      },
    };
    const { collector, calls } = stubCollector(() => {
      throw new Error('the fallback collector must not be called when a differential collector is supplied');
    });

    const run = await runProbe(differentialProbe(), {
      mandate: MANDATE,
      inScope: allowScope().inScope,
      collector,
      differential,
    });

    assertVerifiableEvidence(run);
    expect(compareCalls).toHaveLength(1);
    expect(compareCalls[0]?.baseline.url).toBe('https://api.example.com/items/0');
    expect(compareCalls[0]?.candidate.url).toBe('https://api.example.com/items/1');
    expect(calls).toHaveLength(0);
  });

  it('returns baseline-missing when no comparison request is declared', async () => {
    const { collector, calls } = stubCollector(() => {
      throw new Error('collector must not be called without a baseline');
    });
    const probe: AttackProbe = {
      id: 'diff-no-baseline',
      class: 'bola',
      oracle: 'differential',
      request: { method: 'GET', path: '/items/1' },
    };

    const run = await runProbe(probe, {
      mandate: MANDATE,
      inScope: allowScope().inScope,
      collector,
    });

    expect(run.result).toMatchObject({ outcome: 'inconclusive', reason: 'baseline-missing' });
    expect(run.evidence).toBeNull();
    expect(calls).toHaveLength(0);
  });
});

describe('runProbe: timing', () => {
  it('proves a delay that clears threshold and baseline, with verifiable evidence', async () => {
    const scope = allowScope();
    const { sampler, calls } = stubTiming((request) =>
      request.url.includes('q=baseline') ? [50, 50, 50] : [600, 650, 700],
    );
    const probe: AttackProbe = {
      id: 'timing-1',
      class: 'sql-injection',
      oracle: 'timing',
      request: { method: 'GET', path: '/search?q=1' },
      comparison: { method: 'GET', path: '/search?q=baseline' },
      timingThresholdMs: 500,
    };

    const run = await runProbe(probe, {
      mandate: MANDATE,
      inScope: scope.inScope,
      timing: sampler,
    });

    assertVerifiableEvidence(run);
    expect(run.evidence?.oracle).toBe('timing');
    expect(run.evidence?.transcripts).toHaveLength(6);
    expect(calls).toHaveLength(2);
    expect(calls[0]).toMatchObject({ count: 3 });
    expect(calls[0]?.request.url).toBe('https://api.example.com/search?q=1');
    expect(calls[1]).toMatchObject({ count: 3 });
    expect(calls[1]?.request.url).toBe('https://api.example.com/search?q=baseline');
  });

  it('judges the baseline median, so one slow baseline sample cannot flip a proof', async () => {
    const scope = allowScope();
    // The first baseline response is slow; the other two are not. A one-shot
    // baseline would read 1000ms and require a 4000ms candidate.
    const { sampler } = stubTiming((request) =>
      request.url.includes('q=baseline') ? [1000, 10, 10] : [600, 650, 700],
    );
    const probe: AttackProbe = {
      id: 'timing-noisy-baseline',
      class: 'sql-injection',
      oracle: 'timing',
      request: { method: 'GET', path: '/search?q=1' },
      comparison: { method: 'GET', path: '/search?q=baseline' },
      timingThresholdMs: 500,
    };

    const run = await runProbe(probe, {
      mandate: MANDATE,
      inScope: scope.inScope,
      timing: sampler,
    });

    expect(run.result.outcome).toBe('proved');
    assertVerifiableEvidence(run);
  });

  it('returns baseline-missing when no comparison request is declared', async () => {
    const { sampler } = stubTiming(() => [600, 650, 700]);
    const probe: AttackProbe = {
      id: 'timing-no-baseline',
      class: 'sql-injection',
      oracle: 'timing',
      request: { method: 'GET', path: '/search?q=1' },
      timingThresholdMs: 500,
    };

    const run = await runProbe(probe, {
      mandate: MANDATE,
      inScope: allowScope().inScope,
      timing: sampler,
    });

    expect(run.result).toMatchObject({ outcome: 'inconclusive', reason: 'baseline-missing' });
    expect(run.evidence).toBeNull();
  });
});

describe('runProbe: out-of-band', () => {
  it('proves when a callback arrives and substitutes the OOB host everywhere', async () => {
    const scope = allowScope();
    const { collector, calls } = stubCollector((request) =>
      outcomeFor(request, transcript({ method: request.method, url: request.url })),
    );
    const callback: OobCallback = {
      correlationId: 'corr-e1d',
      receivedAt: '2026-12-19T10:00:01.000Z',
      source: '203.0.113.9',
      raw: 'GET /cb',
    };
    const { oob, waitCalls } = stubOob(callback);
    const probe: AttackProbe = {
      id: 'oob-1',
      class: 'ssrf',
      oracle: 'out-of-band',
      request: {
        method: 'GET',
        path: '/fetch?url=http://{{OOB_HOST}}/cb',
        headers: { 'x-callback': '{{OOB_HOST}}' },
        body: 'ping {{OOB_HOST}}',
      },
      timingThresholdMs: 1234,
    };

    const run = await runProbe(probe, {
      mandate: MANDATE,
      inScope: scope.inScope,
      collector,
      oob,
    });

    assertVerifiableEvidence(run);
    expect(run.evidence?.oracle).toBe('out-of-band');
    expect(run.evidence?.transcripts).toHaveLength(1);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toContain('oob.arniko.example');
    expect(calls[0]?.url).not.toContain('{{OOB_HOST}}');
    expect(calls[0]?.headers?.['x-callback']).toBe('oob.arniko.example');
    expect(calls[0]?.body).toBe('ping oob.arniko.example');
    expect(waitCalls).toEqual([{ correlationId: 'corr-e1d', windowMs: 1234 }]);
  });

  it('returns callback-not-received when no callback arrives', async () => {
    const { collector } = stubCollector((request) =>
      outcomeFor(request, transcript({ method: request.method, url: request.url })),
    );
    const { oob } = stubOob(null);
    const probe: AttackProbe = {
      id: 'oob-absent',
      class: 'ssrf',
      oracle: 'out-of-band',
      request: { method: 'GET', path: '/fetch?url=http://{{OOB_HOST}}/cb' },
    };

    const run = await runProbe(probe, {
      mandate: MANDATE,
      inScope: allowScope().inScope,
      collector,
      oob,
    });

    expect(run.result).toMatchObject({ outcome: 'inconclusive', reason: 'callback-not-received' });
    expect(run.evidence).toBeNull();
  });

  it('returns callback-not-received with a details note when no listener is configured', async () => {
    const { collector, calls } = stubCollector(() => {
      throw new Error('collector must not be called without a listener');
    });
    const probe: AttackProbe = {
      id: 'oob-no-listener',
      class: 'ssrf',
      oracle: 'out-of-band',
      request: { method: 'GET', path: '/fetch?url=http://{{OOB_HOST}}/cb' },
    };

    const run = await runProbe(probe, {
      mandate: MANDATE,
      inScope: allowScope().inScope,
      collector,
    });

    expect(run.result).toMatchObject({ outcome: 'inconclusive', reason: 'callback-not-received' });
    if (run.result.outcome === 'inconclusive') {
      expect(run.result.detail).toMatch(/not configured/i);
    }
    expect(run.evidence).toBeNull();
    expect(calls).toHaveLength(0);
  });
});

describe('runProbe: canary', () => {
  const CANARY = `arniko-cny-${'0123abcd'}-${'f'.repeat(32)}`;

  function canaryProbe(): AttackProbe {
    return {
      id: 'canary-1',
      class: 'path-traversal',
      oracle: 'canary',
      request: {
        method: 'POST',
        path: '/documents',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ note: CANARY }),
      },
    };
  }

  function canaryOutcome(request: CollectionRequest, body: string): CollectionOutcome {
    const outcome = outcomeFor(
      request,
      transcript({
        method: request.method,
        url: request.url,
        requestHeaders: { 'content-type': 'application/json' },
      }),
    );
    return {
      ...outcome,
      response: {
        status: 200,
        headers: { 'content-type': 'text/plain' },
        bodyText: body,
        bodyDigest: digestBody(body),
        bodyBytes: body.length,
        truncated: false,
      },
    } as CollectionOutcome;
  }

  it('proves when the canary is reflected in the response body', async () => {
    const { collector } = stubCollector((request) =>
      canaryOutcome(request, `echoed: ${CANARY}`),
    );

    const run = await runProbe(canaryProbe(), {
      mandate: MANDATE,
      inScope: allowScope().inScope,
      collector,
    });

    assertVerifiableEvidence(run);
    expect(run.evidence?.oracle).toBe('canary');
    expect(run.evidence?.transcripts).toHaveLength(1);
  });

  it('returns inconclusive/canary-not-observed when the canary is absent from the response', async () => {
    const { collector } = stubCollector((request) =>
      canaryOutcome(request, 'a response without the planted value'),
    );

    const run = await runProbe(canaryProbe(), {
      mandate: MANDATE,
      inScope: allowScope().inScope,
      collector,
    });

    expect(run.result).toMatchObject({
      outcome: 'inconclusive',
      reason: 'no-discriminating-difference',
    });
    if (run.result.outcome === 'inconclusive') {
      expect(run.result.detail).toContain('canary-not-observed');
    }
    expect(run.evidence).toBeNull();
  });
});

describe('runProbe: state-diff', () => {
  it('proves a structural change observed through the second identity', async () => {
    const { collector } = stubCollector((request) => {
      const secondActor = request.headers?.['x-actor'] === 'bob';
      return outcomeFor(
        request,
        transcript({
          method: request.method,
          url: request.url,
          requestHeaders: { ...(request.headers ?? {}) },
          status: 200,
          headers: secondActor
            ? { 'content-type': 'application/json', 'x-record-changed': 'yes' }
            : { 'content-type': 'application/json' },
          bodyDigest: secondActor ? BODY_B : BODY_A,
        }),
      );
    });
    const probe: AttackProbe = {
      id: 'state-diff-1',
      class: 'state-change',
      oracle: 'state-diff',
      request: { method: 'GET', path: '/orders/1', headers: { 'x-actor': 'alice' } },
      comparison: { method: 'GET', path: '/orders/1', headers: { 'x-actor': 'bob' } },
    };

    const run = await runProbe(probe, {
      mandate: MANDATE,
      inScope: allowScope().inScope,
      collector,
    });

    assertVerifiableEvidence(run);
    expect(run.evidence?.oracle).toBe('state-diff');
    expect(run.evidence?.transcripts).toHaveLength(2);
  });

  it('returns second-identity-unavailable when no comparison request is declared', async () => {
    const { collector, calls } = stubCollector(() => {
      throw new Error('collector must not be called without a second identity');
    });
    const probe: AttackProbe = {
      id: 'state-diff-no-second-identity',
      class: 'state-change',
      oracle: 'state-diff',
      request: { method: 'GET', path: '/orders/1', headers: { 'x-actor': 'alice' } },
    };

    const run = await runProbe(probe, {
      mandate: MANDATE,
      inScope: allowScope().inScope,
      collector,
    });

    expect(run.result).toMatchObject({
      outcome: 'inconclusive',
      reason: 'second-identity-unavailable',
    });
    expect(run.evidence).toBeNull();
    expect(calls).toHaveLength(0);
  });
});

describe('runProbe: failures never become proofs', () => {
  it('turns a throwing collector into inconclusive/step-errored, never proved', async () => {
    const { collector } = stubCollector(() => {
      throw new Error('connection refused');
    });

    const run = await runProbe(differentialProbe(), {
      mandate: MANDATE,
      inScope: allowScope().inScope,
      collector,
    });

    expect(run.result.outcome).toBe('inconclusive');
    if (run.result.outcome === 'inconclusive') {
      expect(run.result.reason).toBe('step-errored');
      expect(run.result.detail).toContain('connection refused');
    }
    expect(run.evidence).toBeNull();
  });

  it('returns inconclusive/step-errored when a proved verdict cannot build evidence', async () => {
    const { collector } = stubCollector((request) => {
      const isBaseline = request.url.endsWith('/items/0');
      return outcomeFor(
        request,
        transcript({
          url: request.url,
          status: isBaseline ? 200 : 500,
          bodyDigest: isBaseline ? BODY_A : BODY_B,
          evidenceRef: '',
        }),
      );
    });

    const run = await runProbe(differentialProbe(), {
      mandate: MANDATE,
      inScope: allowScope().inScope,
      collector,
    });

    expect(run.result).toMatchObject({ outcome: 'inconclusive', reason: 'step-errored' });
    expect(run.evidence).toBeNull();
  });
});

describe('createOracleRunner', () => {
  it('binds options and runs probes through { run }', async () => {
    const { collector } = stubCollector((request) => {
      const isBaseline = request.url.endsWith('/items/0');
      return outcomeFor(
        request,
        transcript({
          url: request.url,
          status: isBaseline ? 200 : 500,
          bodyDigest: isBaseline ? BODY_A : BODY_B,
        }),
      );
    });
    const runner = createOracleRunner({
      mandate: MANDATE,
      inScope: allowScope().inScope,
      collector,
    });

    const run = await runner.run(differentialProbe());
    assertVerifiableEvidence(run);
    expect(run.probe.id).toBe('diff-1');
  });
});
