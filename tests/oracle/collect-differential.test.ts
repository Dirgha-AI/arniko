/**
 * Differential collector: baseline first, candidate second, both through the
 * same options; a denied or failed send stays an outcome without a transcript
 * and therefore leaves its arm out of the observations the oracle judges.
 */

import { describe, expect, it } from 'vitest';
import {
  captureDifferential,
  createDifferentialCollector,
  differentialObservations,
  isSameCollectionRequest,
  normaliseCollectionUrl,
} from '../../src/oracle/collect-differential.js';
import { differentialOracle } from '../../src/oracle/differential.js';
import type {
  CollectionOutcome,
  CollectionRequest,
  CollectorOptions,
  HttpCollector,
} from '../../src/oracle/observation.js';
import type { AttackProbe, Transcript } from '../../src/oracle/types.js';

const BODY_A = `sha256:${'a'.repeat(64)}`;

const ALLOW: CollectorOptions['inScope'] = () => ({ decision: 'allow', mandateDigest: 'sha256:test' });

function transcript(url: string): Transcript {
  return {
    request: {
      method: 'GET',
      url,
      headers: { accept: 'application/json' },
    },
    response: {
      status: 200,
      headers: { 'content-type': 'application/json' },
      bodyDigest: BODY_A,
    },
    evidenceRef: 'evidence:test',
  };
}

function outcomeWithTranscript(request: CollectionRequest): CollectionOutcome {
  return {
    request,
    verdict: { decision: 'allow', mandateDigest: 'sha256:test' },
    transcript: transcript(request.url),
    elapsedMs: 5,
  };
}

function deniedOutcome(request: CollectionRequest): CollectionOutcome {
  return {
    request,
    verdict: { decision: 'deny', reason: 'host-not-listed', detail: 'host is not in the mandate' },
    error: 'denied by scope',
  };
}

function failedOutcome(request: CollectionRequest): CollectionOutcome {
  return {
    request,
    verdict: { decision: 'allow', mandateDigest: 'sha256:test' },
    error: 'timeout',
  };
}

const baselineRequest: CollectionRequest = {
  probeId: 'probe-1',
  method: 'GET',
  url: 'https://api.example.com/items/1',
  headers: { accept: 'application/json' },
};

const candidateRequest: CollectionRequest = {
  probeId: 'probe-1',
  method: 'GET',
  url: 'https://api.example.com/items/2',
  headers: { accept: 'application/json' },
};

const probe: AttackProbe = {
  id: 'probe-1',
  class: 'bola',
  oracle: 'differential',
  request: { method: 'GET', path: '/items/1' },
};

describe('differential collector', () => {
  it('sends baseline first, candidate second, strictly sequentially', async () => {
    const events: string[] = [];
    let active = 0;
    let maxActive = 0;
    const collector: HttpCollector = {
      async send(request) {
        active += 1;
        maxActive = Math.max(maxActive, active);
        const label = request.url.endsWith('/1') ? 'baseline' : 'candidate';
        events.push(`${label}:start`);
        // Yield a microtask so a concurrent implementation would show the
        // candidate starting before the baseline finished.
        await Promise.resolve();
        events.push(`${label}:end`);
        active -= 1;
        return outcomeWithTranscript(request);
      },
    };

    const pair = await createDifferentialCollector(collector).compare(
      baselineRequest,
      candidateRequest,
      { inScope: ALLOW },
    );

    expect(events).toEqual(['baseline:start', 'baseline:end', 'candidate:start', 'candidate:end']);
    expect(maxActive).toBe(1);
    expect(pair.baseline.request).toBe(baselineRequest);
    expect(pair.candidate.request).toBe(candidateRequest);
  });

  it('passes the exact same options object to both sends', async () => {
    const seenOptions: CollectorOptions[] = [];
    const collector: HttpCollector = {
      async send(request, options) {
        seenOptions.push(options);
        return outcomeWithTranscript(request);
      },
    };
    const options: CollectorOptions = { inScope: ALLOW, timeoutMs: 2500 };

    await createDifferentialCollector(collector).compare(baselineRequest, candidateRequest, options);

    expect(seenOptions).toHaveLength(2);
    expect(seenOptions[0]).toBe(options);
    expect(seenOptions[1]).toBe(options);
  });

  it('keeps a denied baseline as an outcome without a transcript and omits that arm', async () => {
    const collector: HttpCollector = {
      async send(request) {
        return request === baselineRequest ? deniedOutcome(request) : outcomeWithTranscript(request);
      },
    };

    const pair = await createDifferentialCollector(collector).compare(
      baselineRequest,
      candidateRequest,
      { inScope: ALLOW },
    );

    expect(pair.baseline.transcript).toBeUndefined();
    expect(pair.baseline.error).toBe('denied by scope');
    expect(pair.candidate.transcript).toBeDefined();

    const observed = differentialObservations(pair);
    expect('baseline' in observed).toBe(false);
    expect(observed.baseline).toBeUndefined();
    expect(observed.candidate).toBe(pair.candidate.transcript);
  });

  it('keeps a failed candidate as an outcome without a transcript and omits that arm', async () => {
    const collector: HttpCollector = {
      async send(request) {
        return request === candidateRequest ? failedOutcome(request) : outcomeWithTranscript(request);
      },
    };

    const pair = await createDifferentialCollector(collector).compare(
      baselineRequest,
      candidateRequest,
      { inScope: ALLOW },
    );

    expect(pair.candidate.transcript).toBeUndefined();
    expect(pair.candidate.error).toBe('timeout');

    const observed = differentialObservations(pair);
    expect(observed.baseline).toBe(pair.baseline.transcript);
    expect('candidate' in observed).toBe(false);
    expect(observed.candidate).toBeUndefined();
  });

  it('returns both outcomes without throwing when the collector throws', async () => {
    const sent: CollectionRequest[] = [];
    const collector: HttpCollector = {
      async send(request) {
        sent.push(request);
        if (request === baselineRequest) throw new Error('socket exploded');
        return outcomeWithTranscript(request);
      },
    };

    const pair = await createDifferentialCollector(collector).compare(
      baselineRequest,
      candidateRequest,
      { inScope: ALLOW },
    );

    expect(sent).toEqual([baselineRequest, candidateRequest]);
    expect(pair.baseline.transcript).toBeUndefined();
    expect(pair.baseline.error).toContain('socket exploded');
    expect(pair.candidate.transcript).toBeDefined();
  });

  it('still sends and returns both outcomes when the two requests are identical', async () => {
    const sent: CollectionRequest[] = [];
    const collector: HttpCollector = {
      async send(request) {
        sent.push(request);
        return outcomeWithTranscript(request);
      },
    };

    const same = { ...baselineRequest };
    const pair = await createDifferentialCollector(collector).compare(same, same, { inScope: ALLOW });

    expect(sent).toEqual([same, same]);
    expect(pair.baseline.transcript).toBeDefined();
    expect(pair.candidate.transcript).toBeDefined();
  });

  it('builds the differential collector from captureDifferential options', async () => {
    const collector: HttpCollector = {
      async send(request) {
        return outcomeWithTranscript(request);
      },
    };
    const options = { inScope: ALLOW, collector };

    const pair = await captureDifferential(baselineRequest, candidateRequest, options);

    expect(pair.baseline.transcript).toBeDefined();
    expect(pair.candidate.transcript).toBeDefined();
    expect(pair.baseline.request).toBe(baselineRequest);
    expect(pair.candidate.request).toBe(candidateRequest);
  });
});

describe('differentialObservations with the real oracle', () => {
  it('leaves a missing baseline out and the oracle returns inconclusive/baseline-missing', async () => {
    const collector: HttpCollector = {
      async send(request) {
        return request === baselineRequest ? deniedOutcome(request) : outcomeWithTranscript(request);
      },
    };
    const pair = await createDifferentialCollector(collector).compare(
      baselineRequest,
      candidateRequest,
      { inScope: ALLOW },
    );
    const observed = differentialObservations(pair);

    expect('baseline' in observed).toBe(false);
    const result = differentialOracle.judge(probe, observed);
    expect(result).toMatchObject({ outcome: 'inconclusive', reason: 'baseline-missing' });
  });

  it('leaves a missing candidate out and the oracle returns inconclusive/step-errored', async () => {
    const collector: HttpCollector = {
      async send(request) {
        return request === candidateRequest ? failedOutcome(request) : outcomeWithTranscript(request);
      },
    };
    const pair = await createDifferentialCollector(collector).compare(
      baselineRequest,
      candidateRequest,
      { inScope: ALLOW },
    );
    const observed = differentialObservations(pair);

    expect('candidate' in observed).toBe(false);
    const result = differentialOracle.judge(probe, observed);
    expect(result).toMatchObject({ outcome: 'inconclusive', reason: 'step-errored' });
  });
});

describe('request sameness', () => {
  it('normalises host case, default ports and a trailing question mark', () => {
    expect(normaliseCollectionUrl('https://API.Example.COM:443/items?')).toBe('https://api.example.com/items');
    expect(normaliseCollectionUrl('https://api.example.com/items')).toBe('https://api.example.com/items');
    expect(normaliseCollectionUrl('http://Example.COM:80/a?x=1')).toBe('http://example.com/a?x=1');
    expect(normaliseCollectionUrl('https://api.example.com:8443/a')).toBe('https://api.example.com:8443/a');
    expect(normaliseCollectionUrl('https://api.example.com/a?x=1')).toBe('https://api.example.com/a?x=1');
  });

  it('detects identical requests across default port, trailing ? and header order/case', () => {
    expect(
      isSameCollectionRequest(
        { ...baselineRequest, url: 'https://API.EXAMPLE.COM:443/items?', headers: { Accept: 'application/json', 'X-Trace': '1' } },
        { ...baselineRequest, url: 'https://api.example.com/items', headers: { 'x-trace': '1', accept: 'application/json' } },
      ),
    ).toBe(true);

    expect(
      isSameCollectionRequest(
        { ...baselineRequest, url: 'http://example.com:80/a' },
        { ...baselineRequest, url: 'http://example.com/a' },
      ),
    ).toBe(true);
  });

  it('reports different requests as not the same', () => {
    const base = { ...baselineRequest, url: 'https://api.example.com/items', headers: { accept: 'application/json' }, body: undefined };

    expect(isSameCollectionRequest(base, { ...base, method: 'POST' })).toBe(false);
    expect(isSameCollectionRequest(base, { ...base, url: 'https://api.example.com/other' })).toBe(false);
    expect(isSameCollectionRequest(base, { ...base, url: 'https://api.example.com/items?x=1' })).toBe(false);
    expect(isSameCollectionRequest(base, { ...base, headers: { accept: 'text/html' } })).toBe(false);
    expect(isSameCollectionRequest(base, { ...base, body: 'a=1' })).toBe(false);
    expect(isSameCollectionRequest(base, { ...base, body: '' })).toBe(true);
    expect(
      isSameCollectionRequest(
        { ...base, url: 'https://api.example.com:8443/items' },
        { ...base, url: 'https://api.example.com/items' },
      ),
    ).toBe(false);
  });
});
