/**
 * The differential oracle: a structural difference proves, an identical
 * normalised response does not, and anything it cannot discriminate is
 * inconclusive — never a negative dressed up as an answer.
 */

import { describe, expect, it } from 'vitest';
import { DifferentialOracle, differentialOracle } from '../../src/oracle/differential.js';
import type { AttackProbe, Transcript } from '../../src/oracle/types.js';

const BODY_A = `sha256:${'a'.repeat(64)}`;
const BODY_B = `sha256:${'b'.repeat(64)}`;

function transcript(overrides: {
  status?: number;
  headers?: Record<string, string>;
  bodyDigest?: string;
  url?: string;
  requestHeaders?: Record<string, string>;
} = {}): Transcript {
  return {
    request: {
      method: 'GET',
      url: overrides.url ?? 'https://api.example.com/items/1',
      headers: overrides.requestHeaders ?? { accept: 'application/json' },
    },
    response: {
      status: overrides.status ?? 200,
      headers: overrides.headers ?? { 'content-type': 'application/json' },
      bodyDigest: overrides.bodyDigest ?? BODY_A,
    },
    evidenceRef: 'evidence:test',
  };
}

/** Runtime-only body text attached by some collectors; the frozen Transcript has only a digest. */
function withBodyText(value: Transcript, bodyText: string): Transcript {
  const extended = { ...value, response: { ...value.response, bodyText } };
  return extended;
}

const probe: AttackProbe = {
  id: 'probe-1',
  class: 'bola',
  oracle: 'differential',
  request: { method: 'GET', path: '/items/1' },
};

describe('differential oracle', () => {
  it('proves on a status class change', () => {
    const result = differentialOracle.judge(probe, {
      baseline: transcript({ status: 200 }),
      candidate: transcript({ status: 500, bodyDigest: BODY_B }),
    });
    expect(result.outcome).toBe('proved');
    if (result.outcome !== 'proved') return;
    expect(result.evidence.oracle).toBe('differential');
    expect(result.evidence.transcripts).toHaveLength(2);
    expect(result.evidence.transcriptDigest).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(result.evidence.replayCommand).toContain('GET');
    expect(result.evidence.replayCommand).toContain('https://api.example.com/items/1');
  });

  it('proves when a response field is added or its value changes', () => {
    const added = differentialOracle.judge(probe, {
      baseline: transcript(),
      candidate: transcript({ headers: { 'content-type': 'application/json', 'x-debug-panel': 'on' } }),
    });
    expect(added.outcome).toBe('proved');

    const changed = differentialOracle.judge(probe, {
      baseline: transcript(),
      candidate: transcript({ headers: { 'content-type': 'text/html' } }),
    });
    expect(changed.outcome).toBe('proved');
  });

  it('is not-proved when the normalised responses match', () => {
    const result = differentialOracle.judge(probe, {
      baseline: transcript(),
      candidate: transcript(),
    });
    expect(result.outcome).toBe('not-proved');
    if (result.outcome !== 'not-proved') return;
    expect(result.evidence.transcriptDigest).toMatch(/^sha256:[0-9a-f]{64}$/);
  });

  it('is inconclusive with baseline-missing when no baseline was observed', () => {
    const result = differentialOracle.judge(probe, { candidate: transcript() });
    expect(result).toMatchObject({ outcome: 'inconclusive', reason: 'baseline-missing' });
  });

  it('is inconclusive, never not-proved, when the candidate produced no transcript', () => {
    const result = differentialOracle.judge(probe, { baseline: transcript() });
    expect(result).toMatchObject({ outcome: 'inconclusive', reason: 'step-errored' });
  });

  it('treats a byte-level difference with no structural change as no-discriminating-difference', () => {
    // The classic noise case: volatile headers move and the body digest
    // moves with them (a timestamp or request id inside the body). Nothing
    // structural changed, so the oracle cannot discriminate.
    const result = differentialOracle.judge(probe, {
      baseline: transcript({
        headers: { 'content-type': 'application/json', date: 'Mon, 01 Jan 2026 00:00:00 GMT', etag: '"v1"', 'x-request-id': 'req-1' },
      }),
      candidate: transcript({
        bodyDigest: BODY_B,
        headers: { 'content-type': 'application/json', date: 'Mon, 01 Jan 2026 00:00:05 GMT', etag: '"v2"', 'x-request-id': 'req-2' },
      }),
    });
    expect(result).toMatchObject({ outcome: 'inconclusive', reason: 'no-discriminating-difference' });
  });

  it('normalises volatile-only header differences away', () => {
    const result = differentialOracle.judge(probe, {
      baseline: transcript({
        headers: { 'content-type': 'application/json', date: 'Mon, 01 Jan 2026 00:00:00 GMT', etag: '"v1"' },
      }),
      candidate: transcript({
        headers: { 'content-type': 'application/json', date: 'Mon, 01 Jan 2026 00:00:05 GMT', etag: '"v2"' },
      }),
    });
    expect(result.outcome).toBe('not-proved');
  });

  it('redacts credential headers from the replay command', () => {
    const result = differentialOracle.judge(probe, {
      baseline: transcript(),
      candidate: transcript({
        status: 403,
        requestHeaders: { accept: 'application/json', authorization: 'Bearer secret-token-value' },
      }),
    });
    // A 403 is a refusal and is never proof (decision 0039), but the evidence
    // built for the not-proved verdict still redacts credentials.
    expect(result.outcome).toBe('not-proved');
    if (result.outcome !== 'not-proved') return;
    expect(result.evidence.replayCommand).toContain('<redacted>');
    expect(result.evidence.replayCommand).not.toContain('secret-token-value');
  });

  it('refuses a probe that declares a different oracle', () => {
    const result = differentialOracle.judge({ ...probe, oracle: 'timing' }, {
      baseline: transcript(),
      candidate: transcript({ status: 500 }),
    });
    expect(result).toMatchObject({ outcome: 'inconclusive', reason: 'step-errored' });
  });

  it('is deterministic: the same transcripts produce the same digest', () => {
    const oracle = new DifferentialOracle();
    const observed = {
      baseline: transcript({ status: 200 }),
      candidate: transcript({ status: 500, bodyDigest: BODY_B }),
    };
    const first = oracle.judge(probe, observed);
    const second = oracle.judge(probe, observed);
    expect(first.outcome).toBe('proved');
    expect(second.outcome).toBe('proved');
    if (first.outcome !== 'proved' || second.outcome !== 'proved') return;
    expect(second.evidence.transcriptDigest).toBe(first.evidence.transcriptDigest);

    const other = oracle.judge(probe, {
      baseline: transcript({ status: 200 }),
      candidate: transcript({ status: 200, bodyDigest: BODY_B }),
    });
    expect(other.outcome).toBe('inconclusive');
  });

  it('honours extra volatile headers configured by the caller', () => {
    const oracle = new DifferentialOracle({ volatileHeaders: ['x-build-sha'] });
    const result = oracle.judge(probe, {
      baseline: transcript({ headers: { 'content-type': 'application/json', 'x-build-sha': 'aaa' } }),
      candidate: transcript({ headers: { 'content-type': 'application/json', 'x-build-sha': 'bbb' } }),
    });
    expect(result.outcome).toBe('not-proved');
  });

  it('is not-proved when the candidate is a denial, for every declared difference', () => {
    const baseline = withBodyText(transcript({ status: 200 }), '{"role":"user"}');
    const candidate = withBodyText(
      transcript({
        status: 403,
        headers: { 'content-type': 'application/json', 'x-debug-panel': 'on' },
        bodyDigest: BODY_B,
      }),
      '{"role":"admin","secret":"s3cr3t"}',
    );
    const modes = [
      { expectedDifference: 'structural' as const },
      { expectedDifference: 'content' as const },
      { expectedDifference: 'contains' as const, expectedLiteral: 's3cr3t' },
    ];
    for (const declaration of modes) {
      const result = differentialOracle.judge({ ...probe, ...declaration }, { baseline, candidate });
      expect(result.outcome).toBe('not-proved');
      if (result.outcome !== 'not-proved') continue;
      expect(result.evidence.transcripts).toEqual([baseline, candidate]);
      expect(result.evidence.transcriptDigest).toMatch(/^sha256:[0-9a-f]{64}$/);
      expect((result as { detail?: string }).detail).toMatch(/refusal/i);
    }
  });

  it('decides a BOLA shape by the declared difference: content proves, structural cannot see body values', () => {
    // Same status and headers, different values in the body: a real BOLA.
    // structuralDifferences compares status class and response headers only,
    // so changed body values are not a structural difference.
    const baseline = transcript({ status: 200, bodyDigest: BODY_A });
    const candidate = transcript({ status: 200, bodyDigest: BODY_B });

    const asContent = differentialOracle.judge(
      { ...probe, expectedDifference: 'content' },
      { baseline, candidate },
    );
    expect(asContent.outcome).toBe('proved');

    const asStructural = differentialOracle.judge(probe, { baseline, candidate });
    expect(asStructural).toMatchObject({
      outcome: 'inconclusive',
      reason: 'no-discriminating-difference',
    });
  });

  it('content requires both responses to be 2xx', () => {
    const result = differentialOracle.judge(
      { ...probe, expectedDifference: 'content' },
      {
        baseline: transcript({ status: 200 }),
        candidate: transcript({ status: 500, bodyDigest: BODY_B }),
      },
    );
    expect(result).toMatchObject({
      outcome: 'inconclusive',
      reason: 'no-discriminating-difference',
    });
  });

  it('contains without a literal is inconclusive/step-errored', () => {
    const result = differentialOracle.judge(
      { ...probe, expectedDifference: 'contains' },
      { baseline: transcript(), candidate: transcript() },
    );
    expect(result).toMatchObject({ outcome: 'inconclusive', reason: 'step-errored' });
    if (result.outcome !== 'inconclusive') return;
    expect(result.detail).toMatch(/contains/i);
    expect(result.detail).toMatch(/expectedLiteral|literal/i);
  });

  it('contains proves when the literal is in the candidate body only', () => {
    const result = differentialOracle.judge(
      { ...probe, expectedDifference: 'contains', expectedLiteral: '"admin"' },
      {
        baseline: withBodyText(transcript({ status: 200, bodyDigest: BODY_A }), '{"role":"user"}'),
        candidate: withBodyText(transcript({ status: 200, bodyDigest: BODY_B }), '{"role":"admin"}'),
      },
    );
    expect(result.outcome).toBe('proved');
  });

  it('contains cannot answer from a digest-only transcript', () => {
    const result = differentialOracle.judge(
      { ...probe, expectedDifference: 'contains', expectedLiteral: 'admin' },
      {
        baseline: transcript({ status: 200, bodyDigest: BODY_A }),
        candidate: transcript({ status: 200, bodyDigest: BODY_B }),
      },
    );
    expect(result).toMatchObject({
      outcome: 'inconclusive',
      reason: 'no-discriminating-difference',
    });
    if (result.outcome !== 'inconclusive') return;
    expect(result.detail).toMatch(/digest-only/i);
    expect(result.detail).toMatch(/containment/i);
  });

  it('contains does not prove on an escaped-only literal', () => {
    // The probe asks for the exact literal `"admin"`; the candidate JSON
    // escapes the quotes, so the exact literal is absent from both bodies.
    const result = differentialOracle.judge(
      { ...probe, expectedDifference: 'contains', expectedLiteral: '"admin"' },
      {
        baseline: withBodyText(transcript({ status: 200, bodyDigest: BODY_A }), '{"role":"user"}'),
        candidate: withBodyText(
          transcript({ status: 200, bodyDigest: BODY_B }),
          '{\\"role\\":\\"admin\\"}',
        ),
      },
    );
    // Not proved: the declared difference did not hold. The bodies differ at
    // byte level only, so the honest verdict is inconclusive, not a negative.
    expect(result.outcome).not.toBe('proved');
    expect(result).toMatchObject({
      outcome: 'inconclusive',
      reason: 'no-discriminating-difference',
    });
  });
});
