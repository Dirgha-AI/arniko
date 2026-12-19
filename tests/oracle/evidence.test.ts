/**
 * The evidence builder: canonical digest, verification, tamper detection and
 * replay-command redaction.
 *
 * The tamper cases are the point of the module: a record whose transcript,
 * digest, oracle or scope verdicts were edited after it was built must fail
 * verification with the reason named, and a replay command that still carries
 * a credential must fail rather than be trusted.
 */

import { describe, expect, it } from 'vitest';
import {
  buildEvidence,
  digestBody,
  redactReplayCommand,
  transcriptDigest,
  unredactedSecrets,
  verifyEvidence,
} from '../../src/oracle/evidence.js';
import type { DynamicEvidence, Transcript } from '../../src/oracle/types.js';
import type { ScopeVerdict } from '../../src/scope/types.js';

const ALLOW: ScopeVerdict = { decision: 'allow', mandateDigest: 'sha256:' + 'a'.repeat(64) };
const DENY: ScopeVerdict = { decision: 'deny', reason: 'host-not-listed', detail: 'api.example.com is not in the mandate' };

/** A realistic curl line carrying a bearer token, a session cookie, an API key, basic-auth credentials and a query token. */
const SECRET_CURL =
  'curl -s -X GET "https://api.example.com/v1/orders/42" ' +
  '-H "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyLTQyIn0.signaturepart" ' +
  '-H "Cookie: sessionid=abc123def456; theme=dark" ' +
  '-H "X-Api-Key: sk-live-1234567890" ' +
  '--cookie "sessionid=abc123def456" ' +
  '-u alice:hunter2secret ' +
  '"https://alice:hunter2secret@api.example.com/v1/orders/42?access_token=tok_999888777&format=json"';

const SECRETS = [
  'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyLTQyIn0.signaturepart',
  'abc123def456',
  'sk-live-1234567890',
  'alice:hunter2secret',
  'hunter2secret',
  'tok_999888777',
] as const;

function transcript(overrides: Partial<Transcript> = {}): Transcript {
  return {
    request: {
      method: 'GET',
      url: 'https://api.example.com/v1/orders/42',
      headers: { accept: 'application/json' },
    },
    response: { status: 200, headers: { 'content-type': 'application/json' }, bodyDigest: digestBody('{"order":42}') },
    evidenceRef: 'ev-0001',
    ...overrides,
  };
}

function build(overrides: Partial<Parameters<typeof buildEvidence>[0]> = {}): DynamicEvidence {
  return buildEvidence({
    oracle: 'canary',
    transcripts: [transcript()],
    replayCommand: SECRET_CURL,
    scopeVerdicts: [ALLOW],
    executedAt: '2026-12-19T06:00:00.000Z',
    ...overrides,
  });
}

describe('digestBody', () => {
  it('is sha256 over the body bytes, in the repo digest spelling', () => {
    // sha256("") — an independently known constant, not this module's own output.
    expect(digestBody('')).toBe('sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
    expect(digestBody('abc')).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(digestBody(new Uint8Array([97, 98, 99]))).toBe(digestBody('abc'));
  });
});

describe('transcriptDigest', () => {
  it('is deterministic over the same transcripts regardless of key insertion order', () => {
    const a = transcript();
    const b: Transcript = {
      evidenceRef: a.evidenceRef,
      response: { bodyDigest: a.response.bodyDigest, headers: { 'content-type': 'application/json' }, status: 200 },
      request: { headers: { accept: 'application/json' }, url: a.request.url, method: a.request.method },
    };
    expect(transcriptDigest('canary', [b])).toBe(transcriptDigest('canary', [a]));
  });

  it('changes when the oracle or any transcript field changes', () => {
    const base = transcriptDigest('canary', [transcript()]);
    expect(transcriptDigest('differential', [transcript()])).not.toBe(base);
    expect(
      transcriptDigest('canary', [
        transcript({ response: { status: 500, headers: {}, bodyDigest: digestBody('{"order":42}') } }),
      ]),
    ).not.toBe(base);
    expect(transcriptDigest('canary', [transcript(), transcript()])).not.toBe(base);
  });
});

describe('buildEvidence', () => {
  it('assembles evidence whose digest verifies', () => {
    const evidence = build();
    expect(evidence.oracle).toBe('canary');
    expect(evidence.transcriptDigest).toBe(transcriptDigest('canary', evidence.transcripts));
    expect(evidence.transcriptDigest).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(evidence.executedAt).toBe('2026-12-19T06:00:00.000Z');
    const verdict = verifyEvidence(evidence);
    expect(verdict.ok).toBe(true);
    if (!verdict.ok) return;
    expect(verdict.transcriptDigest).toBe(evidence.transcriptDigest);
  });

  it('stores a redacted replay command', () => {
    const evidence = build();
    for (const secret of SECRETS) expect(evidence.replayCommand).not.toContain(secret);
    expect(evidence.replayCommand).toContain('<redacted>');
  });

  it('sanitises credential headers in the stored transcripts before digesting', () => {
    const evidence = build({
      transcripts: [
        transcript({
          request: {
            method: 'GET',
            url: 'https://api.example.com/v1/orders/42',
            headers: { Authorization: 'Bearer sekret-token', 'X-Custom': 'keep-me', accept: 'application/json' },
          },
          response: {
            status: 200,
            headers: { 'Set-Cookie': 'sessionid=abc123def456', 'content-type': 'application/json' },
            bodyDigest: digestBody('{"order":42}'),
          },
        }),
      ],
    });
    const [stored] = evidence.transcripts;
    expect(stored?.request.headers.Authorization).toBe('<redacted>');
    expect(stored?.request.headers['X-Custom']).toBe('keep-me');
    expect(stored?.response.headers['Set-Cookie']).toBe('<redacted>');
    expect(JSON.stringify(evidence)).not.toContain('sekret-token');
    expect(JSON.stringify(evidence)).not.toContain('abc123def456');
    expect(verifyEvidence(evidence).ok).toBe(true);
  });

  it('does not alias the caller’s transcript array', () => {
    const input = [transcript()];
    const evidence = build({ transcripts: input });
    input.push(transcript());
    expect(evidence.transcripts).toHaveLength(1);
  });

  it.each([
    ['no transcripts', { transcripts: [] as readonly Transcript[] }, /at least one transcript/],
    ['an empty replay command', { replayCommand: '   ' }, /replay command/],
    ['a bad executedAt', { executedAt: 'not-a-date' }, /executedAt/],
    [
      'a response bodyDigest that is not a digest',
      { transcripts: [transcript({ response: { status: 200, headers: {}, bodyDigest: 'raw-body' } })] },
      /bodyDigest is not a sha256 digest/,
    ],
    [
      'a transcript with no evidenceRef',
      { transcripts: [transcript({ evidenceRef: '  ' })] },
      /evidenceRef is empty/,
    ],
    [
      'a non-HTTP status',
      { transcripts: [transcript({ response: { status: 999, headers: {}, bodyDigest: digestBody('x') } })] },
      /not an HTTP status/,
    ],
  ])('refuses %s', (_label, overrides, pattern) => {
    expect(() => build(overrides)).toThrow(pattern);
  });

  it('refuses evidence resting on a denied scope verdict', () => {
    expect(() => build({ scopeVerdicts: [ALLOW, DENY] })).toThrow(/denied a request/);
    expect(() => build({ scopeVerdicts: [DENY] })).toThrow(/denied a request/);
  });

  it('refuses evidence no verdict allows', () => {
    expect(() => build({ scopeVerdicts: [] })).toThrow(/no scope verdict allows/);
  });
});

describe('verifyEvidence: tamper cases', () => {
  it('fails when a transcript was edited after the digest was taken', () => {
    const evidence = build();
    const tampered: DynamicEvidence = {
      ...evidence,
      transcripts: [
        transcript({ response: { status: 403, headers: {}, bodyDigest: digestBody('{"order":42}') } }),
      ],
    };
    const verdict = verifyEvidence(tampered);
    expect(verdict.ok).toBe(false);
    if (verdict.ok) return;
    expect(verdict.reason).toBe('digest-mismatch');
    expect(verdict.detail).toContain('changed after it was built');
  });

  it('fails when the recorded digest was edited', () => {
    const evidence = build();
    const verdict = verifyEvidence({ ...evidence, transcriptDigest: 'sha256:' + 'b'.repeat(64) });
    expect(verdict.ok).toBe(false);
    if (verdict.ok) return;
    expect(verdict.reason).toBe('digest-mismatch');
  });

  it('fails when the oracle kind was swapped', () => {
    const evidence = build();
    const verdict = verifyEvidence({ ...evidence, oracle: 'differential' });
    expect(verdict.ok).toBe(false);
    if (verdict.ok) return;
    expect(verdict.reason).toBe('digest-mismatch');
  });

  it('fails on a malformed digest rather than comparing strings', () => {
    const evidence = build();
    const verdict = verifyEvidence({ ...evidence, transcriptDigest: 'sha256:not-hex' });
    expect(verdict.ok).toBe(false);
    if (verdict.ok) return;
    expect(verdict.reason).toBe('digest-malformed');
  });

  it('fails when the scope verdicts were replaced with a deny, even though the digest still matches', () => {
    const evidence = build();
    const verdict = verifyEvidence({ ...evidence, scopeVerdicts: [DENY] });
    expect(verdict.ok).toBe(false);
    if (verdict.ok) return;
    expect(verdict.reason).toBe('scope-denied');
  });

  it('fails when no scope verdict allows the requests', () => {
    const evidence = build();
    const verdict = verifyEvidence({ ...evidence, scopeVerdicts: [] });
    expect(verdict.ok).toBe(false);
    if (verdict.ok) return;
    expect(verdict.reason).toBe('scope-not-allowed');
  });

  it('fails when a stored transcript carries a credential header', () => {
    const evidence = build();
    const tampered: DynamicEvidence = {
      ...evidence,
      transcripts: [
        transcript({
          request: {
            method: 'GET',
            url: 'https://api.example.com/v1/orders/42',
            headers: { Authorization: 'Bearer sekret-token' },
          },
        }),
      ],
    };
    const verdict = verifyEvidence(tampered);
    expect(verdict.ok).toBe(false);
    if (verdict.ok) return;
    expect(verdict.reason).toBe('transcript-carries-secret');
    expect(verdict.detail).not.toContain('sekret-token');
  });

  it('fails when the replay command was replaced with one carrying secrets, without printing them', () => {
    const evidence = build();
    const verdict = verifyEvidence({ ...evidence, replayCommand: SECRET_CURL });
    expect(verdict.ok).toBe(false);
    if (verdict.ok) return;
    expect(verdict.reason).toBe('replay-command-unredacted');
    expect(verdict.detail).toContain('authorization-header');
    expect(verdict.detail).toContain('cookie-header');
    for (const secret of SECRETS) expect(verdict.detail).not.toContain(secret);
  });

  it('fails when the replay command was removed', () => {
    const evidence = build();
    const verdict = verifyEvidence({ ...evidence, replayCommand: '' });
    expect(verdict.ok).toBe(false);
    if (verdict.ok) return;
    expect(verdict.reason).toBe('replay-command-missing');
  });

  it('fails on evidence with no transcripts', () => {
    const evidence = build();
    const verdict = verifyEvidence({ ...evidence, transcripts: [] });
    expect(verdict.ok).toBe(false);
    if (verdict.ok) return;
    expect(verdict.reason).toBe('no-transcripts');
  });
});

describe('redactReplayCommand', () => {
  it('removes the Authorization bearer token and the session cookie from a realistic curl line', () => {
    const redacted = redactReplayCommand(SECRET_CURL);
    for (const secret of SECRETS) expect(redacted).not.toContain(secret);
    expect(redacted).toContain('Authorization: <redacted>');
    expect(redacted).toContain('Cookie: <redacted>');
    expect(redacted).toContain('X-Api-Key: <redacted>');
    expect(redacted).toContain('https://api.example.com/v1/orders/42');
    expect(redacted).toContain('format=json');
    expect(redacted.split('<redacted>').length - 1).toBeGreaterThanOrEqual(5);
    expect(unredactedSecrets(redacted)).toEqual([]);
  });

  it('names every kind of secret still present in an unredacted command', () => {
    const kinds = unredactedSecrets(SECRET_CURL);
    expect(kinds).toContain('authorization-header');
    expect(kinds).toContain('cookie-header');
    expect(kinds).toContain('api-key-header');
    expect(kinds).toContain('user-credentials');
    expect(kinds).toContain('cookie-flag');
    expect(kinds).toContain('url-userinfo');
    expect(kinds).toContain('query-credential');
  });

  it('leaves a command with nothing secret in it untouched', () => {
    const clean = 'curl -s -X GET https://api.example.com/health -H "Accept: application/json"';
    expect(redactReplayCommand(clean)).toBe(clean);
    expect(unredactedSecrets(clean)).toEqual([]);
  });

  it('is idempotent', () => {
    const once = redactReplayCommand(SECRET_CURL);
    expect(redactReplayCommand(once)).toBe(once);
  });

  it('redacts a bare bearer token outside a header', () => {
    expect(redactReplayCommand('curl -H "Authorization: Bearer abcdef123456" https://x.test/')).not.toContain('abcdef123456');
    expect(redactReplayCommand('some Bearer abcdef123456 here')).toBe('some Bearer <redacted> here');
  });
});
