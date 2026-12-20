/**
 * Scope vectors: one per way a request must be refused, plus the allows that
 * keep the refusals honest.
 *
 * The mandate is signed with a real Ed25519 key generated in-process, so
 * `verifyMandate` and `inScope` are exercised against `signMandate`'s bytes,
 * not against a stub. Every refusal asserts the exact `ScopeReason` — the
 * reason code is part of the contract with the receipt chain.
 */

import { generateKeyPairSync } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  MandateParseError,
  createInMemoryRateCounter,
  inScope,
  mandateDigest,
  parseMandate,
  signMandate,
  verifyMandate,
  type ScopeRateCounter,
  type UnsignedMandate,
} from '../../src/scope/index.js';

const { publicKey, privateKey } = generateKeyPairSync('ed25519');
const spki = publicKey.export({ format: 'der', type: 'spki' });
const publicKeyHex = spki.subarray(spki.length - 32).toString('hex');

const resolveKey = (keyId: string): string | null => (keyId === 'test-key-1' ? publicKeyHex : null);

const NOW = new Date('2026-06-01T12:00:00.000Z');

function unsigned(overrides: Partial<UnsignedMandate> = {}): UnsignedMandate {
  return {
    version: 1,
    id: 'mandate-test-1',
    authorisedBy: { name: 'Test Authoriser', keyId: 'test-key-1' },
    issuedAt: '2026-01-01T00:00:00.000Z',
    notBefore: '2026-01-01T00:00:00.000Z',
    notAfter: '2027-01-01T00:00:00.000Z',
    selectors: [{ kind: 'suffix', value: '*.example.com' }],
    methods: ['GET', 'POST'],
    paths: ['/api/*', '/health'],
    ports: [443, 8443],
    allowInsecure: false,
    blastRadius: 'read-only',
    rateLimitPerMinute: 60,
    ...overrides,
  };
}

function signed(overrides: Partial<UnsignedMandate> = {}) {
  return signMandate(unsigned(overrides), privateKey);
}

function request(overrides: Parameters<typeof inScope>[0] extends never ? never : Partial<Parameters<typeof inScope>[0]> = {}) {
  return {
    method: 'GET',
    host: 'api.example.com',
    path: '/api/users',
    port: 443,
    insecure: false,
    ...overrides,
  };
}

const opts = { resolveKey, now: NOW };

describe('allow', () => {
  it('allows a subdomain under a suffix selector and names the mandate digest', () => {
    const mandate = signed();
    const verdict = inScope(request(), mandate, opts);
    expect(verdict).toEqual({ decision: 'allow', mandateDigest: mandateDigest(unsigned()) });
  });

  it('verifies a well-signed mandate', () => {
    const verification = verifyMandate(signed(), { resolveKey });
    expect(verification).toEqual({
      valid: true,
      failures: [],
      digest: mandateDigest(unsigned()),
    });
  });

  it('verifies regardless of JSON key order (canonical form)', () => {
    const mandate = signed();
    // Reverse the key order of the object and of its nested objects without
    // filtering keys (a JSON.stringify replacer array would drop nested keys).
    const rev = (o: Record<string, unknown>): Record<string, unknown> =>
      Object.fromEntries(Object.entries(o).reverse().map(([k, v]) => {
        if (v && typeof v === 'object' && !Array.isArray(v)) return [k, rev(v as Record<string, unknown>)];
        if (Array.isArray(v)) return [k, v.map((e) => (e && typeof e === 'object' ? rev(e as Record<string, unknown>) : e))];
        return [k, v];
      }));
    const parsed = parseMandate(JSON.parse(JSON.stringify(rev(mandate as unknown as Record<string, unknown>))));
    expect(verifyMandate(parsed, { resolveKey }).valid).toBe(true);
    expect(verifyMandate(parsed, { resolveKey }).digest).toBe(mandateDigest(unsigned()));
  });

  it('allows a deep subdomain under the suffix', () => {
    expect(inScope(request({ host: 'a.b.example.com' }), signed(), opts).decision).toBe('allow');
  });
});

describe('host and suffix refusals', () => {
  it('refuses host-suffix confusion: api.example.com.evil.tld is not under *.example.com', () => {
    const verdict = inScope(request({ host: 'api.example.com.evil.tld' }), signed(), opts);
    expect(verdict).toMatchObject({ decision: 'deny', reason: 'suffix-mismatch' });
  });

  it('refuses the apex under a wildcard suffix: example.com is not under *.example.com', () => {
    const verdict = inScope(request({ host: 'example.com' }), signed(), opts);
    expect(verdict).toMatchObject({ decision: 'deny', reason: 'suffix-mismatch' });
  });

  it('refuses an unlisted host under a host-only mandate', () => {
    const mandate = signed({ selectors: [{ kind: 'host', value: 'api.example.com' }] });
    const verdict = inScope(request({ host: 'other.example.org' }), mandate, opts);
    expect(verdict).toMatchObject({ decision: 'deny', reason: 'host-not-listed' });
  });

  it('refuses a lookalike with the mandated host as a prefix label', () => {
    const mandate = signed({ selectors: [{ kind: 'host', value: 'api.example.com' }] });
    const verdict = inScope(request({ host: 'api.example.com.evil.tld' }), mandate, opts);
    expect(verdict).toMatchObject({ decision: 'deny', reason: 'host-not-listed' });
  });
});

describe('CIDR boundaries', () => {
  const mandate = () => signed({ selectors: [{ kind: 'cidr', value: '10.0.0.0/24' }] });

  it('allows 10.0.0.255, the last address inside 10.0.0.0/24', () => {
    expect(inScope(request({ host: '10.0.0.255' }), mandate(), opts).decision).toBe('allow');
  });

  it('allows 10.0.0.0, the network address inside 10.0.0.0/24', () => {
    expect(inScope(request({ host: '10.0.0.0' }), mandate(), opts).decision).toBe('allow');
  });

  it('refuses 11.0.0.1, outside 10.0.0.0/24', () => {
    const verdict = inScope(request({ host: '11.0.0.1' }), mandate(), opts);
    expect(verdict).toMatchObject({ decision: 'deny', reason: 'cidr-miss' });
  });

  it('refuses 10.0.1.0, one network past 10.0.0.0/24', () => {
    const verdict = inScope(request({ host: '10.0.1.0' }), mandate(), opts);
    expect(verdict).toMatchObject({ decision: 'deny', reason: 'cidr-miss' });
  });

  it('refuses a DNS name against a CIDR-only mandate', () => {
    const verdict = inScope(request({ host: 'api.example.com' }), mandate(), opts);
    expect(verdict).toMatchObject({ decision: 'deny', reason: 'cidr-miss' });
  });
});

describe('window refusals', () => {
  it('refuses a request before notBefore', () => {
    const verdict = inScope(request(), signed(), { resolveKey, now: new Date('2025-12-31T00:00:00.000Z') });
    expect(verdict).toMatchObject({ decision: 'deny', reason: 'window-not-started' });
  });

  it('refuses a request at notAfter (the window is half-open)', () => {
    const verdict = inScope(request(), signed(), { resolveKey, now: new Date('2027-01-01T00:00:00.000Z') });
    expect(verdict).toMatchObject({ decision: 'deny', reason: 'window-expired' });
  });

  it('refuses a request after the window closes', () => {
    const verdict = inScope(request(), signed(), { resolveKey, now: new Date('2027-06-01T00:00:00.000Z') });
    expect(verdict).toMatchObject({ decision: 'deny', reason: 'window-expired' });
  });
});

describe('method, port, path and scheme refusals', () => {
  it('refuses a method the mandate does not list', () => {
    const verdict = inScope(request({ method: 'DELETE' }), signed(), opts);
    expect(verdict).toMatchObject({ decision: 'deny', reason: 'method-not-permitted' });
  });

  it('refuses a port the mandate does not list', () => {
    const verdict = inScope(request({ port: 80 }), signed(), opts);
    expect(verdict).toMatchObject({ decision: 'deny', reason: 'port-not-permitted' });
  });

  it('refuses a path the mandate does not cover', () => {
    const verdict = inScope(request({ path: '/admin' }), signed(), opts);
    expect(verdict).toMatchObject({ decision: 'deny', reason: 'path-not-permitted' });
  });

  it('refuses a traversal path even though its prefix is mandated', () => {
    const verdict = inScope(request({ path: '/api/../health' }), signed(), opts);
    expect(verdict).toMatchObject({ decision: 'deny', reason: 'path-not-permitted' });
  });

  it('refuses encoded traversal in the request path', () => {
    const verdict = inScope(request({ path: '/api/%2e%2e/health' }), signed(), opts);
    expect(verdict).toMatchObject({ decision: 'deny', reason: 'path-not-permitted' });
  });

  it('refuses double-encoded traversal - decoded once it still hides a dot segment', () => {
    const verdict = inScope(request({ path: '/api/%252e%252e%252fhealth' }), signed(), opts);
    expect(verdict).toMatchObject({ decision: 'deny', reason: 'path-not-permitted' });
  });

  it('refuses a mixed-encoding dot segment', () => {
    const verdict = inScope(request({ path: '/api/%2e./health' }), signed(), opts);
    expect(verdict).toMatchObject({ decision: 'deny', reason: 'path-not-permitted' });
  });

  it('refuses encoded backslash traversal', () => {
    const verdict = inScope(request({ path: '/api/%5c..%5chealth' }), signed(), opts);
    expect(verdict).toMatchObject({ decision: 'deny', reason: 'path-not-permitted' });
  });

  it('allows an ordinary percent-encoded path with no traversal', () => {
    const verdict = inScope(request({ path: '/api/users/john%20doe' }), signed(), opts);
    expect(verdict.decision).toBe('allow');
  });

  it('allows a traversal-looking payload in the query: scope judges the route, the query is data', () => {
    const verdict = inScope(request({ path: '/api/files?name=..%2f..%2fsecret.txt' }), signed(), opts);
    expect(verdict.decision).toBe('allow');
  });

  it('still refuses traversal in the route itself', () => {
    const verdict = inScope(request({ path: '/api/..%2f..%2fsecret.txt' }), signed(), opts);
    expect(verdict).toMatchObject({ decision: 'deny', reason: 'path-not-permitted' });
  });

  it('refuses plain HTTP when the mandate forbids insecure schemes', () => {
    const verdict = inScope(request({ insecure: true }), signed(), opts);
    expect(verdict).toMatchObject({ decision: 'deny', reason: 'insecure-forbidden' });
  });

  it('allows plain HTTP when the mandate permits it', () => {
    const mandate = signed({ allowInsecure: true, ports: [80] });
    expect(inScope(request({ insecure: true, port: 80 }), mandate, opts).decision).toBe('allow');
  });
});

describe('mandate trust refusals', () => {
  it('refuses a mandate whose signed content was altered after signing', () => {
    const tampered = { ...signed(), ports: [443, 22] };
    expect(verifyMandate(tampered, { resolveKey })).toEqual({
      valid: false,
      failures: ['mandate-unverified'],
    });
    expect(inScope(request({ port: 22 }), tampered, opts)).toMatchObject({
      decision: 'deny',
      reason: 'mandate-unverified',
    });
  });

  it('fails closed with the default resolver (no trusted keys)', () => {
    const mandate = signed();
    expect(verifyMandate(mandate).valid).toBe(false);
    expect(inScope(request(), mandate, { now: NOW })).toMatchObject({
      decision: 'deny',
      reason: 'mandate-unverified',
    });
  });

  it('fails closed when the resolver does not know the keyId', () => {
    const mandate = signed();
    expect(verifyMandate(mandate, { resolveKey: () => null }).valid).toBe(false);
    expect(inScope(request(), mandate, { resolveKey: () => undefined, now: NOW })).toMatchObject({
      decision: 'deny',
      reason: 'mandate-unverified',
    });
  });

  it('refuses a revoked mandate', () => {
    const verdict = inScope(request(), signed(), { ...opts, revokedMandateIds: ['mandate-test-1'] });
    expect(verdict).toMatchObject({ decision: 'deny', reason: 'mandate-revoked' });
  });

  it('refuses an availability-affecting mandate without quorum', () => {
    const mandate = signed({ blastRadius: 'availability-affecting' });
    expect(inScope(request(), mandate, opts)).toMatchObject({
      decision: 'deny',
      reason: 'destructive-without-quorum',
    });
    expect(
      inScope(request(), mandate, { ...opts, quorumApprovals: ['approver-a', 'approver-b'] }).decision,
    ).toBe('allow');
  });
});

describe('rate limiting', () => {
  it('refuses the request that exceeds the per-minute allowance (injected counter)', () => {
    const mandate = signed({ id: 'mandate-rate-1', rateLimitPerMinute: 2 });
    const counter = createInMemoryRateCounter();
    const withCounter = { ...opts, rateCounter: counter };
    expect(inScope(request(), mandate, withCounter).decision).toBe('allow');
    expect(inScope(request(), mandate, withCounter).decision).toBe('allow');
    expect(inScope(request(), mandate, withCounter)).toMatchObject({
      decision: 'deny',
      reason: 'rate-exceeded',
    });
  });

  it('does not spend allowance on requests refused for other reasons', () => {
    const mandate = signed({ id: 'mandate-rate-2', rateLimitPerMinute: 1 });
    const counter = createInMemoryRateCounter();
    const withCounter = { ...opts, rateCounter: counter };
    expect(inScope(request({ method: 'DELETE' }), mandate, withCounter).decision).toBe('deny');
    expect(inScope(request(), mandate, withCounter).decision).toBe('allow');
  });

  it('honours a pluggable counter implementation', () => {
    const calls: Array<[string, number]> = [];
    const counter: ScopeRateCounter = {
      acquire: (key, limit) => {
        calls.push([key, limit]);
        return false;
      },
    };
    const verdict = inScope(request(), signed({ id: 'mandate-rate-3' }), { ...opts, rateCounter: counter });
    expect(verdict).toMatchObject({ decision: 'deny', reason: 'rate-exceeded' });
    expect(calls).toEqual([['mandate-rate-3', 60]]);
  });
});

describe('parse refusals (nameable reasons)', () => {
  const refuse = (doc: unknown): string => {
    try {
      parseMandate(doc);
    } catch (error) {
      expect(error).toBeInstanceOf(MandateParseError);
      return (error as MandateParseError).issues.join('; ');
    }
    throw new Error('expected parseMandate to refuse');
  };

  it('refuses a bare * selector as wildcard overreach', () => {
    const doc = { ...unsigned(), selectors: [{ kind: 'suffix', value: '*' }], signature: 'a'.repeat(128) };
    expect(refuse(doc)).toMatch(/bare '\*'.*overreach/);
  });

  it('refuses a one-label suffix (*.com)', () => {
    const doc = { ...unsigned(), selectors: [{ kind: 'suffix', value: '*.com' }], signature: 'a'.repeat(128) };
    expect(refuse(doc)).toMatch(/at least two labels/);
  });

  it('refuses a CIDR with host bits set (10.0.0.5/24)', () => {
    const doc = { ...unsigned(), selectors: [{ kind: 'cidr', value: '10.0.0.5/24' }], signature: 'a'.repeat(128) };
    expect(refuse(doc)).toMatch(/not a canonical IPv4 CIDR/);
  });

  it('refuses 0.0.0.0/0 as wildcard overreach', () => {
    const doc = { ...unsigned(), selectors: [{ kind: 'cidr', value: '0.0.0.0/0' }], signature: 'a'.repeat(128) };
    expect(refuse(doc)).toMatch(/matches every IPv4 address/);
  });

  it('refuses an unknown top-level field', () => {
    const doc = { ...unsigned(), unexpected: true, signature: 'a'.repeat(128) };
    expect(refuse(doc)).toMatch(/\/unexpected: unknown field/);
  });

  it('refuses a bad type with the field named', () => {
    const doc = { ...unsigned(), rateLimitPerMinute: 'fast', signature: 'a'.repeat(128) };
    expect(refuse(doc)).toMatch(/\/rateLimitPerMinute: expected an integer/);
  });

  it('refuses an unsupported version', () => {
    const doc = { ...unsigned(), version: 2, signature: 'a'.repeat(128) };
    expect(refuse(doc)).toMatch(/\/version: expected 1/);
  });

  it('refuses an inverted window', () => {
    const doc = {
      ...unsigned(),
      notBefore: '2027-01-01T00:00:00.000Z',
      notAfter: '2026-01-01T00:00:00.000Z',
      signature: 'a'.repeat(128),
    };
    expect(refuse(doc)).toMatch(/window is empty or inverted/);
  });

  it('refuses a * method as wildcard overreach', () => {
    const doc = { ...unsigned(), methods: ['*'], signature: 'a'.repeat(128) };
    expect(refuse(doc)).toMatch(/bare '\*' permits every method/);
  });

  it('accepts a JSON string as well as a parsed value', () => {
    const mandate = signed();
    const parsed = parseMandate(JSON.stringify(mandate));
    expect(parsed.id).toBe(mandate.id);
    expect(verifyMandate(parsed, { resolveKey }).valid).toBe(true);
  });
});
