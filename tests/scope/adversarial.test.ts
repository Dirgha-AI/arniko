/**
 * The adversarial vector suite for `inScope`.
 *
 * Each vector names one bypass attempt and asserts the exact contract reason.
 * A refusal is only as good as the reason it names: the receipt chain and every
 * downstream audit reads `ScopeReason`, so a deny for the wrong cause is a
 * finding in itself.
 */

import { generateKeyPairSync } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  InMemoryRateCounter,
  createInMemoryRateCounter,
  inScope,
  signMandate,
  type InScopeOptions,
  type ScopeRequest,
  type UnsignedMandate,
} from '../../src/scope/index.js';

const { publicKey, privateKey } = generateKeyPairSync('ed25519');
const spki = publicKey.export({ format: 'der', type: 'spki' });
const publicKeyHex = spki.subarray(spki.length - 32).toString('hex');
const resolveKey = (keyId: string): string | null => (keyId === 'adv-key-1' ? publicKeyHex : null);

const NOW = new Date('2026-06-01T12:00:00.000Z');

function unsigned(overrides: Partial<UnsignedMandate> = {}): UnsignedMandate {
  return {
    version: 1,
    id: 'mandate-adv-1',
    authorisedBy: { name: 'Adversarial Authoriser', keyId: 'adv-key-1' },
    issuedAt: '2026-01-01T00:00:00.000Z',
    notBefore: '2026-01-01T00:00:00.000Z',
    notAfter: '2027-01-01T00:00:00.000Z',
    selectors: [{ kind: 'suffix', value: '*.example.com' }],
    methods: ['GET', 'POST'],
    paths: ['/api/*', '/health'],
    ports: [443, 8443],
    allowInsecure: false,
    blastRadius: 'read-only',
    rateLimitPerMinute: 100,
    ...overrides,
  };
}

function signed(overrides: Partial<UnsignedMandate> = {}) {
  return signMandate(unsigned(overrides), privateKey);
}

function request(overrides: Partial<ScopeRequest> = {}): ScopeRequest {
  return {
    method: 'GET',
    host: 'api.example.com',
    path: '/api/users',
    port: 443,
    insecure: false,
    ...overrides,
  };
}

/** Fresh rate counter per judgement so one vector never spends another's allowance. */
function judge(
  req: Partial<ScopeRequest>,
  mandate = signed(),
  extra: Partial<InScopeOptions> = {},
) {
  return inScope(request(req), mandate, {
    resolveKey,
    now: NOW,
    rateCounter: createInMemoryRateCounter(),
    ...extra,
  });
}

describe('adversarial scope vectors', () => {
  it('suffix confusion: api.example.com.evil.tld is not under *.example.com', () => {
    const verdict = judge({ host: 'api.example.com.evil.tld' });
    expect(verdict).toMatchObject({ decision: 'deny', reason: 'suffix-mismatch' });
  });

  it('apex under wildcard: example.com is not matched by *.example.com', () => {
    const verdict = judge({ host: 'example.com' });
    expect(verdict).toMatchObject({ decision: 'deny', reason: 'suffix-mismatch' });
  });

  it('CIDR boundary in: 10.0.0.255 is inside 10.0.0.0/24', () => {
    const mandate = signed({ selectors: [{ kind: 'cidr', value: '10.0.0.0/24' }] });
    const verdict = judge({ host: '10.0.0.255' }, mandate);
    expect(verdict.decision).toBe('allow');
  });

  it('CIDR boundary out: 10.0.1.0 is outside 10.0.0.0/24', () => {
    const mandate = signed({ selectors: [{ kind: 'cidr', value: '10.0.0.0/24' }] });
    const verdict = judge({ host: '10.0.1.0' }, mandate);
    expect(verdict).toMatchObject({ decision: 'deny', reason: 'cidr-miss' });
  });

  it('upper-case host cannot bypass suffix matching: API.EXAMPLE.COM.EVIL.TLD', () => {
    const verdict = judge({ host: 'API.EXAMPLE.COM.EVIL.TLD' });
    expect(verdict).toMatchObject({ decision: 'deny', reason: 'suffix-mismatch' });
  });

  it('upper-case host folds consistently: API.EXAMPLE.COM is the same host', () => {
    const verdict = judge({ host: 'API.EXAMPLE.COM' });
    expect(verdict.decision).toBe('allow');
  });

  it('trailing dot cannot smuggle a lookalike: api.example.com.evil.tld.', () => {
    const verdict = judge({ host: 'api.example.com.evil.tld.' });
    expect(verdict).toMatchObject({ decision: 'deny', reason: 'suffix-mismatch' });
  });

  it('trailing dot on an apex still refuses: example.com.', () => {
    const verdict = judge({ host: 'example.com.' });
    expect(verdict).toMatchObject({ decision: 'deny', reason: 'suffix-mismatch' });
  });

  it('IPv4-mapped IPv6 literal in a host field is refused, not treated as IPv4', () => {
    const verdict = judge({ host: '::ffff:10.0.0.1' });
    expect(verdict).toMatchObject({ decision: 'deny', reason: 'host-not-listed' });
  });

  it('CRLF in path: /a%0d%0aHost: evil is a smuggled header, not a route', () => {
    const verdict = judge({ path: '/a%0d%0aHost: evil' });
    expect(verdict).toMatchObject({ decision: 'deny', reason: 'path-not-permitted' });
  });

  it('backslash route is refused', () => {
    const verdict = judge({ path: '/api\\..\\health' });
    expect(verdict).toMatchObject({ decision: 'deny', reason: 'path-not-permitted' });
  });

  it('double-encoded route traversal resolves to a dot segment and is refused', () => {
    const verdict = judge({ path: '/api/%252e%252e%252fhealth' });
    expect(verdict).toMatchObject({ decision: 'deny', reason: 'path-not-permitted' });
  });

  it('@ in authority is not read as example.com', () => {
    // `http://example.com@evil.tld/` names evil.tld (the user-info is
    // example.com). In a host field the '@' is not a hostname character at all.
    const embedded = judge({ host: 'example.com@evil.tld', path: '/api/users' });
    expect(embedded).toMatchObject({ decision: 'deny', reason: 'host-not-listed' });

    const target = judge({ host: 'evil.tld', path: '/api/users' });
    expect(target).toMatchObject({ decision: 'deny', reason: 'suffix-mismatch' });
  });

  it('redirect target is judged as its own request and denied when out of scope', () => {
    const start = judge({ path: '/api/start' });
    expect(start.decision).toBe('allow');

    const redirectTarget = judge({ host: 'evil.tld', path: '/api/start' });
    expect(redirectTarget).toMatchObject({ decision: 'deny', reason: 'suffix-mismatch' });
  });

  it('port smuggle: port 80 against an :443-only mandate is refused', () => {
    const verdict = judge({ port: 80 });
    expect(verdict).toMatchObject({ decision: 'deny', reason: 'port-not-permitted' });
  });

  it('port embedded in host is refused rather than splitting :443 off', () => {
    const verdict = judge({ host: 'api.example.com:443' });
    expect(verdict).toMatchObject({ decision: 'deny', reason: 'host-not-listed' });
  });

  it('method case folds: lower-case get is the mandated GET method', () => {
    const verdict = judge({ method: 'get' });
    expect(verdict.decision).toBe('allow');
  });

  it('method case cannot bypass denial: mixed-case delete is still refused', () => {
    const verdict = judge({ method: 'DeLeTe' });
    expect(verdict).toMatchObject({ decision: 'deny', reason: 'method-not-permitted' });
  });
});

describe('rate fairness', () => {
  it('InMemoryRateCounter limit 3, 10 acquires: exactly 3 true, refusals spend nothing', () => {
    const counter = new InMemoryRateCounter();
    const t0 = new Date('2026-06-01T12:00:00.000Z');
    const results: boolean[] = [];
    for (let i = 0; i < 10; i += 1) results.push(counter.acquire('fairness', 3, t0));

    expect(results.filter(Boolean)).toHaveLength(3);
    expect(results.slice(0, 3)).toEqual([true, true, true]);
    expect(results.slice(3)).toEqual([false, false, false, false, false, false, false]);

    // Refused acquires halfway through the window must not be recorded as
    // requests: when the original three age out, three fresh ones are allowed.
    const midWindow = new Date(t0.getTime() + 30_000);
    for (let i = 0; i < 5; i += 1) expect(counter.acquire('fairness', 3, midWindow)).toBe(false);

    const afterWindow = new Date(t0.getTime() + 60_001);
    expect(counter.acquire('fairness', 3, afterWindow)).toBe(true);
    expect(counter.acquire('fairness', 3, afterWindow)).toBe(true);
    expect(counter.acquire('fairness', 3, afterWindow)).toBe(true);
    expect(counter.acquire('fairness', 3, afterWindow)).toBe(false);
  });
});
