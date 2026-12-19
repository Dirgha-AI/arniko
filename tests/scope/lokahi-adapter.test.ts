/**
 * The optional Lokahi scope adapter.
 *
 * Three things are pinned here: the closed vocabularies it accepts, the
 * fail-closed translation of every answer shape (including absent, throwing
 * and garbled services), and the standalone default -- `inScope` answers
 * exactly as before when no adapter is supplied.
 */

import { generateKeyPairSync } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  LOKAHI_ACTION_CLASSES,
  LOKAHI_OUTCOMES,
  LOKAHI_RESOURCE_TYPES,
  consultLokahiScope,
  type LokahiActionClass,
  type LokahiPolicyConsult,
  type LokahiResourceType,
  type LokahiScopeDecision,
  type LokahiScopeQuery,
} from '../../src/scope/lokahi.js';
import {
  inScope,
  mandateDigest,
  signMandate,
  type ScopeRequest,
  type ScopeVerdict,
  type UnsignedMandate,
} from '../../src/scope/index.js';

const REQUEST: ScopeRequest = {
  method: 'GET',
  host: 'api.example.com',
  path: '/api/users',
  port: 443,
  insecure: false,
};

const ALLOW: LokahiScopeDecision = {
  outcome: 'ALLOW',
  mandateDigest: 'sha256:mandate-1',
};

function answering(value: unknown): LokahiPolicyConsult {
  return () => value as LokahiScopeDecision;
}

async function judge(
  consult: LokahiPolicyConsult | undefined,
  actionClass: LokahiActionClass = 'recon',
  resourceType: LokahiResourceType = 'request',
): Promise<ScopeVerdict> {
  return consultLokahiScope(REQUEST, actionClass, consult, { resourceType });
}

function expectDeny(verdict: ScopeVerdict, reason: string): void {
  expect(verdict.decision).toBe('deny');
  if (verdict.decision === 'deny') expect(verdict.reason).toBe(reason);
}

describe('the vocabulary', () => {
  it('names the three resource types', () => {
    expect(LOKAHI_RESOURCE_TYPES).toEqual(['target', 'request', 'rate']);
  });

  it('names the three action classes', () => {
    expect(LOKAHI_ACTION_CLASSES).toEqual(['recon', 'exploit', 'destructive']);
  });

  it('names Lokahi\'s four outcomes', () => {
    expect(LOKAHI_OUTCOMES).toEqual(['ALLOW', 'FORBIDDEN', 'REFUSED', 'NOT_APPLICABLE']);
  });
});

describe('the degrade table', () => {
  it('denies when no scope service is supplied', async () => {
    const verdict = await judge(undefined);
    expectDeny(verdict, 'mandate-unverified');
    if (verdict.decision === 'deny') expect(verdict.detail).toMatch(/absent/);
  });

  it('denies when the consult is not a function', async () => {
    const verdict = await consultLokahiScope(REQUEST, 'recon', 'nope' as unknown as LokahiPolicyConsult);
    expectDeny(verdict, 'mandate-unverified');
  });

  it('denies when the service throws', async () => {
    const verdict = await judge(() => {
      throw new Error('connection refused');
    });
    expectDeny(verdict, 'mandate-unverified');
    if (verdict.decision === 'deny') expect(verdict.detail).toMatch(/connection refused/);
  });

  it('denies when the service rejects', async () => {
    const verdict = await judge(async () => {
      throw new Error('timeout');
    });
    expectDeny(verdict, 'mandate-unverified');
  });

  it('denies every unreadable answer', async () => {
    const answers: unknown[] = [
      null,
      undefined,
      {},
      [],
      'ALLOW',
      { outcome: 'MAYBE' },
      { outcome: 'allow' },
      { outcome: 'ALLOW', mandateDigest: 7 },
      { outcome: 'ALLOW', reason: { code: 'x' } },
    ];
    for (const answer of answers) {
      const verdict = await judge(answering(answer));
      expectDeny(verdict, 'mandate-unverified');
    }
  });
});

describe('allow', () => {
  it('allows with the mandate digest the service named', async () => {
    expect(await judge(answering(ALLOW))).toEqual({
      decision: 'allow',
      mandateDigest: 'sha256:mandate-1',
    });
  });

  it('trims the digest it carries', async () => {
    expect(await judge(answering({ outcome: 'ALLOW', mandateDigest: '  sha256:x  ' }))).toEqual({
      decision: 'allow',
      mandateDigest: 'sha256:x',
    });
  });

  it('denies an allow that names no mandate digest', async () => {
    expectDeny(await judge(answering({ outcome: 'ALLOW' })), 'mandate-unverified');
    expectDeny(await judge(answering({ outcome: 'ALLOW', mandateDigest: '   ' })), 'mandate-unverified');
  });

  it('denies an allow-shaped answer carrying a quorum reason', async () => {
    expectDeny(
      await judge(answering({ outcome: 'ALLOW', mandateDigest: 'd', reason: 'insufficient_disjoint_consent' })),
      'destructive-without-quorum',
    );
  });

  it('denies an allow-shaped answer carrying a rate reason', async () => {
    expectDeny(
      await judge(answering({ outcome: 'ALLOW', mandateDigest: 'd', reason: 'rate_exceeded' })),
      'rate-exceeded',
    );
  });

  it('denies an allow-shaped answer carrying an unavailable reason', async () => {
    expectDeny(
      await judge(answering({ outcome: 'ALLOW', mandateDigest: 'd', reason: 'scope_service_unavailable' })),
      'mandate-unverified',
    );
  });
});

describe('mapping a deny onto the closed reason list', () => {
  it('maps every quorum reason to destructive-without-quorum', async () => {
    for (const reason of ['destructive_without_quorum', 'insufficient_disjoint_consent', 'non_response', 'quorum_not_met']) {
      expectDeny(await judge(answering({ outcome: 'FORBIDDEN', reason })), 'destructive-without-quorum');
    }
  });

  it('maps every rate reason to rate-exceeded', async () => {
    for (const reason of ['rate_exceeded', 'rate_limit_exceeded', 'sequence_cap_exceeded']) {
      expectDeny(await judge(answering({ outcome: 'FORBIDDEN', reason })), 'rate-exceeded');
    }
  });

  it('maps an unavailable service to mandate-unverified', async () => {
    for (const reason of ['scope_service_absent', 'scope_service_unavailable', 'mandate_unverified', 'unavailable', 'error', 'timeout']) {
      expectDeny(await judge(answering({ outcome: 'REFUSED', reason })), 'mandate-unverified');
    }
  });

  it('passes a closed reason through, in snake or kebab case', async () => {
    const cases: Array<[string, string]> = [
      ['host_not_listed', 'host-not-listed'],
      ['suffix_mismatch', 'suffix-mismatch'],
      ['cidr_miss', 'cidr-miss'],
      ['method_not_permitted', 'method-not-permitted'],
      ['path_not_permitted', 'path-not-permitted'],
      ['port_not_permitted', 'port-not-permitted'],
      ['insecure_forbidden', 'insecure-forbidden'],
      ['window_expired', 'window-expired'],
      ['window_not_started', 'window-not-started'],
      ['mandate_revoked', 'mandate-revoked'],
      ['host-not-listed', 'host-not-listed'],
    ];
    for (const [reason, expected] of cases) {
      expectDeny(await judge(answering({ outcome: 'FORBIDDEN', reason })), expected);
    }
  });

  it('never guesses: an unknown reason is a mandate refusal', async () => {
    expectDeny(await judge(answering({ outcome: 'FORBIDDEN', reason: 'made_up' })), 'mandate-unverified');
  });

  it('treats NOT_APPLICABLE as a denial, not permission', async () => {
    expectDeny(await judge(answering({ outcome: 'NOT_APPLICABLE' })), 'mandate-unverified');
  });

  it('treats a reasonless deny as a mandate refusal', async () => {
    expectDeny(await judge(answering({ outcome: 'FORBIDDEN' })), 'mandate-unverified');
  });

  it('keeps the detail the service gave, or names the outcome', async () => {
    const withDetail = await judge(answering({ outcome: 'FORBIDDEN', reason: 'host_not_listed', detail: 'api.example.com is not listed' }));
    if (withDetail.decision === 'deny') expect(withDetail.detail).toBe('api.example.com is not listed');
    const without = await judge(answering({ outcome: 'FORBIDDEN', reason: 'host_not_listed' }));
    if (without.decision === 'deny') expect(without.detail).toMatch(/FORBIDDEN.*host_not_listed/);
  });
});

describe('the rate resource', () => {
  it('reads a bare deny as rate-exceeded', async () => {
    expectDeny(await judge(answering({ outcome: 'FORBIDDEN' }), 'recon', 'rate'), 'rate-exceeded');
  });

  it('does not read an unavailable service as a rate denial', async () => {
    expectDeny(
      await judge(answering({ outcome: 'REFUSED', reason: 'scope_service_unavailable' }), 'recon', 'rate'),
      'mandate-unverified',
    );
  });

  it('keeps NOT_APPLICABLE honest on the rate resource', async () => {
    expectDeny(await judge(answering({ outcome: 'NOT_APPLICABLE' }), 'recon', 'rate'), 'mandate-unverified');
  });
});

describe('the query', () => {
  it('carries the request, the action class and the default resource type', async () => {
    let seen: LokahiScopeQuery | undefined;
    const consult: LokahiPolicyConsult = (query) => {
      seen = query;
      return ALLOW;
    };
    await consultLokahiScope(REQUEST, 'exploit', consult);
    expect(seen?.request).toBe(REQUEST);
    expect(seen?.actionClass).toBe('exploit');
    expect(seen?.resourceType).toBe('request');
  });

  it('passes each declared resource type through', async () => {
    for (const resourceType of LOKAHI_RESOURCE_TYPES) {
      let seen: LokahiResourceType | undefined;
      await consultLokahiScope(REQUEST, 'recon', (query) => {
        seen = query.resourceType;
        return ALLOW;
      }, { resourceType });
      expect(seen).toBe(resourceType);
    }
  });

  it('accepts a synchronous consult', async () => {
    expect(await judge(() => ALLOW)).toEqual({
      decision: 'allow',
      mandateDigest: 'sha256:mandate-1',
    });
  });

  it('denies an unknown action class without consulting', async () => {
    let called = false;
    const verdict = await consultLokahiScope(REQUEST, 'scan' as LokahiActionClass, () => {
      called = true;
      return ALLOW;
    });
    expectDeny(verdict, 'mandate-unverified');
    expect(called).toBe(false);
  });

  it('denies an unknown resource type without consulting', async () => {
    let called = false;
    const verdict = await consultLokahiScope(REQUEST, 'recon', () => {
      called = true;
      return ALLOW;
    }, { resourceType: 'host' as LokahiResourceType });
    expectDeny(verdict, 'mandate-unverified');
    expect(called).toBe(false);
  });
});

describe('the standalone default', () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  const publicKeyHex = spki.subarray(spki.length - 32).toString('hex');
  const resolveKey = (keyId: string): string | null => (keyId === 'standalone-key' ? publicKeyHex : null);
  const NOW = new Date('2026-06-01T12:00:00.000Z');

  function unsigned(): UnsignedMandate {
    return {
      version: 1,
      id: 'mandate-standalone',
      authorisedBy: { name: 'Standalone Authoriser', keyId: 'standalone-key' },
      issuedAt: '2026-01-01T00:00:00.000Z',
      notBefore: '2026-01-01T00:00:00.000Z',
      notAfter: '2027-01-01T00:00:00.000Z',
      selectors: [{ kind: 'suffix', value: '*.example.com' }],
      methods: ['GET'],
      paths: ['/api/*'],
      ports: [443],
      allowInsecure: false,
      blastRadius: 'read-only',
      rateLimitPerMinute: 60,
    };
  }

  it('inScope answers exactly as before when no adapter is used', () => {
    const mandate = signMandate(unsigned(), privateKey);
    expect(inScope(REQUEST, mandate, { resolveKey, now: NOW })).toEqual({
      decision: 'allow',
      mandateDigest: mandateDigest(unsigned()),
    });
  });

  it('the adapter with no consult adds nothing: it denies', async () => {
    expectDeny(await consultLokahiScope(REQUEST, 'recon'), 'mandate-unverified');
  });
});
