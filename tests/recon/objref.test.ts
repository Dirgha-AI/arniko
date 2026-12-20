/**
 * Object-reference harvesting, cross-probe planning and the BOLA digest signal.
 */

import { describe, expect, it } from 'vitest';
import {
  harvestReferences,
  planCrossProbes,
  sameObjectSignal,
  type ObjectRef,
} from '../../src/recon/objref.js';

describe('harvestReferences', () => {
  it('harvests uuid, numeric, id and email from a JSON body', () => {
    const body = JSON.stringify({
      id: 'acct_42',
      owner: 'alice@example.com',
      requestId: '550e8400-e29b-41d4-a716-446655440000',
      links: ['/users/123', '/api/orders/9876?expand=items'],
    });

    const refs = harvestReferences(body);

    expect(refs).toContainEqual({
      kind: 'uuid',
      value: '550e8400-e29b-41d4-a716-446655440000',
      raw: '550e8400-e29b-41d4-a716-446655440000',
    });
    expect(refs).toContainEqual({ kind: 'numeric', value: '123', raw: '/users/123' });
    expect(refs).toContainEqual({ kind: 'numeric', value: '9876', raw: '/orders/9876' });
    expect(refs).toContainEqual({
      kind: 'id',
      value: 'acct_42',
      raw: '"id":"acct_42"',
    });
    expect(refs).toContainEqual({
      kind: 'email',
      value: 'alice@example.com',
      raw: 'alice@example.com',
    });
  });

  it('deduplicates repeated references and caps at 200', () => {
    const repeated = `${'/users/7 '.repeat(5)} alice@example.com alice@example.com`;
    const refs = harvestReferences(repeated);
    expect(refs.filter((r) => r.kind === 'numeric')).toEqual([
      { kind: 'numeric', value: '7', raw: '/users/7' },
    ]);
    expect(refs.filter((r) => r.kind === 'email')).toHaveLength(1);

    const many = Array.from({ length: 300 }, (_, i) => `/users/${i + 1}`).join('\n');
    const capped = harvestReferences(many);
    expect(capped).toHaveLength(200);
    expect(capped[0]).toEqual({ kind: 'numeric', value: '1', raw: '/users/1' });
    expect(capped[199]).toEqual({ kind: 'numeric', value: '200', raw: '/users/200' });
  });
});

describe('planCrossProbes', () => {
  const refs: ObjectRef[] = [
    { kind: 'numeric', value: '123', raw: '/users/123' },
    { kind: 'uuid', value: '550e8400-e29b-41d4-a716-446655440000', raw: '550e8400-e29b-41d4-a716-446655440000' },
  ];
  const endpoints = [
    { method: 'GET', path: '/api/users/:id' },
    { method: 'GET', path: '/api/health' },
    { method: 'POST', path: '/api/users/{userId}/orders/{id}' },
    { method: 'GET', path: '/api/legacy/42' },
  ];

  it('substitutes :id, {id} and numeric segments and skips paths with no placeholder', () => {
    const probes = planCrossProbes(refs, endpoints);
    const paths = probes.map((p) => `${p.method} ${p.path}`);

    expect(paths).toEqual([
      'GET /api/users/123',
      'POST /api/users/123/orders/123',
      'GET /api/legacy/123',
      'GET /api/users/550e8400-e29b-41d4-a716-446655440000',
      'POST /api/users/550e8400-e29b-41d4-a716-446655440000/orders/550e8400-e29b-41d4-a716-446655440000',
      'GET /api/legacy/550e8400-e29b-41d4-a716-446655440000',
    ]);
    expect(probes.some((p) => p.path === '/api/health')).toBe(false);
    expect(probes[0]?.ref).toBe(refs[0]);
  });

  it('is deterministic and caps at 200', () => {
    const first = planCrossProbes(refs, endpoints);
    const second = planCrossProbes(refs, endpoints);
    expect(second).toEqual(first);

    const manyRefs = Array.from({ length: 150 }, (_, i) => ({
      kind: 'numeric' as const,
      value: String(i + 1),
      raw: `/users/${i + 1}`,
    }));
    const manyEndpoints = [
      { method: 'GET', path: '/api/users/:id' },
      { method: 'DELETE', path: '/api/users/{id}' },
    ];
    const capped = planCrossProbes(manyRefs, manyEndpoints);
    expect(capped).toHaveLength(200);
    expect(capped[0]?.path).toBe('/api/users/1');
    expect(capped[1]?.path).toBe('/api/users/1');
    expect(capped[2]?.path).toBe('/api/users/2');
  });
});

describe('sameObjectSignal', () => {
  it('is true when two distinct actors receive the same 2xx body digest', () => {
    const result = sameObjectSignal([
      { actorId: 'alice', bodyDigest: 'sha256:aaa', status: 200 },
      { actorId: 'bob', bodyDigest: 'sha256:aaa', status: 200 },
    ]);
    expect(result).toEqual({ sameDigestAcrossActors: true, actors: ['alice', 'bob'] });
  });

  it('is false for one actor, non-2xx responses, empty digests or different digests', () => {
    expect(
      sameObjectSignal([
        { actorId: 'alice', bodyDigest: 'sha256:aaa', status: 200 },
        { actorId: 'alice', bodyDigest: 'sha256:aaa', status: 200 },
      ]),
    ).toEqual({ sameDigestAcrossActors: false, actors: [] });

    expect(
      sameObjectSignal([
        { actorId: 'alice', bodyDigest: 'sha256:aaa', status: 403 },
        { actorId: 'bob', bodyDigest: 'sha256:aaa', status: 403 },
      ]),
    ).toEqual({ sameDigestAcrossActors: false, actors: [] });

    expect(
      sameObjectSignal([
        { actorId: 'alice', bodyDigest: '', status: 200 },
        { actorId: 'bob', bodyDigest: '', status: 200 },
      ]),
    ).toEqual({ sameDigestAcrossActors: false, actors: [] });

    expect(
      sameObjectSignal([
        { actorId: 'alice', bodyDigest: 'sha256:aaa', status: 200 },
        { actorId: 'bob', bodyDigest: 'sha256:bbb', status: 200 },
      ]),
    ).toEqual({ sameDigestAcrossActors: false, actors: [] });

    expect(
      sameObjectSignal([
        { actorId: 'alice', bodyDigest: 'sha256:aaa', status: 200 },
        { actorId: 'bob', bodyDigest: 'sha256:aaa', status: 302 },
      ]),
    ).toEqual({ sameDigestAcrossActors: false, actors: [] });
  });
});
