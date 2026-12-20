/**
 * The session matrix: tenant isolation, role checks, credential redaction,
 * attributable multi-actor replay and the BOLA digest signal.
 */

import { describe, expect, it } from 'vitest';
import {
  Actor,
  SessionMatrix,
  digestBody,
  multiActorReplay,
  sameResource,
} from '../../src/session/index.js';
import type { Principal, ReplayResponse } from '../../src/session/index.js';

const alice: Principal = {
  id: 'alice',
  role: 'admin',
  tenant: 'tenant-a',
  credential: { kind: 'bearer', name: 'authorization', value: 'secret-alice-token' },
};

const bob: Principal = {
  id: 'bob',
  role: 'viewer',
  tenant: 'tenant-b',
  credential: { kind: 'header', name: 'x-api-key', value: 'secret-bob-key' },
};

const carol: Principal = {
  id: 'carol',
  role: 'member',
  tenant: 'tenant-a',
  credential: { kind: 'cookie', name: 'cookie', value: 'session=secret-carol-cookie' },
};

const dave: Principal = {
  id: 'dave',
  role: 'viewer',
  tenant: 'tenant-b',
  credential: { kind: 'bearer', name: 'authorization', value: 'secret-dave-token' },
};

function matrix(): SessionMatrix {
  return new SessionMatrix([alice, bob, carol, dave]);
}

describe('SessionMatrix', () => {
  it('requires at least 2 users, 2 roles and 2 tenants', () => {
    expect(
      () =>
        new SessionMatrix([
          alice,
          { ...carol, role: 'admin', credential: { ...carol.credential } },
        ]),
    ).toThrow(/at least 2 roles/);
    expect(
      () =>
        new SessionMatrix([
          alice,
          { ...bob, tenant: 'tenant-a' },
        ]),
    ).toThrow(/at least 2 tenants/);
    expect(() => new SessionMatrix([alice])).toThrow(/at least 2 users/);
  });

  it('refuses duplicate ids, unknown roles and empty credentials', () => {
    expect(() => new SessionMatrix([alice, alice, bob])).toThrow(/duplicate principal id/);
    expect(
      () =>
        new SessionMatrix([
          { ...alice, role: 'owner' as never },
          bob,
        ]),
    ).toThrow(/unknown role/);
    expect(
      () =>
        new SessionMatrix([
          { ...alice, credential: { ...alice.credential, value: '' } },
          bob,
        ]),
    ).toThrow(/empty value/);
  });

  it('enforces tenant isolation for every role, including admin', () => {
    const sessions = matrix();
    const resourceInB = { tenant: 'tenant-b', kind: 'order', id: '1' };
    const resourceInA = { tenant: 'tenant-a', kind: 'order', id: '1' };
    expect(sessions.can(alice, 'read', resourceInB)).toBe(false);
    expect(sessions.can(alice, 'delete', resourceInB)).toBe(false);
    expect(sessions.can(bob, 'read', resourceInA)).toBe(false);
    expect(sessions.can(carol, 'update', resourceInB)).toBe(false);
    expect(sessions.can(dave, 'read', resourceInB)).toBe(true);
    expect(sessions.can(alice, 'read', resourceInA)).toBe(true);
  });

  it('checks role permissions within the same tenant', () => {
    const sessions = matrix();
    const resource = { tenant: 'tenant-a' };
    expect(sessions.can(alice, 'read', resource)).toBe(true);
    expect(sessions.can(alice, 'create', resource)).toBe(true);
    expect(sessions.can(alice, 'update', resource)).toBe(true);
    expect(sessions.can(alice, 'delete', resource)).toBe(true);

    expect(sessions.can(carol, 'read', resource)).toBe(true);
    expect(sessions.can(carol, 'create', resource)).toBe(true);
    expect(sessions.can(carol, 'update', resource)).toBe(true);
    expect(sessions.can(carol, 'delete', resource)).toBe(false);

    expect(sessions.can(bob, 'read', { tenant: 'tenant-b' })).toBe(true);
    expect(sessions.can(bob, 'create', { tenant: 'tenant-b' })).toBe(false);
    expect(sessions.can(bob, 'update', { tenant: 'tenant-b' })).toBe(false);
    expect(sessions.can(bob, 'delete', { tenant: 'tenant-b' })).toBe(false);
  });

  it('refuses unknown actions and a missing resource tenant', () => {
    const sessions = matrix();
    expect(sessions.can(alice, 'read', { tenant: 'tenant-a' })).toBe(true);
    expect(sessions.can(alice, 'publish', { tenant: 'tenant-a' })).toBe(false);
    expect(sessions.can(alice, 'read', { tenant: '' })).toBe(false);
  });
});

describe('Actor credentials', () => {
  it('injects the credential into a new header map without mutating the input', () => {
    const headers = { accept: 'application/json' };
    const actor = new Actor(alice);
    const applied = actor.applyTo(headers);
    expect(applied).toEqual({ accept: 'application/json', authorization: 'Bearer secret-alice-token' });
    expect(headers).toEqual({ accept: 'application/json' });

    const headerActor = new Actor(bob);
    expect(headerActor.applyTo(headers)).toEqual({ accept: 'application/json', 'x-api-key': 'secret-bob-key' });

    const cookieActor = new Actor(carol);
    expect(cookieActor.applyTo(headers)).toEqual({ accept: 'application/json', cookie: 'session=secret-carol-cookie' });
  });

  it('replaces the credential value with [redacted] in redactedHeaders()', () => {
    const actor = new Actor(alice);
    const redacted = actor.redactedHeaders({ accept: 'application/json' });
    expect(redacted).toEqual({ accept: 'application/json', authorization: 'Bearer [redacted]' });
    expect(JSON.stringify(redacted)).not.toContain('secret-alice-token');

    const bobRedacted = new Actor(bob).redactedHeaders();
    expect(bobRedacted).toEqual({ 'x-api-key': '[redacted]' });
    expect(JSON.stringify(bobRedacted)).not.toContain('secret-bob-key');
  });

  it('overwrites an existing credential header case-insensitively', () => {
    const actor = new Actor(alice);
    const applied = actor.applyTo({ Authorization: 'stale-token', accept: 'text/plain' });
    expect(applied).toEqual({ accept: 'text/plain', authorization: 'Bearer secret-alice-token' });
    expect(Object.keys(applied).filter((key) => key.toLowerCase() === 'authorization')).toHaveLength(1);
  });
});

describe('multiActorReplay', () => {
  const request = {
    method: 'GET',
    url: 'https://api.example.com/v1/orders/42',
    headers: { accept: 'application/json' },
  };

  it('sends once per actor and attributes each transcript', async () => {
    const actors = [new Actor(alice), new Actor(bob)];
    const sent: Array<Record<string, string>> = [];
    const send = (req: { headers: Record<string, string> }): ReplayResponse => {
      sent.push(req.headers);
      return {
        status: req.headers.authorization ? 200 : 403,
        headers: { 'content-type': 'application/json' },
        body: req.headers.authorization ? '{"order":42}' : '{"error":"forbidden"}',
      };
    };

    const results = await multiActorReplay(request, actors, send);
    expect(sent).toHaveLength(2);
    expect(sent[0]).toMatchObject({ authorization: 'Bearer secret-alice-token' });
    expect(sent[1]).toMatchObject({ 'x-api-key': 'secret-bob-key' });
    expect(results.map((r) => r.actorId)).toEqual(['alice', 'bob']);
    expect(results[0]?.transcript.evidenceRef).toContain('alice');
    expect(results[1]?.transcript.evidenceRef).toContain('bob');
    expect(results[0]?.outcome.status).toBe(200);
    expect(results[1]?.outcome.status).toBe(403);
  });

  it('carries no raw secret in any returned transcript', async () => {
    const actors = [new Actor(alice), new Actor(bob), new Actor(carol)];
    const send = (): ReplayResponse => ({
      status: 200,
      headers: {
        'content-type': 'application/json',
        'set-cookie': 'session=secret-alice-token',
        'x-echo': 'secret-bob-key',
      },
      body: '{"ok":true}',
    });
    const results = await multiActorReplay(request, actors, send);
    const serialized = JSON.stringify(results);
    for (const secret of ['secret-alice-token', 'secret-bob-key', 'session=secret-carol-cookie']) {
      expect(serialized).not.toContain(secret);
    }
    for (const result of results) {
      for (const value of Object.values(result.transcript.request.headers)) {
        expect(value).not.toContain('secret-');
      }
    }
    expect(results[0]?.transcript.request.headers.authorization).toBe('Bearer [redacted]');
  });

  it('propagates a failed send instead of inventing a transcript', async () => {
    await expect(
      multiActorReplay(request, [new Actor(alice)], () => {
        throw new Error('connection refused');
      }),
    ).rejects.toThrow('connection refused');
  });
});

describe('sameResource', () => {
  function transcriptFor(actorId: string, body: string) {
    return {
      actorId,
      transcript: {
        request: { method: 'GET', url: 'https://api.example.com/x', headers: {} },
        response: { status: 200, headers: {}, bodyDigest: digestBody(body) },
        evidenceRef: `session:${actorId}:0`,
      },
      outcome: { status: 200, bodyDigest: digestBody(body) },
    };
  }

  it('is true when two different actors received the same body digest', () => {
    expect(sameResource([transcriptFor('alice', '{"order":42}'), transcriptFor('bob', '{"order":42}')])).toBe(true);
  });

  it('is false when the body digests differ', () => {
    expect(sameResource([transcriptFor('alice', '{"order":42}'), transcriptFor('bob', '{"error":"forbidden"}')])).toBe(
      false,
    );
  });

  it('is false for a single actor, an empty list, or the same actor twice', () => {
    expect(sameResource([])).toBe(false);
    expect(sameResource([transcriptFor('alice', '{"order":42}')])).toBe(false);
    expect(sameResource([transcriptFor('alice', '{"order":42}'), transcriptFor('alice', '{"order":42}')])).toBe(false);
  });

  it('matches end to end with multiActorReplay', async () => {
    const results = await multiActorReplay(
      { method: 'GET', url: 'https://api.example.com/v1/orders/42' },
      [new Actor(alice), new Actor(bob)],
      () => ({ status: 200, headers: {}, body: '{"order":42}' }),
    );
    expect(sameResource(results)).toBe(true);
  });
});
