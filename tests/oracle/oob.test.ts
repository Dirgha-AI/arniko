/**
 * Out-of-band listener over loopback: correlation ids are random and isolated,
 * callbacks are recorded before `waitFor` is called, unknown ids are refused
 * with 404, and closing resolves pending waits with null.
 */

import { afterEach, describe, expect, it } from 'vitest';
import { createOobListener, oobCorrelationFrom } from '../../src/oracle/oob.js';
import type { OobListener } from '../../src/oracle/observation.js';

const listeners: OobListener[] = [];

function listener(): OobListener {
  const created = createOobListener();
  listeners.push(created);
  return created;
}

afterEach(async () => {
  for (const created of listeners.splice(0)) await created.close();
});

describe('oob listener', () => {
  it('issues two distinct correlation ids on a loopback host', async () => {
    const oob = listener();
    const first = await oob.issue();
    const second = await oob.issue();

    expect(first.correlationId).toMatch(/^arniko-oob-[0-9a-f]+$/);
    expect(second.correlationId).toMatch(/^arniko-oob-[0-9a-f]+$/);
    expect(first.correlationId).not.toBe(second.correlationId);
    expect(first.host).toMatch(/^127\.0\.0\.1:\d+$/);
    expect(second.host).toBe(first.host);
    expect(Number.isNaN(Date.parse(first.issuedAt))).toBe(false);

    const port = Number(first.host.slice('127.0.0.1:'.length));
    expect(port).toBeGreaterThan(0);
  });

  it('matches a callback on the path and resolves waitFor with source and receivedAt', async () => {
    const oob = listener();
    const id1 = await oob.issue();

    const response = await fetch(`http://${id1.host}/cb/${id1.correlationId}`);
    expect(response.status).toBe(200);

    const callback = await oob.waitFor(id1.correlationId, 1000);
    expect(callback).not.toBeNull();
    expect(callback?.correlationId).toBe(id1.correlationId);
    expect(callback?.source).toBe('127.0.0.1');
    expect(Number.isNaN(Date.parse(callback?.receivedAt ?? ''))).toBe(false);
    expect(callback?.raw).toBe(`/cb/${id1.correlationId}`);
  });

  it('matches a callback carried in the query and truncates raw to 256 chars', async () => {
    const oob = listener();
    const id = await oob.issue();
    const filler = 'x'.repeat(400);

    const response = await fetch(`http://${id.host}/?id=${id.correlationId}&pad=${filler}`);
    expect(response.status).toBe(200);

    const callback = await oob.waitFor(id.correlationId, 1000);
    expect(callback).not.toBeNull();
    expect(callback?.correlationId).toBe(id.correlationId);
    expect(callback?.raw.length).toBe(256);
  });

  it('never cross-matches another id on the same listener', async () => {
    const oob = listener();
    const id1 = await oob.issue();
    const id2 = await oob.issue();

    const response = await fetch(`http://${id1.host}/cb/${id1.correlationId}`);
    expect(response.status).toBe(200);

    const matched = await oob.waitFor(id1.correlationId, 1000);
    expect(matched?.correlationId).toBe(id1.correlationId);

    const missed = await oob.waitFor(id2.correlationId, 200);
    expect(missed).toBeNull();
  });

  it('returns a callback that arrived before waitFor was called', async () => {
    const oob = listener();
    const id = await oob.issue();

    const response = await fetch(`http://${id.host}/cb/${id.correlationId}`);
    expect(response.status).toBe(200);

    const callback = await oob.waitFor(id.correlationId, 200);
    expect(callback).not.toBeNull();
    expect(callback?.correlationId).toBe(id.correlationId);
  });

  it('answers 404 for an unknown id and never matches it', async () => {
    const oob = listener();
    const id = await oob.issue();

    const unknown = 'arniko-oob-deadbeef';
    const response = await fetch(`http://${id.host}/cb/${unknown}`);
    expect(response.status).toBe(404);

    expect(await oob.waitFor(unknown, 150)).toBeNull();
    expect(await oob.waitFor(id.correlationId, 150)).toBeNull();
  });

  it('does not match a callback for an id issued by another listener', async () => {
    const first = listener();
    const second = listener();
    const id1 = await first.issue();
    const id2 = await second.issue();

    const response = await fetch(`http://${id1.host}/cb/${id2.correlationId}`);
    expect(response.status).toBe(404);
    expect(await second.waitFor(id2.correlationId, 150)).toBeNull();
  });

  it('closes idempotently and resolves a pending wait with null', async () => {
    const oob = listener();
    const id = await oob.issue();

    const pending = oob.waitFor(id.correlationId, 5000);
    await oob.close();
    expect(await pending).toBeNull();
    await oob.close();
  });

  it('extracts the correlation id from requests', () => {
    expect(oobCorrelationFrom({ url: '/cb/arniko-oob-ab12' })).toBe('arniko-oob-ab12');
    expect(oobCorrelationFrom({ url: '/?id=arniko-oob-cd34&x=1' })).toBe('arniko-oob-cd34');
    expect(oobCorrelationFrom({ path: '/anything' })).toBeNull();
    expect(oobCorrelationFrom('/cb/')).toBeNull();
  });
});
