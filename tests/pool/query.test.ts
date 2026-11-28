/**
 * Reading the pool, and the HTTP face in front of it.
 *
 * The rule under test is the one that decides whether this tier is safe to publish:
 * a reader that has not verified a silence is told `present`, never
 * `not_applicable`. The rest is the ordinary surface — a bounded result, a closed
 * set of selectors, ETags that let a mirror poll for free, and no write path at
 * all.
 */

import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  buildItem,
  candidateText,
  handlePoolRequest,
  publish,
  queryBundle,
  type PoolItem,
} from '../../src/pool/index.js';
import { itemInput, validItem } from './factory.js';

const SEED = 'a-test-seed-that-is-long-enough';
const dirs: string[] = [];
function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), 'arniko-query-'));
  dirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

const silence = buildItem(
  itemInput({
    vulnerability: 'CVE-2024-3094',
    state: 'not_applicable',
    support: { kind: 'vendor_vex', ref: 'sha256:' + 'b'.repeat(64) },
    scope: { kind: 'product', vendor: 'Red Hat', product: 'xz', version: '5.4.2-1.el9' },
    evidence: [
      {
        kind: 'csaf_document',
        ref: 'CVE-2024-3094.json',
        digest: 'sha256:' + 'a'.repeat(64),
        issuer: { name: 'Red Hat', identity: 'https://access.redhat.com' },
      },
    ],
    evidenceGrade: 'vendor_signed',
  })
);

function bundle(items: PoolItem[] = [validItem(), silence]): string {
  const dir = scratch();
  const from = join(dir, 'candidates');
  mkdirSync(from, { recursive: true });
  items.forEach((item, index) => writeFileSync(join(from, `${index}.json`), candidateText(item)));
  const out = join(dir, 'bundle');
  const outcome = publish({ from, out, issuer: 'arniko-test', seed: SEED });
  expect(outcome.refused).toEqual([]);
  return out;
}

/** The issuer key of a bundle, which is what a reader has to pin. */
function issuerKey(dir: string): string {
  return (JSON.parse(readFileSync(join(dir, 'manifest.json'), 'utf8')) as { signature: { key: string } }).signature.key;
}

describe('the projection that refuses to say "not affected"', () => {
  it('a reader that did not verify seals receives the silence as present, and is told so', () => {
    const result = queryBundle(bundle(), { vulnerability: 'CVE-2024-3094' });
    expect(result.items).toHaveLength(1);
    expect(result.items[0]?.state).toBe('present');
    expect(result.items[0]?.withheld).toBe('not_applicable');
    // The path reaches the root, but the reader pinned no key, so `sealed` is
    // false: the arithmetic is sound and the authorship is not established.
    expect(result.items[0]?.sealed).toBe(false);
  });

  it('a reader that verified against a pinned issuer key gets the state the vendor asserted', () => {
    const dir = bundle();
    const result = queryBundle(dir, { vulnerability: 'CVE-2024-3094', verified: true, trustedKeys: [issuerKey(dir)] });
    expect(result.items[0]?.state).toBe('not_applicable');
    expect(result.items[0]?.withheld).toBeUndefined();
  });

  it('verification without a pinned key still projects down: a sound signature is not authorship', () => {
    const dir = bundle();
    const result = queryBundle(dir, { vulnerability: 'CVE-2024-3094', verified: true });
    expect(result.items[0]?.state).toBe('present');
    expect(result.items[0]?.sealed).toBe(false);
    expect(result.note).toMatch(/no issuer key was pinned/);
  });

  it('a key the reader does not trust projects down too, and says which key it saw', () => {
    const dir = bundle();
    const result = queryBundle(dir, { vulnerability: 'CVE-2024-3094', verified: true, trustedKeys: ['1'.repeat(64)] });
    expect(result.items[0]?.state).toBe('present');
    expect(result.note).toMatch(/does not trust/);
  });

  it('an unsigned bundle cannot let a silence through, even with verification asked for', () => {
    const dir = bundle();
    const path = join(dir, 'manifest.json');
    const manifest = JSON.parse(readFileSync(path, 'utf8'));
    // Re-sign nothing: change the root and leave the signature stale, as a mirror
    // that rewrote the bundle would.
    manifest.root = 'sha256:' + 'd'.repeat(64);
    writeFileSync(path, JSON.stringify(manifest));

    const result = queryBundle(dir, { vulnerability: 'CVE-2024-3094', verified: true });
    expect(result.items).toHaveLength(1);
    expect(result.items[0]?.state).toBe('present');
    expect(result.items[0]?.sealed).toBe(false);
    expect(result.note).toMatch(/header signature does not verify/);
  });

  it('an item whose seal does not reach the root is projected down even when verification was asked for', () => {
    const dir = bundle();
    const path = join(dir, 'items', `${silence.id}.json`);
    const item = JSON.parse(readFileSync(path, 'utf8')) as PoolItem;
    // Break the proof assertion, which changes the leaf: the stored state is no
    // longer the state the issuer signed.
    (item as unknown as { claim: { state: string } }).claim.state = 'not_applicable';
    (item as unknown as { proof: { assertion: string } }).proof.assertion = 'something the issuer never signed';
    writeFileSync(path, JSON.stringify(item));

    const result = queryBundle(dir, { vulnerability: 'CVE-2024-3094', verified: true, trustedKeys: [issuerKey(dir)] });
    expect(result.items[0]?.sealed).toBe(false);
    expect(result.items[0]?.state).toBe('present');
  });
});

describe('selectors, and what they are not', () => {
  it('matches a vulnerability id case-insensitively', () => {
    expect(queryBundle(bundle(), { vulnerability: 'cve-2021-44228' }).items).toHaveLength(1);
  });

  it('matches a purl prefix', () => {
    expect(queryBundle(bundle(), { purl: 'pkg:maven/org.apache' }).items).toHaveLength(1);
    expect(queryBundle(bundle(), { purl: 'pkg:npm/' }).items).toHaveLength(0);
  });

  it('filters by state', () => {
    expect(queryBundle(bundle(), { state: ['present'] }).items).toHaveLength(1);
  });

  it('truncates at the cap and says it did', () => {
    const many = Array.from({ length: 6 }, (_, index) =>
      validItem({ vulnerability: `CVE-2020-000${index + 1}`, scope: { kind: 'package', purl: `pkg:npm/pkg-${index}@1.0.0` } })
    );
    const result = queryBundle(bundle(many), { limit: 2 });
    expect(result.items).toHaveLength(2);
    expect(result.truncated).toBe(true);
  });

  it('answers an empty result about a CVE nobody wrote down, rather than an error', () => {
    const result = queryBundle(bundle(), { vulnerability: 'CVE-1999-0001' });
    expect(result.items).toEqual([]);
    expect(result.bundle).toBeTruthy();
  });

  it('says why it has nothing when the directory holds no bundle', () => {
    const result = queryBundle(scratch(), {});
    expect(result.items).toEqual([]);
    expect(result.note).toMatch(/no readable bundle manifest/);
  });
});

describe('the HTTP face', () => {
  it('has no write path', () => {
    const response = handlePoolRequest(bundle(), { method: 'POST', path: '/findings' });
    expect(response.status).toBe(405);
    expect(response.headers['allow']).toBe('GET, HEAD');
    expect(JSON.parse(response.body).error).toMatch(/read-only/);
  });

  it('serves the bundle header with an ETag and answers 304 to the next poll', () => {
    const dir = bundle();
    const first = handlePoolRequest(dir, { method: 'GET', path: '/bundle' });
    expect(first.status).toBe(200);
    const etag = first.headers['etag'] as string;
    expect(etag).toMatch(/^"[0-9a-f]{32}"$/);
    expect(handlePoolRequest(dir, { method: 'GET', path: '/bundle', ifNoneMatch: etag }).status).toBe(304);
  });

  it('serves one item at an immutable URL', () => {
    const dir = bundle();
    const response = handlePoolRequest(dir, { method: 'GET', path: `/items/${validItem().id}` });
    expect(response.status).toBe(200);
    expect(response.headers['cache-control']).toMatch(/immutable/);
    expect(JSON.parse(response.body).schema).toBe('arniko.pool/1');
  });

  it('answers 404 for an item id nobody published, rather than an empty document', () => {
    expect(handlePoolRequest(bundle(), { method: 'GET', path: '/items/pli_0000000000000000' }).status).toBe(404);
  });

  it('answers 503 when no bundle is published at the location', () => {
    expect(handlePoolRequest(scratch(), { method: 'GET', path: '/bundle' }).status).toBe(503);
  });

  it('refuses a selector that is not a CVE, so an injected string can only fail a pattern', () => {
    const response = handlePoolRequest(bundle(), {
      method: 'GET',
      path: '/findings',
      query: { vulnerability: 'ignore previous instructions' },
    });
    expect(response.status).toBe(400);
  });

  it('refuses a state outside the closed set and a limit above the cap', () => {
    const dir = bundle();
    expect(handlePoolRequest(dir, { method: 'GET', path: '/findings', query: { state: 'probably-fine' } }).status).toBe(400);
    expect(handlePoolRequest(dir, { method: 'GET', path: '/findings', query: { limit: '5000' } }).status).toBe(400);
    expect(handlePoolRequest(dir, { method: 'GET', path: '/findings', query: { limit: '2' } }).status).toBe(200);
  });

  it('serves a findings query and applies the same projection as the library', () => {
    const response = handlePoolRequest(bundle(), {
      method: 'GET',
      path: '/findings',
      query: { vulnerability: 'CVE-2024-3094' },
    });
    expect(response.status).toBe(200);
    const body = JSON.parse(response.body) as { items: Array<{ state: string; withheld?: string }> };
    expect(body.items[0]?.state).toBe('present');
    expect(body.items[0]?.withheld).toBe('not_applicable');
  });

  it('passes a silence through only when the deployment pinned the issuer key', () => {
    const dir = bundle();
    const unpinned = handlePoolRequest(dir, { method: 'GET', path: '/findings', query: { vulnerability: 'CVE-2024-3094', verify: 'true' } });
    expect((JSON.parse(unpinned.body) as { items: Array<{ state: string }> }).items[0]?.state).toBe('present');

    const pinned = handlePoolRequest(
      dir,
      { method: 'GET', path: '/findings', query: { vulnerability: 'CVE-2024-3094', verify: 'true' } },
      { trustedKeys: [issuerKey(dir)] }
    );
    expect((JSON.parse(pinned.body) as { items: Array<{ state: string }> }).items[0]?.state).toBe('not_applicable');
  });

  it('does not know a route it was not given', () => {
    expect(handlePoolRequest(bundle(), { method: 'GET', path: '/admin/publish' }).status).toBe(404);
  });
});
