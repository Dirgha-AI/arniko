/**
 * The target mandate store: validated on the way in, one file per target,
 * atomic writes, deterministic listing.
 */

import { generateKeyPairSync } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  addTarget,
  getTarget,
  listTargets,
  publishNoClobber,
  removeTarget,
  TargetFileError,
} from '../../src/engage/targets.js';
import { signMandate, type UnsignedMandate } from '../../src/scope/mandate.js';
import type { Mandate } from '../../src/scope/types.js';

const T0 = '2026-12-19T00:00:00.000Z';
const { publicKey, privateKey } = generateKeyPairSync('ed25519');
const other = generateKeyPairSync('ed25519');

function unsigned(id: string): UnsignedMandate {
  return {
    version: 1,
    id,
    authorisedBy: { name: 'Salik Shah', keyId: 'key-1' },
    issuedAt: T0,
    notBefore: T0,
    notAfter: '2026-12-20T00:00:00.000Z',
    selectors: [{ kind: 'host', value: 'api.example.com' }],
    methods: ['GET'],
    paths: [],
    ports: [443],
    allowInsecure: false,
    blastRadius: 'read-only',
    rateLimitPerMinute: 60,
  };
}

function mandate(id: string): Mandate {
  return signMandate(unsigned(id), privateKey);
}

let dir: string;

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-targets-'));
});

afterEach(() => {
  fs.rmSync(dir, { recursive: true, force: true });
});

describe('target mandate store', () => {
  it('adds, lists, gets and removes a target round trip', () => {
    const m = mandate('t-1');
    const added = addTarget(dir, 'Primary API', m, { now: T0 });
    expect(added.ok).toBe(true);
    if (!added.ok) return;
    expect(added.record).toEqual({ id: 't-1', name: 'Primary API', mandate: m, addedAt: T0 });

    expect(listTargets(dir)).toEqual([added.record]);
    expect(getTarget(dir, 't-1')).toEqual(added.record);

    expect(removeTarget(dir, 't-1')).toBe(true);
    expect(getTarget(dir, 't-1')).toBeNull();
    expect(listTargets(dir)).toEqual([]);
    expect(removeTarget(dir, 't-1')).toBe(false);
  });

  it('refuses a duplicate id', () => {
    expect(addTarget(dir, 'One', mandate('t-dup'), { now: T0 }).ok).toBe(true);
    const second = addTarget(dir, 'Two', mandate('t-dup'), { now: T0 });
    expect(second.ok).toBe(false);
    if (second.ok) return;
    expect(second.reason).toMatch(/^duplicate-target:/);
    expect(getTarget(dir, 't-dup')?.name).toBe('One');
  });

  it('refuses an invalid mandate with a named reason', () => {
    const broken = { ...mandate('t-bad'), version: 2 } as unknown;
    const result = addTarget(dir, 'Broken', broken, { now: T0 });
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.reason).toMatch(/^invalid-mandate:/);
    expect(result.reason).toContain('/version');
    expect(listTargets(dir)).toEqual([]);
  });

  it('refuses a mandate whose signature does not verify when resolveKey is supplied', () => {
    const forged: Mandate = { ...mandate('t-forged'), signature: '0'.repeat(128) };
    const rejected = addTarget(dir, 'Forged', forged, {
      resolveKey: () => publicKey,
      now: T0,
    });
    expect(rejected.ok).toBe(false);
    if (rejected.ok) return;
    expect(rejected.reason).toMatch(/^unverified-mandate:/);

    const wrongKey = addTarget(dir, 'Wrong key', mandate('t-wrong'), {
      resolveKey: () => other.publicKey,
      now: T0,
    });
    expect(wrongKey.ok).toBe(false);
    if (wrongKey.ok) return;
    expect(wrongKey.reason).toMatch(/^unverified-mandate:/);

    const accepted = addTarget(dir, 'Good', mandate('t-good'), {
      resolveKey: () => publicKey,
      now: T0,
    });
    expect(accepted.ok).toBe(true);
  });

  it('writes atomically and leaves no temp file behind', () => {
    expect(addTarget(dir, 'Atomic', mandate('t-atomic'), { now: T0 }).ok).toBe(true);
    const files = fs.readdirSync(dir);
    expect(files).toEqual(['t-atomic.json']);

    // A stale partial sibling is never listed as a target.
    fs.writeFileSync(path.join(dir, 't-stale.json.partial'), '{"truncated":');
    expect(listTargets(dir).map((t) => t.id)).toEqual(['t-atomic']);
  });

  it('lists targets in deterministic id order regardless of insertion order', () => {
    for (const id of ['t-c', 't-a', 't-b']) {
      expect(addTarget(dir, id, mandate(id), { now: T0 }).ok).toBe(true);
    }
    expect(listTargets(dir).map((t) => t.id)).toEqual(['t-a', 't-b', 't-c']);
  });

  it('never replaces a target written after the duplicate check', () => {
    // The check and the write are not one atomic step. The publish is
    // link-based, so a writer that stored the id in between wins and this one
    // refuses instead of overwriting a mandate.
    const target = path.join(dir, 't-race.json');
    const partial = `${target}.partial`;
    fs.writeFileSync(target, '{"the":"first writer"}\n');
    fs.writeFileSync(partial, '{"the":"second writer"}\n');

    expect(publishNoClobber(partial, target)).toBe(false);
    expect(fs.readFileSync(target, 'utf8')).toBe('{"the":"first writer"}\n');
    expect(fs.existsSync(partial)).toBe(false);
  });

  it('refuses a corrupt stored file rather than returning a blank record', () => {
    expect(addTarget(dir, 'Corrupt', mandate('t-corrupt'), { now: T0 }).ok).toBe(true);
    fs.writeFileSync(path.join(dir, 't-corrupt.json'), '{"id":"t-corrupt"}');
    expect(() => getTarget(dir, 't-corrupt')).toThrow(TargetFileError);
  });
});
