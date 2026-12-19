/**
 * The engagement store: atomic enough to survive the process that writes it.
 *
 * The claim tested here is the one a resume depends on: a write interrupted
 * mid-way (simulated by a truncated `.partial` sibling, which is all a kill
 * leaves behind) never becomes the engagement a reader is handed. A truncated
 * target, by contrast, is refused - absent and damaged are different answers.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { authorise, createEngagement, start } from '../../src/engage/lifecycle.js';
import {
  EngagementFileError,
  engagementIds,
  engagementPath,
  readEngagement,
  writeEngagement,
} from '../../src/engage/store.js';
import type { Budget, Engagement } from '../../src/engage/types.js';
import type { Mandate } from '../../src/scope/types.js';

const T0 = Date.parse('2026-12-19T00:00:00.000Z');
const at = (offsetMs: number): string => new Date(T0 + offsetMs).toISOString();

const mandate: Mandate = {
  version: 1,
  id: 'mandate-1',
  authorisedBy: { name: 'Salik Shah', keyId: 'key-1' },
  issuedAt: at(0),
  notBefore: at(0),
  notAfter: at(86_400_000),
  selectors: [{ kind: 'host', value: 'api.example.com' }],
  methods: ['GET'],
  paths: [],
  ports: [443],
  allowInsecure: false,
  blastRadius: 'read-only',
  rateLimitPerMinute: 60,
  signature: 'sig',
};

const budget: Budget = {
  maxDurationMs: 60_000,
  maxSteps: 10,
  maxRequests: 100,
  maxSpendMinor: 1_000,
  currency: 'USD',
};

let dir: string;

function engagement(id = 'eng-1'): Engagement {
  return start(
    authorise(
      createEngagement({
        id,
        mandate,
        verification: { valid: true, failures: [], digest: 'sha256:deadbeef' },
        budget,
        plan: [{ id: 's1', class: 'sqli' }],
        now: at(0),
      }),
    ),
    { now: at(0) },
  );
}

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'arniko-engage-store-'));
});

afterEach(() => {
  fs.rmSync(dir, { recursive: true, force: true });
});

describe('writeEngagement / readEngagement', () => {
  it('round-trips an engagement and leaves no partial behind', () => {
    const written = writeEngagement(dir, engagement());
    expect(written).toBe(engagementPath(dir, 'eng-1'));
    expect(fs.existsSync(written)).toBe(true);
    expect(fs.existsSync(`${written}.partial`)).toBe(false);
    expect(readEngagement(dir, 'eng-1')).toEqual(engagement());
    expect(engagementIds(dir)).toEqual(['eng-1']);
  });

  it('a kill mid-write leaves the previous engagement intact', () => {
    const target = writeEngagement(dir, engagement());
    // What a killed writer leaves: a truncated temp file, never renamed.
    fs.writeFileSync(`${target}.partial`, '{"version":1,"id":"eng-1","sta');
    expect(readEngagement(dir, 'eng-1')).toEqual(engagement());
    expect(fs.existsSync(`${target}.partial`)).toBe(true);
  });

  it('a truncated engagement file is refused, not read as a blank one', () => {
    const target = writeEngagement(dir, engagement());
    fs.writeFileSync(target, '{"version":1,"id":"eng-1","sta');
    expect(() => readEngagement(dir, 'eng-1')).toThrow(EngagementFileError);
    expect(() => readEngagement(dir, 'eng-1')).toThrow(/not JSON/);
  });

  it('a file holding a different engagement id is refused', () => {
    fs.writeFileSync(engagementPath(dir, 'eng-1'), `${JSON.stringify(engagement('eng-2'))}\n`);
    expect(() => readEngagement(dir, 'eng-1')).toThrow(EngagementFileError);
    try {
      readEngagement(dir, 'eng-1');
    } catch (error) {
      expect((error as EngagementFileError).reason).toBe('id-mismatch');
    }
  });

  it('an absent engagement reads as null; a path-shaped id is refused', () => {
    expect(readEngagement(dir, 'nope-1')).toBeNull();
    expect(() => engagementPath(dir, '../escape')).toThrow(EngagementFileError);
    expect(() => readEngagement(dir, '../escape')).toThrow(/invalid-id/);
  });
});
