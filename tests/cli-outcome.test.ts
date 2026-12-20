/**
 * The rule that decides whether the CLI may report findings at all.
 *
 * A scan ends `failed` for two unrelated reasons — nothing could run, or
 * everything ran and something after it broke — and only the first may be
 * reported as "did not run". The pure cases pin the rule; the database case
 * pins the shape the orchestrator actually hands it, by making the findings
 * insert fail the way a broken store does.
 */

import { readFileSync } from 'node:fs';
import { PGlite } from '@electric-sql/pglite';
import { drizzle as drizzlePgLite } from 'drizzle-orm/pglite';
import { afterAll, describe, expect, it } from 'vitest';
import { checkedNothing, isAllUnknown, SCAN_EXIT, scanExitCode, type ScanExitInput } from '../src/cliOutcome.js';
import { ArnikoOrchestrator } from '../src/orchestrator.js';
import type { TenancyDb } from '../src/auth/store.js';
import * as schema from '../src/db/schema.js';

const SCHEMA_SQL = readFileSync(new URL('../src/db/schema.sql', import.meta.url), 'utf8');

describe('checkedNothing', () => {
  it('is false as soon as one scanner completed, even with no findings', () => {
    expect(checkedNothing({ status: 'completed', scanners: [{ status: 'completed', findings: 0 }] })).toBe(
      false
    );
  });

  it('is true when every scanner was skipped', () => {
    expect(
      checkedNothing({
        status: 'failed',
        scanners: [
          { status: 'skipped', findings: 0 },
          { status: 'skipped', findings: 0 },
        ],
      })
    ).toBe(true);
  });

  it('is true when no scanner reported at all', () => {
    expect(checkedNothing({ status: 'failed', scanners: [] })).toBe(true);
    expect(checkedNothing({ status: 'failed' })).toBe(true);
  });

  it('is false for a failed report that carries the findings it collected', () => {
    // The scanner examined the target; only writing its findings failed.
    expect(checkedNothing({ status: 'failed', scanners: [{ status: 'failed', findings: 3 }] })).toBe(false);
  });
});

describe('scanExitCode: the exit-code contract', () => {
  const base: ScanExitInput = {
    gateTripped: false,
    failed: false,
    nothingRan: false,
    partialCoverage: false,
    allUnknown: false,
    proofUnavailable: false,
  };

  it('pins the numbering: 0 pass, 1 findings, 2 inconclusive, 3 usage', () => {
    expect(SCAN_EXIT).toEqual({ pass: 0, findings: 1, inconclusive: 2, usage: 3 });
  });

  it('is 0 for a completed clean run, and 1 when the gate tripped', () => {
    expect(scanExitCode(base)).toBe(0);
    expect(scanExitCode({ ...base, gateTripped: true })).toBe(1);
  });

  it('is 2 when no scanner completed, even though the orchestrator also marked it failed', () => {
    // Evidence absent rather than negative: the named reason is printed by
    // the caller, and the code says inconclusive rather than a finding.
    expect(scanExitCode({ ...base, failed: true, nothingRan: true })).toBe(2);
    expect(scanExitCode({ ...base, nothingRan: true })).toBe(2);
  });

  it('stays 1 for a scan that failed after its scanners ran', () => {
    // Findings were collected and reported beside the error; that failure
    // keeps its pre-contract code rather than being reclassified by cause.
    expect(scanExitCode({ ...base, failed: true })).toBe(1);
  });

  it('is 2 for partial coverage, all-unknown findings, or an unavailable proof layer', () => {
    expect(scanExitCode({ ...base, partialCoverage: true })).toBe(2);
    expect(scanExitCode({ ...base, allUnknown: true })).toBe(2);
    expect(scanExitCode({ ...base, proofUnavailable: true })).toBe(2);
  });

  it('lets a tripped gate outrank inconclusive coverage, without inventing a new threshold', () => {
    // Including an explicit unknown rule: the caller named that state, so
    // its finding counts exactly as the gate says it does.
    expect(scanExitCode({ ...base, gateTripped: true, partialCoverage: true })).toBe(1);
    expect(scanExitCode({ ...base, gateTripped: true, allUnknown: true })).toBe(1);
    expect(scanExitCode({ ...base, gateTripped: true, proofUnavailable: true })).toBe(1);
    // And a failed-after-run outranks partial coverage, as it outranked the gate.
    expect(scanExitCode({ ...base, failed: true, partialCoverage: true })).toBe(1);
  });
});

describe('isAllUnknown', () => {
  it('is true only when every live finding is unknown', () => {
    expect(isAllUnknown([{ state: 'unknown', suppression: null }])).toBe(true);
    expect(
      isAllUnknown([
        { state: 'unknown', suppression: null },
        { state: 'unknown', suppression: null },
      ]),
    ).toBe(true);
    expect(
      isAllUnknown([
        { state: 'unknown', suppression: null },
        { state: 'present', suppression: null },
      ]),
    ).toBe(false);
  });

  it('ignores suppressed findings, and is false for an empty set', () => {
    // A suppressed finding is a decision already taken (baseline/VEX), so a
    // run whose only unknowns were accepted is not inconclusive for them.
    expect(
      isAllUnknown([
        { state: 'unknown', suppression: { kind: 'baseline' } },
        { state: 'present', suppression: null },
      ]),
    ).toBe(false);
    expect(isAllUnknown([])).toBe(false);
    expect(isAllUnknown([{ state: 'unknown', suppression: { kind: 'baseline' } }])).toBe(false);
  });
});

describe('checkedNothing on a scan whose findings could not be stored', () => {
  const client = new PGlite();
  let orchestrator: ArnikoOrchestrator;

  // The CLI's own construction shape - a tool list and a target - with a stub
  // scanner that always finds one thing.
  class FailingStoreOrchestrator extends ArnikoOrchestrator {
    constructor(db: TenancyDb) {
      super({ tools: ['opengrep'], target: '/repo', concurrency: 1 } as never, db);
    }

    protected override createScanner(): never {
      return {
        run: async () => ({
          status: 'completed',
          findings: [
            {
              id: 's-1',
              tool: 'opengrep',
              severity: 'high',
              title: 'AWS access key in source',
              description: 'A credential is committed in src/config.ts',
              location: { file: '/repo/src/config.ts', line: 3 },
            },
          ],
        }),
      } as never;
    }
  }

  async function setup() {
    await client.exec(SCHEMA_SQL);
    // The row that cannot be written: every insert into the findings table fails.
    await client.exec(`
      CREATE OR REPLACE FUNCTION arniko_refuse_findings() RETURNS trigger AS $$
      BEGIN RAISE EXCEPTION 'findings store is unavailable'; END;
      $$ LANGUAGE plpgsql;
      CREATE TRIGGER arniko_refuse_findings BEFORE INSERT ON arniko_findings
      FOR EACH ROW EXECUTE FUNCTION arniko_refuse_findings();
    `);
    const db = drizzlePgLite(client, { schema }) as unknown as TenancyDb;
    orchestrator = new FailingStoreOrchestrator(db);
  }

  afterAll(async () => {
    await client.close();
  });

  it('reports the collected findings rather than a scan that did not run', async () => {
    await setup();

    // `start()` then `getState()` is exactly what `handleScan` does.
    orchestrator.start();
    let state = orchestrator.getState();
    for (let i = 0; i < 200 && state.status === 'running'; i += 1) {
      await new Promise((resolve) => setTimeout(resolve, 20));
      state = orchestrator.getState();
    }

    expect(state.status).toBe('failed');
    expect(state.error).toMatch(/could not be persisted/);
    // The finding survived the failed write, which is why the CLI must not hide it.
    expect(state.findings).toHaveLength(1);
    expect(state.scanners[0]).toMatchObject({ tool: 'opengrep', status: 'failed', findings: 1 });

    expect(checkedNothing(state)).toBe(false);
  }, 120_000);
});
