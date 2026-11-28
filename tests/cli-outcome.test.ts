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
import { checkedNothing } from '../src/cliOutcome.js';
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
  });
});
