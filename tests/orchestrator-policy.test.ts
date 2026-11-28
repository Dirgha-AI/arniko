/**
 * Orchestrator failure policy.
 *
 * The rules under test:
 *  - one scanner failing costs one scanner, never the run;
 *  - findings already collected survive a later failure;
 *  - a skipped scanner is reported with its reason;
 *  - a scan where nothing completed is `failed`, not a clean result;
 *  - a persistence failure surfaces instead of being swallowed.
 */

import { describe, it, expect } from 'vitest';
import { PGlite } from '@electric-sql/pglite';
import { drizzle as drizzlePgLite } from 'drizzle-orm/pglite';
import { mkdtempSync, readFileSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { eq } from 'drizzle-orm';
import { ArnikoOrchestrator } from '../src/orchestrator.js';
import type { ArnikoConfig } from '../src/orchestrator.js';
import * as schema from '../src/db/schema.js';

const SCHEMA_SQL = readFileSync(new URL('../src/db/schema.sql', import.meta.url), 'utf8');

const COMPLETED = {
  run: async () => ({
    status: 'completed',
    findings: [
      {
        id: 'f-1',
        tool: 'opengrep',
        severity: 'HIGH',
        title: 'SQL injection',
        description: 'user input reaches a query',
        location: { file: '/tmp/target/app.py', line: 12 },
        ruleId: 'python.lang.security.audit.formatted-sql-query',
        cwe: 'CWE-89',
      },
    ],
  }),
};

const CLEAN = { run: async () => ({ status: 'completed', findings: [] }) };
const SKIPPED = { run: async () => ({ status: 'skipped', reason: 'trivy CLI not found', findings: [] }) };
const THROWS = {
  run: async () => {
    throw new Error('adapter exploded');
  },
};
const FAILED = { run: async () => ({ status: 'failed', error: 'binary exited 2', findings: [] }) };

class StubOrchestrator extends ArnikoOrchestrator {
  private readonly stubs: Record<string, { run: () => Promise<unknown> }>;

  constructor(config: ArnikoConfig, db: unknown, stubs: Record<string, { run: () => Promise<unknown> }>) {
    super(config, db as never);
    this.stubs = stubs;
  }

  protected override createScanner(tool: string): never {
    return (this.stubs[tool] ?? null) as never;
  }
}

function configFor(tools: string[]): ArnikoConfig {
  return { scanners: Object.fromEntries(tools.map((tool) => [tool, { enabled: true }])) };
}

async function runStubbed(
  stubs: Record<string, { run: () => Promise<unknown> }>,
  db: unknown = null
) {
  const tools = Object.keys(stubs);
  const orchestrator = new StubOrchestrator(configFor(tools), db, stubs);
  const scanId = await orchestrator.startScan('user-1', 'repository', '/tmp/target', tools);
  let details = await orchestrator.getScanDetails(scanId);
  for (let i = 0; i < 50 && details && details.status !== 'completed' && details.status !== 'failed'; i++) {
    await new Promise((r) => setTimeout(r, 20));
    details = await orchestrator.getScanDetails(scanId);
  }
  return { scanId, details: details! };
}

describe('scanner failure isolation', () => {
  it('keeps findings from scanners that completed when a later scanner throws', async () => {
    const { details } = await runStubbed({ opengrep: COMPLETED, codeql: THROWS, bandit: CLEAN });

    expect(details.status).toBe('completed');
    expect(details.findings).toHaveLength(1);
    expect(details.findings[0]?.title).toBe('SQL injection');

    const codeql = details.scanners.find((s) => s.tool === 'codeql');
    expect(codeql?.status).toBe('failed');
    expect(codeql?.reason).toContain('adapter exploded');
    expect(details.scanners.find((s) => s.tool === 'opengrep')?.status).toBe('completed');
  });

  it('reports a skipped scanner with its reason and does not fail the scan', async () => {
    const { details } = await runStubbed({ opengrep: CLEAN, trivy: SKIPPED });

    expect(details.status).toBe('completed');
    const trivy = details.scanners.find((s) => s.tool === 'trivy');
    expect(trivy?.status).toBe('skipped');
    expect(trivy?.reason).toBe('trivy CLI not found');
  });

  it('records a failed scanner and keeps scanning the rest', async () => {
    const { details } = await runStubbed({ opengrep: COMPLETED, grype: FAILED });

    expect(details.status).toBe('completed');
    expect(details.findings).toHaveLength(1);
    expect(details.scanners.find((s) => s.tool === 'grype')?.reason).toBe('binary exited 2');
  });

  it('fails the scan when no scanner completed, and names why', async () => {
    const { details } = await runStubbed({ trivy: SKIPPED, codeql: THROWS });

    expect(details.status).toBe('failed');
    expect(details.error).toContain('no scanner completed a scan');
    expect(details.error).toContain('trivy skipped (trivy CLI not found)');
    expect(details.error).toContain('codeql failed (adapter exploded)');
  });

  it('normalises the severity of whatever the adapter emits', async () => {
    const { details } = await runStubbed({ opengrep: COMPLETED });

    expect(details.findings[0]?.severity).toBe('high');
    expect(details.findings[0]?.message).toBe('SQL injection: user input reaches a query');
    expect(details.findings[0]?.file).toBe('/tmp/target/app.py');
    expect(details.findings[0]?.line).toBe(12);
  });

  it('marks a requested tool it has no adapter for as skipped', async () => {
    const orchestrator = new StubOrchestrator(
      { scanners: { 'not-a-scanner': { enabled: true } } },
      null,
      {}
    );
    const scanId = await orchestrator.startScan('user-1', 'repository', '/tmp/target', ['not-a-scanner']);
    let details = await orchestrator.getScanDetails(scanId);
    for (let i = 0; i < 50 && details && details.status === 'running'; i++) {
      await new Promise((r) => setTimeout(r, 20));
      details = await orchestrator.getScanDetails(scanId);
    }

    expect(details?.scanners[0]?.status).toBe('skipped');
    expect(details?.scanners[0]?.reason).toContain("unknown scanner 'not-a-scanner'");
    expect(details?.status).toBe('failed');
  });

  it('skips a scanner its licence does not permit in a hosted deployment, naming the licence', async () => {
    const tools = ['bearer', 'betterleaks'];
    const orchestrator = new StubOrchestrator(
      { deployment: 'hosted', scanners: configFor(tools).scanners },
      null,
      { bearer: CLEAN, betterleaks: CLEAN }
    );
    const scanId = await orchestrator.startScan('user-1', 'repository', '/tmp/target', tools);
    let details = await orchestrator.getScanDetails(scanId);
    for (let i = 0; i < 50 && details && details.status !== 'completed' && details.status !== 'failed'; i++) {
      await new Promise((r) => setTimeout(r, 20));
      details = await orchestrator.getScanDetails(scanId);
    }

    const bearer = details?.scanners.find((s) => s.tool === 'bearer');
    expect(bearer?.status).toBe('skipped');
    expect(bearer?.reason).toContain('Elastic-2.0');
    expect(bearer?.reason).toContain('ARNIKO_DEPLOYMENT=hosted');

    // The gate is per licence, not per deployment: a permissive scanner beside
    // it still runs, which is what keeps the exclusion from swallowing a run.
    expect(details?.scanners.find((s) => s.tool === 'betterleaks')?.status).toBe('completed');
    expect(details?.status).toBe('completed');
  });

  it('runs the same scanner in a self-hosted deployment', async () => {
    const tools = ['bearer'];
    const orchestrator = new StubOrchestrator(
      { deployment: 'self-hosted', scanners: configFor(tools).scanners },
      null,
      { bearer: CLEAN }
    );
    const scanId = await orchestrator.startScan('user-1', 'repository', '/tmp/target', tools);
    let details = await orchestrator.getScanDetails(scanId);
    for (let i = 0; i < 50 && details && details.status !== 'completed' && details.status !== 'failed'; i++) {
      await new Promise((r) => setTimeout(r, 20));
      details = await orchestrator.getScanDetails(scanId);
    }

    expect(details?.scanners[0]?.status).toBe('completed');
  });

  it('records a disabled tool as skipped rather than silently dropping it', async () => {
    const orchestrator = new StubOrchestrator({ scanners: { opengrep: { enabled: false } } }, null, {});
    const scanId = await orchestrator.startScan('user-1', 'repository', '/tmp/target', ['opengrep']);
    let details = await orchestrator.getScanDetails(scanId);
    for (let i = 0; i < 50 && details && details.status === 'running'; i++) {
      await new Promise((r) => setTimeout(r, 20));
      details = await orchestrator.getScanDetails(scanId);
    }
    expect(details?.scanners[0]).toMatchObject({ tool: 'opengrep', status: 'skipped', reason: 'disabled in configuration' });
    expect(details?.status).toBe('failed');
  });
});

describe('scan ownership', () => {
  it('reports which user a scan belongs to, and null for unknown ids', async () => {
    const orchestrator = new StubOrchestrator(
      { scanners: { opengrep: { enabled: true } } },
      null,
      { opengrep: CLEAN }
    );
    const scanId = await orchestrator.startScan('owner-user', 'repository', '/tmp/target', ['opengrep']);

    expect(await orchestrator.getScanOwner(scanId)).toBe('owner-user');
    expect(await orchestrator.getScanOwner('not-a-uuid')).toBeNull();
    expect(await orchestrator.getScanOwner('00000000-0000-4000-8000-000000000000')).toBeNull();
  });
});

describe('persistence', () => {
  it('persists findings through the shipped schema.sql and reads them back', async () => {
    const client = new PGlite();
    await client.exec(SCHEMA_SQL);
    const db = drizzlePgLite(client, { schema });

    const { scanId, details } = await runStubbed({ opengrep: COMPLETED }, db);
    expect(details.status).toBe('completed');

    const readBack = await new (class extends ArnikoOrchestrator {})(
      { scanners: {} },
      db as never
    ).getFindings(scanId);

    expect(readBack?.count).toBe(1);
    expect(readBack?.findings[0]?.title).toBe('SQL injection');
    expect(readBack?.findings[0]?.severity).toBe('high');
    expect(readBack?.findings[0]?.file).toBe('/tmp/target/app.py');
    expect(readBack?.findings[0]?.line).toBe(12);

    // The rule that fired and the CWE it maps to stay distinguishable, and a
    // database read agrees with the in-memory one about which is which.
    const ruleId = 'python.lang.security.audit.formatted-sql-query';
    expect(details.findings[0]?.ruleId).toBe(ruleId);
    expect(readBack?.findings[0]?.ruleId).toBe(ruleId);
    expect(readBack?.findings[0]?.cwe).toBe('CWE-89');
  });

  it('surfaces a findings insert failure instead of reporting success', async () => {
    const client = new PGlite();
    await client.exec(SCHEMA_SQL);
    // Reject writes while leaving reads intact, so the test isolates the
    // persistence failure from any read-path error.
    await client.exec(`
      CREATE FUNCTION reject_finding_insert() RETURNS trigger AS $$
      BEGIN RAISE EXCEPTION 'simulated write failure'; END;
      $$ LANGUAGE plpgsql;
      CREATE TRIGGER reject_finding_insert BEFORE INSERT ON arniko_findings
      FOR EACH ROW EXECUTE FUNCTION reject_finding_insert();
    `);
    const db = drizzlePgLite(client, { schema });

    const { details } = await runStubbed({ opengrep: COMPLETED }, db);

    expect(details.status).toBe('failed');
    expect(details.error).toContain('could not be persisted');
    expect(details.scanners.find((s) => s.tool === 'opengrep')?.status).toBe('failed');
  });

  it('serves the known terminal state when the row never received it', async () => {
    const client = new PGlite();
    await client.exec(SCHEMA_SQL);
    // Block every status write: the row stays `running` while the process
    // knows the outcome.
    await client.exec(`
      CREATE FUNCTION reject_scan_update() RETURNS trigger AS $$
      BEGIN RAISE EXCEPTION 'simulated write failure'; END;
      $$ LANGUAGE plpgsql;
      CREATE TRIGGER reject_scan_update BEFORE UPDATE ON arniko_scans
      FOR EACH ROW EXECUTE FUNCTION reject_scan_update();
    `);
    const db = drizzlePgLite(client, { schema });

    const orchestrator = new StubOrchestrator(
      { scanners: { opengrep: { enabled: true } } },
      db,
      { opengrep: COMPLETED }
    );
    const scanId = await orchestrator.startScan('user-1', 'repository', '/tmp/target', ['opengrep']);
    for (let i = 0; i < 100; i++) {
      if (await orchestrator.isComplete(scanId)) break;
      await new Promise((r) => setTimeout(r, 20));
    }

    // The row is still `running`; the process knows better.
    const row = await db.query.scans.findFirst({ where: eq(schema.scans.id, scanId) });
    expect(row?.status).toBe('running');

    // The outcome is `failed` (the status could not be persisted) rather than
    // a silent `running`, and the per-scanner report survives.
    expect(await orchestrator.getStatus(scanId)).toBe('failed');
    expect(await orchestrator.isComplete(scanId)).toBe(true);
    const details = await orchestrator.getScanDetails(scanId);
    expect(details?.status).toBe('failed');
    // The reason names both halves: the scanners ran, the record did not land.
    expect(details?.error).toContain('scanners finished (opengrep completed (1 finding(s)))');
    expect(details?.error).toContain('could not be persisted');
    expect(details?.scanners.map((s) => s.tool)).toEqual(['opengrep']);
    expect(details?.findings).toHaveLength(1);
  });

  it('surfaces a scan insert failure at startScan instead of leaving the scan pending', async () => {
    const client = new PGlite();
    await client.exec(SCHEMA_SQL);
    await client.exec('ALTER TABLE arniko_scans DROP COLUMN target_id');
    const db = drizzlePgLite(client, { schema });

    const orchestrator = new StubOrchestrator({ scanners: { opengrep: { enabled: true } } }, db, { opengrep: COMPLETED });
    await expect(
      orchestrator.startScan('user-1', 'repository', '/tmp/target', ['opengrep'])
    ).rejects.toThrow(/could not be persisted/);
  });
});

describe('the policy record', () => {
  it('records which rule suppressed what, so a filtered scan cannot read as a narrow one', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'arniko-policy-'));
    const rulesFile = join(dir, 'rules.json');
    writeFileSync(
      rulesFile,
      JSON.stringify({
        version: 1,
        rules: [
          {
            id: 'fixture-paths',
            description: 'the fixture tree is deliberately vulnerable',
            action: 'suppress',
            match: [{ field: 'file', operator: 'contains', value: '/tmp/target' }],
          },
        ],
      })
    );

    const orchestrator = new StubOrchestrator(
      { ...configFor(['opengrep']), policy: { rulesFile } },
      null,
      { opengrep: COMPLETED }
    );
    const scanId = await orchestrator.startScan('user-1', 'repository', '/tmp/target', ['opengrep']);
    let details = await orchestrator.getScanDetails(scanId);
    for (let i = 0; i < 50 && details && details.status !== 'completed' && details.status !== 'failed'; i++) {
      await new Promise((r) => setTimeout(r, 20));
      details = await orchestrator.getScanDetails(scanId);
    }

    // The finding is gone from the result, which is the whole point: without the
    // record below, this scan is indistinguishable from one that found nothing.
    expect(details?.findings).toHaveLength(0);
    expect(details?.policy).toEqual([{ ruleId: 'fixture-paths', action: 'suppress', matched: 1 }]);
  });
});
