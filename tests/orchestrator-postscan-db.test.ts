/**
 * Post-scan handling across the database path.
 *
 * Scanner workers persist findings as they arrive, so policy runs after rows
 * exist. These tests fail if a suppressed finding stays in the database, if an
 * escalation is only ever held in memory, or if a list read reports a clean
 * score for a scan that has findings.
 */

import { describe, it, expect, afterEach } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { PGlite } from '@electric-sql/pglite';
import { drizzle as drizzlePgLite } from 'drizzle-orm/pglite';
import { readFileSync } from 'fs';
import { eq } from 'drizzle-orm';
import { ArnikoOrchestrator } from '../src/orchestrator.js';
import type { ArnikoConfig } from '../src/orchestrator.js';
import * as schema from '../src/db/schema.js';

const SCHEMA_SQL = readFileSync(new URL('../src/db/schema.sql', import.meta.url), 'utf8');

const stub = (findings: unknown[]) => ({ run: async () => ({ status: 'completed', findings }) });

const MIXED = {
  opengrep: stub([
    {
      id: 's-1',
      tool: 'opengrep',
      severity: 'medium',
      title: 'Weak hash',
      ruleId: 'python.weak-hash',
      location: { file: '/repo/src/hash.py', line: 4 },
    },
    {
      id: 's-2',
      tool: 'opengrep',
      severity: 'critical',
      title: 'Command injection',
      ruleId: 'python.command-injection',
      location: { file: '/repo/src/run.py', line: 9 },
    },
  ]),
  betterleaks: stub([
    {
      id: 'g-1',
      tool: 'betterleaks',
      severity: 'HIGH',
      title: 'AWS key',
      location: { file: '/repo/tests/fixtures/key.py', line: 1 },
    },
  ]),
};

class StubOrchestrator extends ArnikoOrchestrator {
  private readonly stubs: Record<string, { run: () => Promise<unknown> }>;

  constructor(config: ArnikoConfig, stubs: Record<string, { run: () => Promise<unknown> }>, db: unknown) {
    super(config, db as never);
    this.stubs = stubs;
  }

  protected override createScanner(tool: string): never {
    return (this.stubs[tool] ?? null) as never;
  }
}

const tempDirs: string[] = [];

function rulesFile(document: unknown): string {
  const dir = mkdtempSync(join(tmpdir(), 'arniko-policy-db-'));
  tempDirs.push(dir);
  const path = join(dir, 'rules.json');
  writeFileSync(path, JSON.stringify(document));
  return path;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

async function database() {
  const client = new PGlite();
  await client.exec(SCHEMA_SQL);
  return drizzlePgLite(client, { schema });
}

async function run(db: unknown, tools: string[], policy?: { rulesFile?: string }) {
  const config: ArnikoConfig = {
    scanners: Object.fromEntries(tools.map((tool) => [tool, { enabled: true }])),
    ...(policy ? { policy } : {}),
  };
  const orchestrator = new StubOrchestrator(config, MIXED, db);
  const scanId = await orchestrator.startScan('user-1', 'repository', '/repo', tools);
  let details = await orchestrator.getScanDetails(scanId);
  for (let i = 0; i < 100 && details && details.status === 'running'; i++) {
    await new Promise((resolve) => setTimeout(resolve, 20));
    details = await orchestrator.getScanDetails(scanId);
  }
  return { orchestrator, scanId, details: details! };
}

const SUPPRESS_FIXTURES = {
  version: 1,
  rules: [
    {
      id: 'fixtures-are-not-secrets',
      action: 'suppress',
      match: [{ field: 'file', operator: 'contains', value: 'tests/fixtures' }],
    },
  ],
};

describe('policy results survive the database', () => {
  it('does not leave a suppressed finding in the stored rows', async () => {
    const db = await database();
    const file = rulesFile(SUPPRESS_FIXTURES);

    const { orchestrator, scanId } = await run(db, Object.keys(MIXED), { rulesFile: file });
    const readBack = await orchestrator.getFindings(scanId);

    expect(readBack?.findings.map((f) => f.title)).toEqual(['Command injection', 'Weak hash']);
    expect(readBack?.risk.score).toBe(9);
  });

  it('stores a severity an escalation rule raised', async () => {
    const db = await database();
    const file = rulesFile({
      version: 1,
      rules: [
        {
          id: 'weak-hash-is-high',
          action: 'escalate',
          severity: 'high',
          match: [{ field: 'title', operator: 'contains', value: 'Weak hash' }],
        },
      ],
    });

    const { orchestrator, scanId } = await run(db, Object.keys(MIXED), { rulesFile: file });
    const readBack = await orchestrator.getFindings(scanId);

    expect(readBack?.findings.find((f) => f.title === 'Weak hash')?.severity).toBe('high');
    expect(readBack?.risk.counts.high).toBe(2);
  });

  it('keeps a finding rule id across the rewrite', async () => {
    const db = await database();
    const file = rulesFile(SUPPRESS_FIXTURES);

    const { orchestrator, scanId } = await run(db, Object.keys(MIXED), { rulesFile: file });
    const readBack = await orchestrator.getFindings(scanId);

    expect(readBack?.findings[0]?.ruleId).toBe('python.command-injection');
  });

  it('records the score a list read returns', async () => {
    const db = await database();

    const { orchestrator } = await run(db, Object.keys(MIXED));
    const [listed] = await orchestrator.listScans('user-1');

    expect(listed?.risk).toEqual({
      score: 13,
      level: 'critical',
      counts: { critical: 1, high: 1, medium: 1, low: 0, info: 0 },
      sla: 'P2',
      bySla: { P0: 0, P1: 0, P2: 2, P3: 1, P4: 0, excluded: 0 },
    });
    expect(listed?.findings).toEqual([]);
  });

  it('keeps a finding’s declared risk context through the database', async () => {
    const db = await database();
    const contextual = {
      opengrep: stub([
        {
          id: 's-1',
          tool: 'opengrep',
          severity: 'critical',
          title: 'Exposed deserialisation',
          metadata: {
            risk: { state: 'exploitable', exposure: 'internet', exploitability: 'kev', assetValue: 'production' },
          },
          location: { file: '/repo/src/api.ts', line: 12 },
        },
      ]),
    };
    const orchestrator = new StubOrchestrator(
      { scanners: { opengrep: { enabled: true } } },
      contextual,
      db
    );

    const scanId = await orchestrator.startScan('user-1', 'repository', '/repo', ['opengrep']);
    let details = await orchestrator.getScanDetails(scanId);
    for (let i = 0; i < 100 && details && details.status === 'running'; i++) {
      await new Promise((resolve) => setTimeout(resolve, 20));
      details = await orchestrator.getScanDetails(scanId);
    }

    // The context is stored in the finding's metadata and the decomposition is
    // recomputed on read, so a database-backed read reports the same class and
    // provenance the in-memory one does.
    const readBack = await orchestrator.getFindings(scanId);
    expect(readBack?.findings[0]?.risk?.sla).toBe('P0');
    expect(readBack?.findings[0]?.risk?.reachability).toMatchObject({
      value: 1,
      source: 'proof',
      provenance: 'measured',
    });
    expect(readBack?.findings[0]?.risk?.score).toBe(9.5);
    expect(readBack?.risk.sla).toBe('P0');
  });

  it('rolls the rewrite back when a post-policy insert is rejected', async () => {
    const db = await database();
    // The workers stored this finding as `medium`; the policy raises it to
    // `critical`, and Postgres refuses that value. The rewrite must leave the
    // rows the workers committed intact rather than a prefix of its own set.
    const client = db.$client as unknown as { exec: (sql: string) => Promise<unknown> };
    await client.exec(`
      CREATE FUNCTION reject_escalated_row() RETURNS trigger AS $$
      BEGIN
        IF NEW.title = 'Weak hash' AND NEW.severity = 'critical' THEN
          RAISE EXCEPTION 'simulated write failure';
        END IF;
        RETURN NEW;
      END;
      $$ LANGUAGE plpgsql;
      CREATE TRIGGER reject_escalated_row BEFORE INSERT ON arniko_findings
      FOR EACH ROW EXECUTE FUNCTION reject_escalated_row();
    `);
    const file = rulesFile({
      version: 1,
      rules: [
        {
          id: 'weak-hash-is-critical',
          action: 'escalate',
          severity: 'critical',
          match: [{ field: 'title', operator: 'contains', value: 'Weak hash' }],
        },
      ],
    });

    const { orchestrator, scanId, details } = await run(db, Object.keys(MIXED), { rulesFile: file });
    const readBack = await orchestrator.getFindings(scanId);

    expect(details.status).toBe('failed');
    expect(details.error).toContain('policy-adjusted findings could not be persisted');
    // Both rows the workers committed survive the failed rewrite, at the
    // severity they were stored with.
    expect(readBack?.findings.map((f) => `${f.title}/${f.severity}`).sort()).toEqual([
      'AWS key/high',
      'Command injection/critical',
      'Weak hash/medium',
    ]);
  });

  it('keeps scoring a stored scan with the context it was scored with', async () => {
    const db = await database();
    const target = mkdtempSync(join(tmpdir(), 'arniko-context-'));
    tempDirs.push(target);
    const compose = join(target, 'docker-compose.yml');
    writeFileSync(compose, 'services:\n  api:\n    ports:\n      - "8080:8080"\n');

    const contextual = {
      opengrep: stub([
        {
          id: 's-1',
          tool: 'opengrep',
          severity: 'high',
          title: 'SSRF',
          metadata: { service: 'api' },
          location: { file: join(target, 'src/app.py'), line: 3 },
        },
      ]),
    };
    const orchestrator = new StubOrchestrator({ scanners: { opengrep: { enabled: true } } }, contextual, db);
    const scanId = await orchestrator.startScan('user-1', 'repository', target, ['opengrep']);

    let details = await orchestrator.getScanDetails(scanId);
    for (let i = 0; i < 100 && details && details.status === 'running'; i++) {
      await new Promise((resolve) => setTimeout(resolve, 20));
      details = await orchestrator.getScanDetails(scanId);
    }
    const scored = await orchestrator.getFindings(scanId);
    expect(scored?.findings[0]?.risk?.exposure.value).toBe(1);

    // The checkout moves on: the descriptor that explained the exposure is gone.
    // A read of this scan must still report what the scan saw, not what the tree
    // says today.
    rmSync(compose);

    const readBack = await orchestrator.getFindings(scanId);
    expect(readBack?.findings[0]?.risk?.exposure).toMatchObject({
      value: 1,
      provenance: 'measured',
      source: 'deployment',
    });
    expect(readBack?.findings[0]?.risk?.sla).toBe(scored?.findings[0]?.risk?.sla);
    expect(readBack?.risk).toEqual(scored?.risk);
  });

  it('recovers a scan whose terminal write failed with the context it captured', async () => {
    const db = await database();
    const target = mkdtempSync(join(tmpdir(), 'arniko-recover-'));
    tempDirs.push(target);
    const compose = join(target, 'docker-compose.yml');
    writeFileSync(compose, 'services:\n  api:\n    ports:\n      - "8080:8080"\n');

    const contextual = {
      opengrep: stub([
        {
          id: 's-1',
          tool: 'opengrep',
          severity: 'high',
          title: 'SSRF',
          metadata: { service: 'api' },
          location: { file: join(target, 'src/app.py'), line: 3 },
        },
      ]),
    };
    const orchestrator = new StubOrchestrator({ scanners: { opengrep: { enabled: true } } }, contextual, db);
    const scanId = await orchestrator.startScan('user-1', 'repository', target, ['opengrep']);

    let details = await orchestrator.getScanDetails(scanId);
    for (let i = 0; i < 100 && details && details.status === 'running'; i++) {
      await new Promise((resolve) => setTimeout(resolve, 20));
      details = await orchestrator.getScanDetails(scanId);
    }

    // The terminal write never landed and the tree moved on before the record was
    // repaired. The recovery has to carry the captured context with it, or the
    // next process scores this scan against a tree it never saw.
    await db
      .update(schema.scans)
      .set({ status: 'running', metadata: { scanners: [] } })
      .where(eq(schema.scans.id, scanId));
    rmSync(compose);

    // The read that repairs the record must score with the snapshot it is about
    // to persist, not with the tree as it is now: the response and the row have
    // to agree, and so must every later read.
    const reconciling = await orchestrator.getScanDetails(scanId);
    expect(reconciling?.findings[0]?.risk?.exposure.value).toBe(1);
    expect(reconciling?.risk?.sla).toBe(details?.risk?.sla);

    const later = new StubOrchestrator({ scanners: { opengrep: { enabled: true } } }, contextual, db);
    const readBack = await later.getFindings(scanId);

    expect(readBack?.findings[0]?.risk?.exposure).toMatchObject({
      value: 1,
      provenance: 'measured',
      source: 'deployment',
    });
    expect(readBack?.risk.sla).toBe(details?.risk?.sla);
  });

  it('records the scoring context with the scan before any scanner runs', async () => {
    const db = await database();
    const target = mkdtempSync(join(tmpdir(), 'arniko-context-early-'));
    tempDirs.push(target);
    writeFileSync(join(target, 'docker-compose.yml'), 'services:\n  api:\n    ports:\n      - "8080:8080"\n');

    const contextual = {
      opengrep: stub([
        {
          id: 's-1',
          tool: 'opengrep',
          severity: 'high',
          title: 'SSRF',
          metadata: { service: 'api' },
          location: { file: join(target, 'src/app.py'), line: 3 },
        },
      ]),
    };
    const orchestrator = new StubOrchestrator({ scanners: { opengrep: { enabled: true } } }, contextual, db);
    const scanId = await orchestrator.startScan('user-1', 'repository', target, ['opengrep']);

    // A process that exits mid-scan leaves the snapshot behind, so it does not
    // depend on the completion write ever landing.
    const row = await db.query.scans.findFirst({ where: eq(schema.scans.id, scanId) });
    const context = row?.metadata?.['riskContext'] as
      | { deployment?: { services?: Array<[string, { exposure: string }]> } }
      | undefined;

    expect(context?.deployment?.services?.some(([, service]) => service.exposure === 'internet')).toBe(true);
  });

  it('stores the score the scan details report', async () => {
    const db = await database();
    const file = rulesFile(SUPPRESS_FIXTURES);

    const { details } = await run(db, Object.keys(MIXED), { rulesFile: file });
    const stored = (details.risk ?? { score: -1 }).score;

    expect(stored).toBe(9);
    expect(details.findings).toHaveLength(2);
  });

  it('carries the score through a recovered terminal write', async () => {
    const db = await database();

    const { orchestrator, scanId } = await run(db, Object.keys(MIXED));
    // A terminal write that never landed: the row still says running and holds
    // no score, while this process knows both.
    await db
      .update(schema.scans)
      .set({ status: 'running', metadata: { scanners: [] } })
      .where(eq(schema.scans.id, scanId));

    const details = await orchestrator.getScanDetails(scanId);
    const [listed] = await orchestrator.listScans('user-1');

    expect(details?.risk?.score).toBe(13);
    expect(listed?.risk?.score).toBe(13);
  });
});
