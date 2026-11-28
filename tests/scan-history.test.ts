/**
 * Wave 1 — a scan history that cannot be read as a clean bill of health.
 *
 * The rows come from a real database carrying the shipped DDL, so this exercises
 * the query the server runs rather than a mapping over a literal. Three rows
 * matter, and the difference between them is the product:
 *
 * - a scan that finished and found nothing (findings 0, nothingAnalysed false),
 * - a scan that failed before it could look (findings null, nothingAnalysed
 *   true, the error kept),
 * - a scan still running (findings null, nothingAnalysed null).
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { drizzle as drizzlePgLite } from 'drizzle-orm/pglite';
import { PGlite } from '@electric-sql/pglite';
import { ArnikoOrchestrator, encodeHistoryCursor } from '../src/orchestrator.js';
import * as schema from '../src/db/schema.js';

const SCHEMA_SQL = readFileSync(new URL('../src/db/schema.sql', import.meta.url), 'utf8');

const ORG = '11111111-1111-4111-8111-111111111111';
const OTHER_ORG = '22222222-2222-4222-8222-222222222222';

let client: PGlite;
let db: ReturnType<typeof drizzlePgLite<typeof schema>>;
let orchestrator: ArnikoOrchestrator;

beforeEach(async () => {
  client = new PGlite();
  await client.exec(SCHEMA_SQL);
  db = drizzlePgLite(client, { schema });
  orchestrator = new ArnikoOrchestrator({ scanners: {}, concurrency: 1 }, db as never);
});

afterEach(async () => {
  await orchestrator.close();
  await client.close();
});

interface Seeded {
  id: string;
  org?: string;
  status: string;
  createdAt: Date;
  error?: string;
  scanners?: Array<{ tool: string; status: 'completed' | 'skipped' | 'failed'; durationMs: number; findings: number; reason?: string }>;
  findings?: Array<{ severity: 'critical' | 'high' | 'medium' | 'low' | 'info'; tool: string; title: string }>;
}

async function seed(rows: Seeded[]): Promise<void> {
  for (const row of rows) {
    await db.insert(schema.scans).values({
      id: row.id,
      userId: 'user-1',
      organisationId: row.org ?? ORG,
      status: row.status as never,
      targetType: 'repository',
      targetId: '/srv/code',
      tools: ['opengrep'],
      startedAt: row.createdAt,
      createdAt: row.createdAt,
      completedAt: row.status === 'running' ? null : row.createdAt,
      error: row.error ?? null,
      metadata: row.scanners ? { scanners: row.scanners } : {},
    });
    for (const finding of row.findings ?? []) {
      await db.insert(schema.findings).values({
        scanId: row.id,
        tool: finding.tool,
        severity: finding.severity,
        title: finding.title,
        description: finding.title,
      });
    }
  }
}

const uuid = (n: number) => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;
const base = new Date('2026-11-20T10:00:00.000Z');
const at = (minutes: number) => new Date(base.getTime() + minutes * 60_000);

describe('scanHistory', () => {
  it('keeps a failed scan out of the clean-reading shape: no counts, the error, nothingAnalysed set', async () => {
    await seed([
      {
        id: uuid(1),
        status: 'failed',
        createdAt: at(0),
        error: 'opengrep could not run: binary missing from PATH',
        scanners: [{ tool: 'opengrep', status: 'failed', durationMs: 12, findings: 0, reason: 'binary missing' }],
      },
    ]);

    const { rows } = await orchestrator.scanHistory(ORG);
    expect(rows).toHaveLength(1);
    const [row] = rows;

    expect(row!.status).toBe('failed');
    expect(row!.findings).toBeNull();
    expect(row!.nothingAnalysed).toBe(true);
    expect(row!.error).toBe('opengrep could not run: binary missing from PATH');
    expect(row!.scanners).toEqual({ completed: 0, skipped: 0, failed: 1 });
  });

  it('reports a completed scan that found nothing as analysed, with a real zero', async () => {
    await seed([
      {
        id: uuid(2),
        status: 'completed',
        createdAt: at(1),
        scanners: [{ tool: 'opengrep', status: 'completed', durationMs: 900, findings: 0 }],
      },
    ]);

    const { rows } = await orchestrator.scanHistory(ORG);
    expect(rows[0]!.findings).toEqual({ total: 0, bySeverity: {} });
    expect(rows[0]!.nothingAnalysed).toBe(false);
    expect(rows[0]!.error).toBeUndefined();
  });

  it('does not claim an outcome for a scan that has not finished', async () => {
    await seed([{ id: uuid(3), status: 'running', createdAt: at(2) }]);

    const { rows } = await orchestrator.scanHistory(ORG);
    expect(rows[0]!.status).toBe('running');
    expect(rows[0]!.findings).toBeNull();
    expect(rows[0]!.nothingAnalysed).toBeNull();
  });

  it('counts findings by severity for a completed scan that found some', async () => {
    await seed([
      {
        id: uuid(4),
        status: 'completed',
        createdAt: at(3),
        scanners: [{ tool: 'opengrep', status: 'completed', durationMs: 400, findings: 2 }],
        findings: [
          { severity: 'high', tool: 'opengrep', title: 'SQL injection' },
          { severity: 'high', tool: 'opengrep', title: 'Command injection' },
          { severity: 'low', tool: 'opengrep', title: 'Weak hash' },
        ],
      },
    ]);

    const { rows } = await orchestrator.scanHistory(ORG);
    expect(rows[0]!.findings).toEqual({ total: 3, bySeverity: { high: 2, low: 1 } });
  });

  it('reports a record whose scanner list was never written from its findings, not as unanalysed', async () => {
    // A row can carry findings and no scanner metadata: the metadata column was
    // added after the first scans were stored. Reading that as "nothing
    // analysed" would hide findings the scan actually produced.
    await seed([
      {
        id: uuid(7),
        status: 'completed',
        createdAt: at(0),
        findings: [
          { severity: 'high', tool: 'opengrep', title: 'SQL injection' },
          { severity: 'medium', tool: 'opengrep', title: 'Open redirect' },
        ],
      },
    ]);

    const { rows } = await orchestrator.scanHistory(ORG);
    expect(rows[0]!.nothingAnalysed).toBe(false);
    expect(rows[0]!.findings).toEqual({ total: 2, bySeverity: { high: 1, medium: 1 } });
  });

  it('never shows another organisation a scan', async () => {
    await seed([
      { id: uuid(5), org: ORG, status: 'completed', createdAt: at(0) },
      { id: uuid(6), org: OTHER_ORG, status: 'completed', createdAt: at(1) },
    ]);

    const { rows } = await orchestrator.scanHistory(ORG);
    expect(rows.map((row) => row.scanId)).toEqual([uuid(5)]);
    expect(await orchestrator.scanHistory(OTHER_ORG)).toMatchObject({ rows: [{ scanId: uuid(6) }] });
  });

  it('pages newest first with a cursor, without repeating or skipping a row', async () => {
    await seed([
      { id: uuid(11), status: 'completed', createdAt: at(0) },
      { id: uuid(12), status: 'completed', createdAt: at(1) },
      { id: uuid(13), status: 'completed', createdAt: at(2) },
    ]);

    const first = await orchestrator.scanHistory(ORG, { limit: 2 });
    expect(first.rows.map((row) => row.scanId)).toEqual([uuid(13), uuid(12)]);
    expect(first.nextCursor).not.toBeNull();

    const second = await orchestrator.scanHistory(ORG, { limit: 2, cursor: first.nextCursor! });
    expect(second.rows.map((row) => row.scanId)).toEqual([uuid(11)]);
    // No fourth row exists, so there is no next page and no cursor to offer.
    expect(second.nextCursor).toBeNull();
  });

  it('breaks a tie on the same instant by id, and never repeats a row', async () => {
    // Two scans can share a created_at to the millisecond. An offset page would
    // repeat one of them; the id in the cursor is what keeps the page exact.
    await seed([
      { id: uuid(51), status: 'completed', createdAt: at(0) },
      { id: uuid(52), status: 'completed', createdAt: at(0) },
      { id: uuid(53), status: 'completed', createdAt: at(0) },
    ]);

    const first = await orchestrator.scanHistory(ORG, { limit: 2 });
    const second = await orchestrator.scanHistory(ORG, { limit: 2, cursor: first.nextCursor! });
    const seen = [...first.rows, ...second.rows].map((row) => row.scanId);

    expect(seen).toHaveLength(3);
    expect(new Set(seen).size).toBe(3);
    expect(seen).toEqual([uuid(53), uuid(52), uuid(51)]);
  });

  it('filters by status', async () => {
    await seed([
      { id: uuid(21), status: 'completed', createdAt: at(0) },
      { id: uuid(22), status: 'failed', createdAt: at(1), error: 'boom' },
    ]);

    const failed = await orchestrator.scanHistory(ORG, { status: ['failed'] });
    expect(failed.rows.map((row) => row.scanId)).toEqual([uuid(22)]);
  });

  it('shows a cancelled scan under the failed filter, since that is what it is reported as', async () => {
    // The orchestrator stores 'cancelled' and reports 'failed'. A filter that
    // only matched the stored value would drop the row from its own history.
    await seed([
      { id: uuid(41), status: 'cancelled', createdAt: at(0), error: 'cancelled by the caller' },
      { id: uuid(42), status: 'completed', createdAt: at(1) },
    ]);

    const failed = await orchestrator.scanHistory(ORG, { status: ['failed'] });
    expect(failed.rows.map((row) => row.scanId)).toEqual([uuid(41)]);
    expect(failed.rows[0]!.status).toBe('failed');
    expect(failed.rows[0]!.error).toBe('cancelled by the caller');
  });

  it('refuses a cursor it did not issue', async () => {
    await expect(orchestrator.scanHistory(ORG, { cursor: 'not-a-cursor' })).rejects.toThrow(
      /not a cursor this server issued/
    );
  });

  it('round-trips the cursor it hands out', async () => {
    const cursor = encodeHistoryCursor(at(5), uuid(31));
    await seed([{ id: uuid(31), status: 'completed', createdAt: at(5) }]);
    const page = await orchestrator.scanHistory(ORG, { cursor });
    expect(page.rows).toEqual([]);
  });
});

describe('scanHistory without a database', () => {
  it('reports a scan the process holds, and reads a run with no scanners as unanalysed', async () => {
    // The quick-start deployment has no database, so this branch is the one that
    // serves history there. Nothing here is seeded: the row is what a real scan
    // leaves behind.
    const memory = new ArnikoOrchestrator({ scanners: {}, concurrency: 1 });
    try {
      // A tenant needs a project; this row's project is not what the test reads.
      const scanId = await memory.startScan('user-1', 'repository', process.cwd(), [], {
        organisationId: ORG,
        projectId: '00000000-0000-4000-8000-000000000099',
      });
      for (let waited = 0; waited < 5000; waited += 50) {
        const details = await memory.getScanDetails(scanId);
        if (details && (details.status === 'completed' || details.status === 'failed')) break;
        await new Promise((resolve) => setTimeout(resolve, 50));
      }

      const { rows, nextCursor } = await memory.scanHistory(ORG, { limit: 5 });
      expect(rows).toHaveLength(1);
      expect(rows[0]!.scanId).toBe(scanId);
      expect(rows[0]!.nothingAnalysed).toBe(true);
      expect(rows[0]!.findings).toBeNull();
      expect(nextCursor).toBeNull();
    } finally {
      await memory.close();
    }
  });
});
