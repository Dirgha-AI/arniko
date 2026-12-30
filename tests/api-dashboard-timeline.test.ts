/**
 * A day with events must not read as a day without them (D-032).
 *
 * `GET /api/arniko/dashboard/timeline` grouped rows by `DATE(created_at)` in the
 * database session's time zone over a `timestamptz` column, then keyed the rows
 * under a UTC date string. A session east of UTC assigned an event at 23:59 UTC
 * to the next day, so the fill loop wrote a zero on the day that had the event.
 *
 * The test drives the route against PGlite with the session set to Asia/Kolkata
 * and events at the UTC day boundary. It asserts the days and counts are UTC.
 */

import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { PGlite } from '@electric-sql/pglite';
import { createApp } from '../src/app.js';
import { ArnikoDb } from '../src/db/client.js';
import { ArnikoOrchestrator } from '../src/orchestrator.js';
import { AuditService } from '../src/audit/auditService.js';
import { Authenticator } from '../src/auth/authenticator.js';

process.env.TZ = 'UTC';

const KEY = 'arniko-timeline-test-key-0123456789';

function utcDay(offsetDays: number): string {
  const now = new Date();
  const today = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  return new Date(today + offsetDays * 86_400_000).toISOString().slice(0, 10);
}

describe('dashboard timeline reads days in UTC', () => {
  let db: PGlite;
  let application: ReturnType<typeof createApp>;
  let userId: string;

  beforeAll(async () => {
    db = new PGlite();
    await db.exec(`
      CREATE TABLE arniko_shield_events (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        user_id text NOT NULL,
        event_type text NOT NULL,
        severity text NOT NULL DEFAULT 'low',
        input_hash text NOT NULL DEFAULT '',
        reason text NOT NULL DEFAULT '',
        metadata jsonb DEFAULT '{}'::jsonb,
        created_at timestamp with time zone DEFAULT now() NOT NULL
      );
      SET TIME ZONE 'Asia/Kolkata';
    `);

    const authenticator = new Authenticator(null, { production: false, envApiKeys: [KEY] });
    await authenticator.start();
    userId = (await authenticator.principalForToken(KEY))!.userId;

    // Yesterday 23:59 UTC is already today (05:29 IST) in an Asia/Kolkata
    // session, which is the boundary the old query grouped under the wrong day.
    const yesterdayLate = `${utcDay(-1)}T23:59:00Z`;
    const todayEarly = `${utcDay(0)}T00:01:00Z`;
    await db.query(
      `INSERT INTO arniko_shield_events (user_id, event_type, created_at) VALUES
        ($1, 'blocked_request', $2),
        ($1, 'allowed_request', $3),
        ($4, 'blocked_request', $3)`,
      [userId, yesterdayLate, todayEarly, 'other-user'],
    );

    const orchestrator = new ArnikoOrchestrator({ scanners: {}, concurrency: 1 });
    const arnikoDb = {
      query: (sql: string, params?: unknown[]) => db.query(sql, params),
    } as unknown as ArnikoDb;
    application = createApp({
      orchestrator,
      db: null,
      arnikoDb,
      identity: null,
      authenticator,
      audit: new AuditService(null),
    });
  }, 60_000);

  afterAll(async () => {
    await db.close();
  });

  it('fills UTC days and puts each event on its UTC date', async () => {
    const response = await application.request('/api/arniko/dashboard/timeline?days=3', {
      headers: { authorization: `Bearer ${KEY}` },
    });
    expect(response.status).toBe(200);
    const body = (await response.json()) as Array<{
      date: string;
      blocked: number;
      allowed: number;
      redacted: number;
    }>;
    expect(body.map((entry) => entry.date)).toEqual([utcDay(-2), utcDay(-1), utcDay(0)]);
    expect(body[1]).toEqual({ date: utcDay(-1), blocked: 1, allowed: 0, redacted: 0 });
    expect(body[2]).toEqual({ date: utcDay(0), blocked: 0, allowed: 1, redacted: 0 });
  });

  it('keeps another user out of the series', async () => {
    const response = await application.request('/api/arniko/dashboard/timeline?days=3', {
      headers: { authorization: `Bearer ${KEY}` },
    });
    const body = (await response.json()) as Array<{ blocked: number; allowed: number }>;
    expect(body.reduce((total, entry) => total + entry.blocked, 0)).toBe(1);
    expect(body.reduce((total, entry) => total + entry.allowed, 0)).toBe(1);
  });
});
