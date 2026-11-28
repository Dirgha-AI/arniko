/**
 * A figure a dashboard renders has to have been read from somewhere.
 *
 * The defect these tests exist for shipped in `src/app.ts` and `src/api/dashboard.ts`:
 * two endpoints answered constant zeros for every organisation and every request,
 * a latency was computed from an event count, and a person with no stored risk
 * score read 50 — the exact middle of the scale — beside "No significant risk
 * factors detected". A customer's dashboard renders each of those as a
 * measurement.
 *
 * The rule now: a number that was not read is `null`, with a reason beside it and
 * a `status` of `unknown`. `null` is not zero, and no client can render null as a
 * clean target by accident.
 */

import { describe, expect, it } from 'vitest';
import { createApp } from '../src/app.js';
import { NO_SHIELD_EVENTS, riskProfileFrom, shieldBlockRate, shieldSummaryFrom } from '../src/api/dashboard.js';
import { ArnikoDb } from '../src/db/client.js';
import { ArnikoOrchestrator } from '../src/orchestrator.js';
import { AuditService } from '../src/audit/auditService.js';
import { Authenticator } from '../src/auth/authenticator.js';
import type { RiskScore, ShieldMetrics } from '../src/types/index.js';

const KEY = 'arniko-dashboard-test-key-0123456789';

async function app() {
  const authenticator = new Authenticator(null, { production: false, envApiKeys: [KEY] });
  await authenticator.start();
  const orchestrator = new ArnikoOrchestrator({ scanners: {}, concurrency: 1 });
  return {
    application: createApp({
      orchestrator,
      db: null,
      arnikoDb: new ArnikoDb(''),
      identity: null,
      authenticator,
      audit: new AuditService(null),
    }),
    principal: (await authenticator.principalForToken(KEY))!,
  };
}

const headers = { authorization: `Bearer ${KEY}` };

describe('a route that computes nothing answers unknown', () => {
  it('answers shield metrics with no numbers and a reason, not zeros', async () => {
    const { application } = await app();
    const response = await application.request('/api/arniko/shield/metrics', { headers });
    expect(response.status).toBe(200);
    const body = (await response.json()) as Record<string, unknown>;

    expect(body['status']).toBe('unknown');
    expect(body['totalRequests']).toBeNull();
    expect(body['blockedRequests']).toBeNull();
    expect(body['blockRate']).toBeNull();
    expect(String(body['reason'])).toContain('/api/arniko/dashboard/shield/summary');
  });

  it('answers a risk score with no number and a reason, not a zero', async () => {
    const { application, principal } = await app();
    const response = await application.request(`/api/arniko/risk/${principal.userId}`, { headers });
    expect(response.status).toBe(200);
    const body = (await response.json()) as Record<string, unknown>;

    expect(body['status']).toBe('unknown');
    expect(body['overall']).toBeNull();
    expect(body['components']).toBeNull();
    expect(body['trend']).toBeNull();
    expect(String(body['reason'])).toContain('arniko_risk_scores');
  });

  it('still refuses to reach a credential it was not given, and a person it does not know', async () => {
    const { application } = await app();
    const anonymous = await application.request('/api/arniko/shield/metrics');
    expect(anonymous.status).toBe(401);

    const { principal } = await app();
    const other = await application.request('/api/arniko/risk/00000000-0000-4000-8000-000000000000', { headers });
    expect(other.status).toBe(404);
    expect(principal.userId).not.toBe('00000000-0000-4000-8000-000000000000');
  });
});

describe('a risk profile nobody computed', () => {
  it('is unknown with no score, no factors and no recommendation from one', () => {
    const profile = riskProfileFrom({ userId: 'u-1', stored: undefined, events: [], criticalFindings: 0 });

    expect(profile.status).toBe('unknown');
    expect(profile.riskScore).toBeNull();
    expect(profile.riskLevel).toBe('unknown');
    expect(profile.lastActivity).toBeNull();
    expect(profile.factors).toEqual([]);
    expect(profile.reason).toContain('no row in arniko_risk_scores');
    // The sentence the old code printed here asserted an absence nobody measured.
    expect(profile.factors.join(' ')).not.toContain('No significant risk factors');
  });

  it('reports a stored score with the counts that were read beside it', () => {
    const profile = riskProfileFrom({
      userId: 'u-1',
      stored: { overall_score: 72, updated_at: '2026-11-24T09:00:00.000Z' },
      events: [
        { event_type: 'blocked_request', count: 4 },
        { event_type: 'anomaly_detected', count: 1 },
      ],
      criticalFindings: 2,
    });

    expect(profile.status).toBe('known');
    expect(profile.riskScore).toBe(72);
    expect(profile.riskLevel).toBe('high');
    expect(profile.lastActivity).toBe('2026-11-24T09:00:00.000Z');
    expect(profile.factors).toEqual([
      '4 blocked requests in last 24h',
      '1 anomaly detection events',
      '2 critical/high findings in last 7 days',
    ]);
  });

  it('does not read a score of zero as a missing one', () => {
    const profile = riskProfileFrom({
      userId: 'u-1',
      stored: { overall_score: 0, updated_at: '2026-11-24T09:00:00.000Z' },
      events: [],
      criticalFindings: 0,
    });

    // `|| 50` treated a real zero as absent. A stored zero is a measured score.
    expect(profile.status).toBe('known');
    expect(profile.riskScore).toBe(0);
    expect(profile.riskLevel).toBe('low');
  });
});

describe('a block rate over no requests', () => {
  it('is absent rather than zero, for both routes that report one', () => {
    // The overview computed its rate inline, so no test reached it. Both routes
    // now call this, and the assertion that matters is the null.
    expect(shieldBlockRate(0, 0)).toBeNull();
    expect(shieldBlockRate(900, 30, 1)).toBe(3.3);
    expect(shieldBlockRate(900, 30)).toBe(3.33);
    expect(NO_SHIELD_EVENTS).toContain('no shield event was recorded');
  });
});

describe('a shield summary', () => {
  it('reports no average latency rather than one derived from an event count', () => {
    const summary = shieldSummaryFrom({
      totalRequests: 900,
      blockedRequests: 30,
      redactedOutputs: 2,
      budgetStops: 0,
    });

    expect(summary.avgLatencyMs).toBeNull();
    expect(String(summary.avgLatencyReason)).toContain('no request latency is stored');
    expect(summary.blockRate).toBe(3.33);
  });

  it('reports no block rate when no request was recorded', () => {
    const summary = shieldSummaryFrom({
      totalRequests: 0,
      blockedRequests: 0,
      redactedOutputs: 0,
      budgetStops: 0,
    });

    // 0 of 0 has no rate. A zero here reads as "nothing was blocked", which is a
    // statement about requests that were never seen.
    expect(summary.blockRate).toBeNull();
    expect(summary.blockRateReason).toBe(NO_SHIELD_EVENTS);
  });
});

describe('the exported types describe what the routes answer', () => {
  it('promises a consumer that a figure may be absent', () => {
    // Compile-time assertions, read at runtime so they cannot be deleted as
    // unused: if either type narrows back to a bare number, this file stops
    // compiling and the gate fails on `typecheck:tests`.
    const blockRateMayBeNull: null extends ShieldMetrics['blockRate'] ? true : false = true;
    const overallMayBeNull: null extends RiskScore['overall'] ? true : false = true;
    const statusIsFinite: ShieldMetrics['status'] = 'unknown';

    expect(blockRateMayBeNull).toBe(true);
    expect(overallMayBeNull).toBe(true);
    expect(statusIsFinite).toBe('unknown');
  });
});
