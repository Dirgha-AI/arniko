import { Hono, Context } from 'hono';
import { ArnikoDb } from '../db/client.js';
import { canScan, type ApiEnv, type Principal } from '../auth/types.js';
import { getPrincipal, unauthorized } from '../auth/middleware.js';
import type { AuditService } from '../audit/auditService.js';

/** Everything the dashboard routes need. Built once by `createApp`. */
export interface DashboardRouteDeps {
  db: ArnikoDb;
  audit: AuditService;
}

/**
 * Response types for Arniko Security Dashboard
 */

interface DashboardOverview {
  totalScans: number;
  openFindings: number;
  criticalFindings: number;
  /** Null when no shield event was recorded in the window: no rate exists for no requests. */
  blockRate: number | null;
  blockRateReason?: string;
  topAttackTypes: Array<{
    type: string;
    count: number;
    percentage: number;
  }>;
}

interface TimelineEntry {
  date: string;
  blocked: number;
  allowed: number;
  redacted: number;
}

interface TopVulnerability {
  title: string;
  count: number;
  severity: 'critical' | 'high' | 'medium' | 'low';
  cweId?: string;
  category: string;
}

interface UserRiskProfile {
  userId: string;
  /**
   * `null` when no score has been computed for this person, which is a different
   * answer from any number. The route used to fall back to 50, the exact middle of
   * the scale, beside the words "No significant risk factors detected" — the most
   * confident statement possible about a score nobody calculated.
   */
  riskScore: number | null;
  riskLevel: 'low' | 'medium' | 'high' | 'critical' | 'unknown';
  factors: string[];
  /** When the stored score was last written. Null when there is no stored score. */
  lastActivity: string | null;
  recommendation: string;
  status: 'known' | 'unknown';
  /** Why the score is unknown. Present only when `status` is `unknown`. */
  reason?: string;
}

/** The counts a shield summary is built from, already read from storage. */
export interface ShieldCounts {
  totalRequests: number;
  blockedRequests: number;
  redactedOutputs: number;
  budgetStops: number;
}

/** Why a block rate is absent, in one sentence both routes use. */
export const NO_SHIELD_EVENTS =
  'no shield event was recorded in the last 24 hours, so there is no rate to report';

/**
 * A block rate from counts that were read, or null and no rate at all.
 *
 * 0 of 0 has no rate. Answering 0 would say "nothing was blocked", which is a
 * statement about requests that were never seen. Two routes use this so the two
 * cannot disagree about that case, and so both are covered by one test.
 */
export function shieldBlockRate(total: number, blocked: number, digits: 1 | 2 = 2): number | null {
  if (!Number.isFinite(total) || total <= 0) return null;
  return parseFloat(((blocked / total) * 100).toFixed(digits));
}

/**
 * A shield summary from counts that were actually read.
 *
 * The rate is arithmetic on the counts. The latency is `null` with a reason,
 * because no latency is stored: the previous figure was computed from the number
 * of events, which looks like a measurement and is not one.
 */
export function shieldSummaryFrom(counts: ShieldCounts): ShieldSummary {
  const blockRate = shieldBlockRate(counts.totalRequests, counts.blockedRequests);
  return {
    ...counts,
    blockRate,
    ...(blockRate === null ? { blockRateReason: NO_SHIELD_EVENTS } : {}),
    avgLatencyMs: null,
    avgLatencyReason:
      'no request latency is stored in this schema, so this build reports no average rather than one derived from an event count',
  };
}

/** A stored risk score, or nothing when nobody has computed one. */
export interface StoredRiskScore {
  overall_score?: number;
  updated_at?: string;
}

/**
 * One person's risk profile, or the fact that nobody computed one.
 *
 * With no stored row the answer is `unknown` with a reason and no number. A
 * mid-scale default and "No significant risk factors detected" would be the most
 * confident possible statement about a score that was never calculated, which is
 * the class of defect this module is named after.
 */
export function riskProfileFrom(input: {
  userId: string;
  stored: StoredRiskScore | undefined;
  events: ReadonlyArray<{ event_type: string; count: number }>;
  criticalFindings: number;
}): UserRiskProfile {
  const score = typeof input.stored?.overall_score === 'number' ? input.stored.overall_score : null;
  if (score === null) {
    return {
      userId: input.userId,
      riskScore: null,
      riskLevel: 'unknown',
      factors: [],
      lastActivity: null,
      recommendation: 'No score has been computed for this person, so nothing is recommended from one.',
      status: 'unknown',
      reason:
        'no row in arniko_risk_scores for this person, so no score exists to report',
    };
  }

  let riskLevel: UserRiskProfile['riskLevel'] = 'low';
  if (score >= 80) riskLevel = 'critical';
  else if (score >= 60) riskLevel = 'high';
  else if (score >= 40) riskLevel = 'medium';

  const countOf = (type: string): number =>
    input.events.find((event) => event.event_type === type)?.count ?? 0;
  const factors: string[] = [];
  const blocked = countOf('blocked_request');
  const redacted = countOf('pii_redacted');
  const anomalies = countOf('anomaly_detected');
  if (blocked > 0) factors.push(`${blocked} blocked requests in last 24h`);
  if (redacted > 0) factors.push(`${redacted} PII redaction events in last 24h`);
  if (anomalies > 0) factors.push(`${anomalies} anomaly detection events`);
  if (input.criticalFindings > 0) {
    factors.push(`${input.criticalFindings} critical/high findings in last 7 days`);
  }
  if (factors.length === 0) factors.push('No significant risk factors detected');

  let recommendation = 'No action required';
  if (riskLevel === 'critical') {
    recommendation = 'Immediate review required - consider suspending access pending investigation';
  } else if (riskLevel === 'high') {
    recommendation = 'Review recent activity and consider temporary access restrictions';
  } else if (riskLevel === 'medium') {
    recommendation = 'Monitor activity and schedule follow-up review';
  }

  return {
    userId: input.userId,
    riskScore: score,
    riskLevel,
    factors,
    lastActivity: input.stored?.updated_at ?? null,
    recommendation,
    status: 'known',
  };
}

interface ShieldSummary extends ShieldCounts {
  /** Null when no shield event was recorded in the window. */
  blockRate: number | null;
  blockRateReason?: string;
  /**
   * `null`, because no latency is stored anywhere in the schema. It used to be a
   * number computed from the event count, which is a measurement of nothing.
   */
  avgLatencyMs: number | null;
  /** Why the latency is absent. Present only when `avgLatencyMs` is null. */
  avgLatencyReason?: string;
}

interface ResolveFindingResponse {
  id: string;
  status: 'resolved' | 'already_resolved';
  resolvedAt: string;
  resolvedBy: string;
  message: string;
}

/**
 * The authenticated principal, or an unauthorised response when the router is
 * mounted without the authentication middleware.
 *
 * There is no anonymous fallback: dashboard aggregates are tenant data.
 */
const principalOrResponse = (c: Context<ApiEnv>): Principal | Response => {
  const principal = getPrincipal(c);
  if (!principal) return unauthorized(c);
  return principal;
};

/**
 * Creates and returns Hono router for Arniko Security Dashboard admin/analytics endpoints
 * @returns {Hono} Configured Hono router instance
 */
export function createDashboardRoutes(deps: DashboardRouteDeps): Hono<ApiEnv> {
  const app = new Hono<ApiEnv>();

  /**
   * GET /dashboard/overview
   * Returns high-level security metrics and KPIs for the dashboard landing page
   * Includes scan statistics, open findings, and attack vector distribution
   */
  app.get('/dashboard/overview', async (c) => {
    const db = deps.db;
    const principal = principalOrResponse(c);
    if (principal instanceof Response) return principal;
    const organisationId = principal.organisationId;
    const userId = principal.userId;

    // Query aggregate statistics from scans table
    const scansResult = await db.query(
      `SELECT COUNT(*)::int as total_scans 
       FROM arniko_scans 
       WHERE organisation_id = $1`,
      [organisationId]
    );

    // Fetch count of open findings grouped by severity
    const findingsResult = await db.query(
      `SELECT 
         COUNT(*)::int as open_findings,
         COUNT(CASE WHEN severity = 'critical' AND resolved = false THEN 1 END)::int as critical_findings
       FROM arniko_findings f
       JOIN arniko_scans s ON f.scan_id = s.id
       WHERE s.organisation_id = $1 AND f.resolved = false`,
      [organisationId]
    );

    // Calculate block rate from shield_interventions table (last 24h)
    const shieldResult = await db.query(
      `SELECT 
         COUNT(*)::int as total_events,
         COUNT(CASE WHEN event_type = 'blocked_request' THEN 1 END)::int as blocked_events
       FROM arniko_shield_events
       WHERE user_id = $1 AND created_at >= NOW() - INTERVAL '24 hours'`,
      [userId]
    );

    // Aggregate top attack types from security_events (shield events)
    const attackTypesResult = await db.query(
      `SELECT 
         event_type as type,
         COUNT(*)::int as count
       FROM arniko_shield_events
       WHERE user_id = $1 AND created_at >= NOW() - INTERVAL '7 days'
       GROUP BY event_type
       ORDER BY count DESC
       LIMIT 5`,
      [userId]
    );

    const totalScans = scansResult.rows[0]?.total_scans || 0;
    const openFindings = findingsResult.rows[0]?.open_findings || 0;
    const criticalFindings = findingsResult.rows[0]?.critical_findings || 0;
    
    const totalShieldEvents = shieldResult.rows[0]?.total_events || 0;
    const blockedEvents = shieldResult.rows[0]?.blocked_events || 0;
    const blockRate = shieldBlockRate(totalShieldEvents, blockedEvents, 1);

    // Calculate percentages for attack types
    const attackTypes: any[] = attackTypesResult.rows || [];
    const totalAttacks = attackTypes.reduce((sum: number, a: any) => sum + (a.count as number), 0);
    const topAttackTypes = attackTypes.map((a: any) => ({
      type: (a.type as string).replace(/_/g, ' ').replace(/\b\w/g, (l: string) => l.toUpperCase()),
      count: a.count as number,
      percentage: totalAttacks > 0 ? parseFloat((((a.count as number) / totalAttacks) * 100).toFixed(1)) : 0
    }));

    const data: DashboardOverview = {
      totalScans,
      openFindings,
      criticalFindings,
      blockRate,
      ...(blockRate === null ? { blockRateReason: NO_SHIELD_EVENTS } : {}),
      topAttackTypes
    };

    return c.json(data);
  });

  /**
   * GET /dashboard/timeline?days=7
   * Returns time-series data of security events over the specified period
   * Query params: days (1-30, default: 7)
   */
  app.get('/dashboard/timeline', async (c) => {
    const db = deps.db;
    const principal = principalOrResponse(c);
    if (principal instanceof Response) return principal;
    const userId = principal.userId;
    const daysParam = c.req.query('days') || '7';
    const days = Math.min(Math.max(parseInt(daysParam, 10), 1), 30);

    // Query daily aggregates from shield events. Both the grouping and the
    // series keys are UTC, whatever time zone the database session uses.
    const timelineResult = await db.query(
      `SELECT
         to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') as date,
         COUNT(CASE WHEN event_type = 'blocked_request' THEN 1 END)::int as blocked,
         COUNT(CASE WHEN event_type = 'allowed_request' THEN 1 END)::int as allowed,
         COUNT(CASE WHEN event_type = 'pii_redacted' THEN 1 END)::int as redacted
       FROM arniko_shield_events
       WHERE user_id = $1
         AND created_at >= (DATE_TRUNC('day', NOW() AT TIME ZONE 'UTC') - INTERVAL '${days - 1} days') AT TIME ZONE 'UTC'
       GROUP BY 1
       ORDER BY date DESC
       LIMIT $2`,
      [userId, days]
    );

    // Fill in missing dates with zeros
    const dateMap = new Map<string, TimelineEntry>();
    for (const row of timelineResult.rows || []) {
      const dateStr =
        typeof row.date === 'string'
          ? row.date.slice(0, 10)
          : new Date(row.date).toISOString().slice(0, 10);
      dateMap.set(dateStr, {
        date: dateStr,
        blocked: row.blocked || 0,
        allowed: row.allowed || 0,
        redacted: row.redacted || 0
      });
    }

    // Ensure all requested days are present, ending on today's UTC date
    const data: TimelineEntry[] = [];
    const now = new Date();
    const todayUtc = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
    for (let i = days - 1; i >= 0; i--) {
      const dateStr = new Date(todayUtc - i * 86_400_000).toISOString().slice(0, 10);

      if (dateMap.has(dateStr)) {
        data.push(dateMap.get(dateStr)!);
      } else {
        data.push({
          date: dateStr,
          blocked: 0,
          allowed: 0,
          redacted: 0
        });
      }
    }

    return c.json(data);
  });

  /**
   * GET /dashboard/top-vulnerabilities?limit=10
   * Returns most frequently occurring vulnerabilities grouped by title
   * Query params: limit (1-50, default: 10)
   */
  app.get('/dashboard/top-vulnerabilities', async (c) => {
    const db = deps.db;
    const principal = principalOrResponse(c);
    if (principal instanceof Response) return principal;
    const organisationId = principal.organisationId;
    const limitParam = c.req.query('limit') || '10';
    const limit = Math.min(Math.max(parseInt(limitParam, 10), 1), 50);

    // Query findings table with GROUP BY title, filtered by open/verified status
    const vulnerabilitiesResult = await db.query(
      `SELECT 
         f.title,
         COUNT(*)::int as count,
         f.severity,
         f.cwe as cwe_id,
         CASE 
           WHEN f.cwe LIKE '%injection%' OR f.cwe LIKE '%Injection%' THEN 'Injection'
           WHEN f.cwe LIKE '%exposure%' OR f.cwe LIKE '%Exposure%' THEN 'Data Exposure'
           WHEN f.owasp IS NOT NULL THEN f.owasp
           ELSE 'General'
         END as category
       FROM arniko_findings f
       JOIN arniko_scans s ON f.scan_id = s.id
       WHERE s.organisation_id = $1 
         AND f.resolved = false
       GROUP BY f.title, f.severity, f.cwe, f.owasp
       ORDER BY count DESC
       LIMIT $2`,
      [organisationId, limit]
    );

    const data: TopVulnerability[] = (vulnerabilitiesResult.rows || []).map((row: any) => ({
      title: row.title,
      count: row.count,
      severity: row.severity,
      cweId: row.cwe_id,
      category: row.category
    }));

    // This endpoint discloses finding titles and severities, so it is a
    // findings read and is recorded like one.
    await deps.audit.record({
      principal,
      action: 'findings.read',
      resourceType: 'organisation',
      resourceId: principal.organisationId,
      outcome: 'success',
      details: { source: 'top-vulnerabilities', rows: data.length },
      sourceIp: c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? null,
      userAgent: c.req.header('user-agent') ?? null,
    });

    return c.json(data);
  });

  /**
   * GET /dashboard/users/:userId/risk
   * Returns calculated risk score and behavioral analysis for a specific user
   * Path params: userId
   */
  app.get('/dashboard/users/:userId/risk', async (c) => {
    const db = deps.db;
    const principal = principalOrResponse(c);
    if (principal instanceof Response) return principal;
    const targetUserId = c.req.param('userId');

    // A tenant member may read their own risk profile. Any other id is
    // answered exactly as an unknown id would be, so the endpoint cannot be
    // used to test whether a person exists.
    if (targetUserId !== principal.userId) {
      return c.json({ error: 'User not found' }, 404);
    }

    // Query user_risk_scores table for cached score
    const riskResult = await db.query(
      `SELECT * FROM arniko_risk_scores 
       WHERE user_id = $1 
       ORDER BY updated_at DESC 
       LIMIT 1`,
      [targetUserId]
    );

    // Query recent shield events for this user
    const shieldResult = await db.query(
      `SELECT 
         event_type,
         COUNT(*)::int as count
       FROM arniko_shield_events
       WHERE user_id = $1 
         AND created_at >= NOW() - INTERVAL '24 hours'
       GROUP BY event_type`,
      [targetUserId]
    );

    // Query recent findings count
    const findingsResult = await db.query(
      `SELECT COUNT(*)::int as count
       FROM arniko_findings f
       JOIN arniko_scans s ON f.scan_id = s.id
       WHERE s.user_id = $1 
         AND s.organisation_id = $2
         AND f.resolved = false
         AND f.severity IN ('critical', 'high')
         AND f.created_at >= NOW() - INTERVAL '7 days'`,
      [targetUserId, principal.organisationId]
    );

    const data = riskProfileFrom({
      userId: targetUserId,
      stored: riskResult.rows[0] as { overall_score?: number; updated_at?: string } | undefined,
      events: (shieldResult.rows ?? []) as Array<{ event_type: string; count: number }>,
      criticalFindings: Number(findingsResult.rows[0]?.count ?? 0),
    });

    return c.json(data);
  });

  /**
   * GET /dashboard/shield/summary
   * Returns real-time protection metrics from the Arniko Shield security layer
   * Includes request volumes, intervention counts, and performance metrics
   */
  app.get('/dashboard/shield/summary', async (c) => {
    const db = deps.db;
    const principal = principalOrResponse(c);
    if (principal instanceof Response) return principal;
    const userId = principal.userId;

    // Query shield_metrics table for last 24h aggregates
    const shieldResult = await db.query(
      `SELECT 
         COUNT(*)::int as total_requests,
         COUNT(CASE WHEN event_type = 'blocked_request' THEN 1 END)::int as blocked_requests,
         COUNT(CASE WHEN event_type = 'pii_redacted' THEN 1 END)::int as redacted_outputs,
         COUNT(CASE WHEN event_type = 'budget_exceeded' THEN 1 END)::int as budget_stops
       FROM arniko_shield_events
       WHERE user_id = $1 
         AND created_at >= NOW() - INTERVAL '24 hours'`,
      [userId]
    );

    const row = (shieldResult.rows[0] ?? {}) as Record<string, number | undefined>;
    const data = shieldSummaryFrom({
      totalRequests: row['total_requests'] ?? 0,
      blockedRequests: row['blocked_requests'] ?? 0,
      redactedOutputs: row['redacted_outputs'] ?? 0,
      budgetStops: row['budget_stops'] ?? 0,
    });

    return c.json(data);
  });

  /**
   * POST /dashboard/findings/:id/resolve
   * Marks a security finding as resolved and logs the resolution
   * Path params: id (finding ID)
   * Body: { resolutionNotes?: string, falsePositive?: boolean }
   */
  app.post('/dashboard/findings/:id/resolve', async (c) => {
    const db = deps.db;
    const principal = principalOrResponse(c);
    if (principal instanceof Response) return principal;
    const findingId = c.req.param('id');
    const resolvedBy = principal.userId;

    // Resolution is a write. A viewer may read this organisation's findings
    // and may not change them.
    if (!canScan(principal.role)) {
      await deps.audit.record({
        principal,
        action: 'finding.resolve',
        resourceType: 'finding',
        resourceId: findingId,
        outcome: 'denied',
        severity: 'medium',
        details: { reason: 'role is read-only', role: principal.role },
        sourceIp: c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? null,
        userAgent: c.req.header('user-agent') ?? null,
      });
      return c.json(
        {
          error: 'Forbidden',
          message: `Role '${principal.role}' may read this organisation's findings but may not change them.`,
        },
        403
      );
    }

    // Parse request body
    const body = (await c.req.json().catch(() => ({}))) as {
      resolutionNotes?: string;
      falsePositive?: boolean;
    };
    const resolutionNotes = body.resolutionNotes || '';
    const falsePositive = body.falsePositive || false;

    // A finding is reachable only through a scan in the caller's
    // organisation. Out-of-tenant and unknown findings both answer 404.
    const checkResult = await db.query(
      `SELECT f.resolved, f.resolved_at, f.resolved_by, s.project_id
       FROM arniko_findings f
       JOIN arniko_scans s ON s.id = f.scan_id
       WHERE f.id = $1 AND s.organisation_id = $2`,
      [findingId, principal.organisationId]
    );

    if (checkResult.rows.length === 0) {
      return c.json({ error: 'Finding not found' }, 404);
    }

    const checkRow = checkResult.rows[0]!;
    if (checkRow.resolved) {
      const response: ResolveFindingResponse = {
        id: findingId,
        status: 'already_resolved',
        resolvedAt: checkRow.resolved_at,
        resolvedBy: checkRow.resolved_by,
        message: `Finding ${findingId} was already resolved`
      };
      return c.json(response);
    }

    // Update findings table: status = 'resolved', resolved_at = NOW()
    await db.query(
      `UPDATE arniko_findings 
       SET resolved = true, 
           resolved_at = NOW(),
           resolved_by = $2,
           metadata = jsonb_set(COALESCE(metadata, '{}'::jsonb), '{resolution}', $3::jsonb)
       WHERE id = $1`,
      [findingId, resolvedBy, JSON.stringify({ notes: resolutionNotes, falsePositive })]
    );

    await deps.audit.record({
      principal,
      action: 'finding.resolve',
      resourceType: 'finding',
      resourceId: findingId,
      outcome: 'success',
      projectId: checkRow.project_id ?? null,
      details: { falsePositive, hasNotes: resolutionNotes.length > 0 },
      sourceIp: c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? null,
      userAgent: c.req.header('user-agent') ?? null,
    });

    const response: ResolveFindingResponse = {
      id: findingId,
      status: 'resolved',
      resolvedAt: new Date().toISOString(),
      resolvedBy,
      message: `Finding ${findingId} has been marked as resolved${falsePositive ? ' (false positive)' : ''}`
    };

    return c.json(response, 200);
  });

  return app;
}
