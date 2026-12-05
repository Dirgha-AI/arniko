import { Hono, Context } from 'hono';
import { z } from 'zod';
import {
  ArnikoOrchestrator,
  HistoryCursorError,
  ShuttingDownError,
  type ScanStatus,
} from '../orchestrator.js';
import { normaliseScan } from '../contract/normalise.js';
import { readableCensus } from '../coverage/census.js';
import { JudgementProtocol } from '../judge/protocol.js';
import { unavailableReachability } from '../judge/types.js';
import { releaseVersion } from '../version/release.js';
import type { Citation } from '../contract/types.js';

/**
 * The citation a served document carries for a finding whose reachability was
 * recorded at scan time and cannot be re-derived here.
 *
 * It names the route that does hold the analysis, so a reader who needs the
 * answer is not left guessing where it went.
 */
const NOT_REPLAYED_CITATION = (scanId: string): Citation => ({
  kind: 'unanalysed',
  ref: `reachability_not_replayed: the scan recorded this answer; read it from /api/arniko/scans/${scanId}/findings`,
});
import type { ScanSeverity } from '../types/index.js';
import { scanners as registeredScanners } from '../scanners/index.js';
import { blockedReason, deploymentFrom } from '../scanners/licensing.js';
import { canScan, type ApiEnv, type Principal } from '../auth/types.js';
import { getPrincipal, unauthorized } from '../auth/middleware.js';
import type { IdentityStore } from '../auth/store.js';
import type { AuditService } from '../audit/auditService.js';
import { scansRejected } from '../observability/instruments.js';
import { validateScanTarget } from '../scanners/target-policy.js';

/** Everything a scan route needs. Built once by `createApp`. */
export interface ScanRouteDeps {
  orchestrator: ArnikoOrchestrator;
  audit: AuditService;
  /** Null when the deployment runs without a database, which is development only. */
  identity: IdentityStore | null;
}

// Minimal zValidator shim (replaces @hono/zod-validator).
//
// The refusal has to be *returned*: a middleware that writes a response with
// `c.json()` and then returns undefined leaves Hono with a handler result that
// is neither a Response nor nothing, and it then assigns that value to
// `c.res`. Hono turns the resulting object into a Response, finds no status on
// it, and throws `RangeError: init["status"] must be in the range of 200 to 599`
// — a 500 for what should have been the 400 the schema check asked for.
function zValidator<T extends z.ZodTypeAny>(target: 'json', schema: T) {
  return async (c: Context, next: () => Promise<void>): Promise<void | Response> => {
    const body = await c.req.json().catch(() => ({}));
    const result = schema.safeParse(body);
    if (!result.success) return c.json({ error: result.error.issues }, 400);
    (c as any)._validData = { json: result.data };
    await next();
  };
}

// Validation schema for scan requests
const ScanRequestSchema = z.object({
  targetType: z.enum(['repo', 'container', 'llm', 'api', 'iac']),
  targetId: z.string(),
  tools: z.array(z.string()).optional(),
  config: z.any().optional(),
  /** A project id or slug in the caller's organisation. Defaults to the key's project. */
  projectId: z.string().min(1).optional(),
});

/** API target types → orchestrator target types. */
const TARGET_TYPES: Record<string, 'repository' | 'container' | 'llm' | 'infrastructure'> = {
  repo: 'repository',
  container: 'container',
  llm: 'llm',
  api: 'llm',
  iac: 'infrastructure',
};

const DEFAULT_TOOLS = ['opengrep', 'trufflehog', 'trivy', 'bandit', 'betterleaks'];

function requestMetadata(c: Context) {
  return {
    sourceIp: c.req.header('x-forwarded-for')?.split(',')[0]?.trim() ?? null,
    userAgent: c.req.header('user-agent') ?? null,
  };
}

/**
 * The project a request acts in: the one it names, else the key's default,
 * else the oldest project in the tenant.
 *
 * A named project that is not in the caller's organisation resolves to null,
 * and the caller is told the project does not exist - never that it exists
 * somewhere else.
 */
async function resolveProject(
  deps: ScanRouteDeps,
  principal: Principal,
  requested?: string
): Promise<{ id: string; requested: boolean } | null> {
  if (requested) {
    if (!deps.identity) {
      const fallback = principal.defaultProjectId;
      return fallback && requested === fallback ? { id: fallback, requested: true } : null;
    }
    const project = await deps.identity.findProject(principal.organisationId, requested);
    return project ? { id: project.id, requested: true } : null;
  }
  if (principal.defaultProjectId) return { id: principal.defaultProjectId, requested: false };
  if (deps.identity) {
    const project = await deps.identity.primaryProject(principal.organisationId);
    return project ? { id: project.id, requested: false } : null;
  }
  return null;
}

/** Whether a scan may be read by this principal. Cross-tenant reads look like missing scans. */
async function scanInTenant(
  deps: ScanRouteDeps,
  principal: Principal,
  scanId: string
): Promise<boolean> {
  const tenant = await deps.orchestrator.getScanTenant(scanId);
  return tenant !== null && tenant.organisationId === principal.organisationId;
}

const notFound = (c: Context) => c.json({ error: 'Scan not found' }, 404);

/**
 * Scan routes. Mounted at `/api/arniko/scans` behind the authentication
 * middleware, so every handler has a principal.
 */
export function createScanRoutes(deps: ScanRouteDeps): Hono<ApiEnv> {
  const router = new Hono<ApiEnv>();

  router.use('*', async (c, next) => {
    if (!getPrincipal(c)) return unauthorized(c);
    return await next();
  });

  // 1. POST / — Start a scan
  router.post('/', zValidator('json', ScanRequestSchema), async (c) => {
    const principal = getPrincipal(c)!;
    const body = (await c.req.json()) as {
      targetType: keyof typeof TARGET_TYPES;
      targetId: string;
      tools?: string[];
      projectId?: string;
    };

    if (!canScan(principal.role)) {
      await deps.audit.record({
        principal,
        action: 'scan.create',
        resourceType: 'scan',
        resourceId: null,
        outcome: 'denied',
        severity: 'medium',
        details: { reason: 'role does not permit scans', role: principal.role, targetId: body.targetId },
        ...requestMetadata(c),
      });
      return c.json(
        {
          error: 'Forbidden',
          message: `Role '${principal.role}' may read this organisation's scans but may not start one.`,
        },
        403
      );
    }

    const targetPolicy = validateScanTarget(body.targetType, body.targetId);
    if (!targetPolicy.ok) {
      await deps.audit.record({
        principal,
        action: 'scan.create',
        resourceType: 'scan',
        resourceId: null,
        outcome: 'denied',
        severity: 'medium',
        details: {
          reason: 'target policy refused the api/llm target',
          targetType: body.targetType,
          targetId: body.targetId,
        },
        ...requestMetadata(c),
      });
      return c.json(
        {
          error: 'Bad Request',
          message: targetPolicy.reason,
        },
        400
      );
    }

    const project = await resolveProject(deps, principal, body.projectId);
    if (!project) {
      if (body.projectId) return c.json({ error: 'Project not found' }, 404);
      return c.json(
        { error: 'Bad Request', message: 'No project is available for this organisation; create one first.' },
        400
      );
    }

    const tools = body.tools && body.tools.length > 0 ? body.tools : DEFAULT_TOOLS;
    const targetType = TARGET_TYPES[body.targetType] ?? 'repository';

    let scanId: string;
    try {
      scanId = await deps.orchestrator.startScan(principal.userId, targetType, body.targetId, tools, {
        organisationId: principal.organisationId,
        projectId: project.id,
      });
    } catch (error) {
      if (!(error instanceof ShuttingDownError)) throw error;
      // Refused, not accepted-and-abandoned: the caller is told to retry
      // elsewhere rather than polling a scan this instance will never run.
      scansRejected.inc({});
      c.header('Retry-After', '10');
      return c.json({ error: 'Service Unavailable', message: error.message }, 503);
    }

    await deps.audit.record({
      principal,
      action: 'scan.create',
      resourceType: 'scan',
      resourceId: scanId,
      outcome: 'success',
      projectId: project.id,
      details: { targetType, targetId: body.targetId, tools },
      ...requestMetadata(c),
    });

    return c.json({
      scanId,
      status: 'running',
      tools,
      organisationId: principal.organisationId,
      projectId: project.id,
      message: 'Scan started',
    });
  });

  // 2. GET / — The caller's scan history for their organisation, newest first.
  //
  // A keyset cursor, not an offset: a scan inserted while a client pages would
  // otherwise shift every later row and repeat or skip one. A cursor this
  // server did not issue is a 400, because answering page one to a mistyped
  // cursor loses the caller's place without saying so.
  router.get('/', async (c) => {
    const principal = getPrincipal(c)!;

    const rawLimit = c.req.query('limit');
    const limit = rawLimit === undefined ? 20 : Number(rawLimit);
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) {
      return c.json({ error: 'Bad Request', message: 'limit must be an integer from 1 to 100' }, 400);
    }

    const requested = (c.req.query('status') ?? '')
      .split(',')
      .map((value) => value.trim())
      .filter(Boolean);
    const allowed: ScanStatus[] = ['pending', 'running', 'completed', 'failed'];
    const unknown = requested.filter((value) => !allowed.includes(value as ScanStatus));
    if (unknown.length > 0) {
      return c.json(
        { error: 'Bad Request', message: `unknown status ${unknown.join(', ')}; use one of ${allowed.join(', ')}` },
        400
      );
    }

    let page: Awaited<ReturnType<typeof deps.orchestrator.scanHistory>>;
    try {
      page = await deps.orchestrator.scanHistory(principal.organisationId, {
        limit,
        ...(requested.length > 0 ? { status: requested as ScanStatus[] } : {}),
        ...(c.req.query('cursor') ? { cursor: c.req.query('cursor')! } : {}),
      });
    } catch (error) {
      if (error instanceof HistoryCursorError) {
        return c.json({ error: 'Bad Request', message: error.message }, 400);
      }
      throw error;
    }

    // `findings: null` on a row is a fact about the row, not an omission: the
    // scan either has not finished or analysed nothing, and `nothingAnalysed`
    // says which. A client that renders null as a zero would be reading a
    // failed scan as a clean one.
    return c.json({
      scans: page.rows,
      nextCursor: page.nextCursor,
      organisationId: principal.organisationId,
    });
  });

  // 3. GET /:id/contract — the `arniko.findings/2` document for a stored scan.
  //
  // GAP-REGISTER C-02 asked for exactly this: a remote client submits a scan
  // over HTTP and gets the contract document, built by the normaliser rather than
  // by this route.
  //
  // One honest limit, stated in the document rather than left for a reader to
  // discover: the reachability analysis is not replayed here. The scan recorded
  // its answer, but not the call path the contract requires a `reachable` state
  // to carry, so a replayed `reachable` would be a state without its evidence.
  // Every finding therefore resolves `present` with the reason attached, and
  // `GET /:id/findings` remains the surface that reports the analysis's own
  // per-finding state.
  router.get('/:id/contract', async (c) => {
    const principal = getPrincipal(c)!;
    const scanId = c.req.param('id');

    if (!(await scanInTenant(deps, principal, scanId))) return notFound(c);

    const details = await deps.orchestrator.getScanDetails(scanId);
    if (!details) return notFound(c);

    const document = await normaliseScan(
      {
        scanId,
        // A scan still running has no verdict. Saying `completed` here would
        // hand a caller a document that reads as a finished scan.
        status: details.status === 'completed' ? 'completed' : details.status === 'failed' ? 'failed' : 'running',
        target: details.targetId ?? null,
        // A finding with a place in the code was decided by an analysis this
        // route cannot replay: the scan kept the answer but not the call path a
        // `reachable` state has to carry. Saying so per finding makes each one
        // `unknown` with that reason, which is weaker than the scan's own answer
        // and never reads as a clean one. A finding with no location needs no
        // analysis, so it keeps its `present`.
        findings: details.findings.map((finding) =>
          (finding.file ?? finding.line) && !finding.unanalysed
            ? { ...finding, unanalysed: NOT_REPLAYED_CITATION(scanId) }
            : finding
        ),
        scanners: details.scanners,
        startedAt: details.startedAt ?? null,
        completedAt: details.completedAt ?? null,
        durationMs: details.durationMs ?? null,
        error: details.error ?? null,
        risk: details.risk ?? null,
        policy: details.policy ?? null,
        // The file census the scan took, read from its record. A record written
        // before the scan kept one answers null, and that is a gap in the record
        // rather than a claim that nothing was analysed. A census that does not
        // add up answers null for the same reason `src/coverage/census.ts` refuses
        // it: the validator would reject the document the short census produced,
        // and a 500 is a worse answer than an honest absence.
        analysis: readableCensus(details.analysis),
      },
      new JudgementProtocol({
        reachability: {
          id: 'graph',
          version: '0',
          // A finding with no place in the code is not a reachability question,
          // and the contract already has the state for that: `present`, supported
          // by `presence_without_location`. Everything else gets the refusal
          // `unavailableReachability` gives, so nothing is claimed about a path
          // this document never walked.
          async probe(query) {
            if (query.file === null && query.line === null) {
              return {
                status: 'not_located' as const,
                reason: 'no place in the code to ask about, so no code-path claim is made',
                attempted: false,
              };
            }
            return unavailableReachability(
              `this document was built from the scan record; the answer recorded at scan time is on GET /api/arniko/scans/${scanId}/findings`
            ).probe(query);
          },
        },
      })
    );

    const tenant = await deps.orchestrator.getScanTenant(scanId);
    await deps.audit.record({
      principal,
      action: 'findings.read',
      resourceType: 'scan',
      resourceId: scanId,
      outcome: 'success',
      projectId: tenant?.projectId ?? null,
      details: { format: 'arniko.findings/2', findings: document.findings.length },
      ...requestMetadata(c),
    });

    return c.json(document);
  });

  // 2. GET /posture — Security posture score for the caller's organisation
  // (registered before /:id so the static path is not captured as a scan id)
  router.get('/posture', async (c) => {
    const principal = getPrincipal(c)!;
    const scans = await deps.orchestrator.listScansByOrganisation(principal.organisationId, 10);

    const counts: Record<ScanSeverity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const scan of scans) {
      const result = await deps.orchestrator.getFindings(scan.scanId);
      for (const finding of result?.findings ?? []) {
        counts[finding.severity] = (counts[finding.severity] ?? 0) + 1;
      }
    }

    let overallScore = 100 - (counts.critical * 20 + counts.high * 10 + counts.medium * 5);
    if (overallScore < 0) overallScore = 0;

    // The score is derived from findings, so reading it is a findings read.
    await deps.audit.record({
      principal,
      action: 'findings.read',
      resourceType: 'organisation',
      resourceId: principal.organisationId,
      outcome: 'success',
      details: { source: 'posture', scans: scans.length },
      ...requestMetadata(c),
    });

    return c.json({
      organisationId: principal.organisationId,
      userId: principal.userId,
      overallScore,
      criticalCount: counts.critical,
      highCount: counts.high,
      mediumCount: counts.medium,
      trend: 'stable',
      lastUpdated: new Date(),
    });
  });

  // 3. GET /coverage — Scanner coverage status
  router.get('/coverage', (c) => {
    const names = Object.keys(registeredScanners);
    // A scanner whose licence forbids a hosted service is still registered; the
    // caller is told, with the licence named, that this deployment will not run
    // it rather than discovering an unexplained skip.
    const deployment = deploymentFrom();
    return c.json({
      deployment,
      scanners: names.map((name) => {
        const licence = registeredScanners[name]?.licence;
        const blocked = blockedReason(name, licence, deployment);
        return {
          name,
          status: 'registered',
          description: `Registered adapter (${name})`,
          licence: licence?.spdx ?? 'unknown',
          runsInThisDeployment: blocked === undefined,
          ...(blocked ? { skippedReason: blocked } : {}),
        };
      }),
    });
  });

  // 4. GET /:id — Scan status, including per-scanner outcomes
  router.get('/:id', async (c) => {
    const principal = getPrincipal(c)!;
    const scanId = c.req.param('id');

    if (!(await scanInTenant(deps, principal, scanId))) return notFound(c);

    const details = await deps.orchestrator.getScanDetails(scanId);
    if (!details) return notFound(c);

    return c.json({
      scanId: details.scanId,
      status: details.status,
      durationMs: details.durationMs,
      startedAt: details.startedAt,
      completedAt: details.completedAt,
      error: details.error,
      scanners: details.scanners,
    });
  });

  // 5. GET /:id/findings — Findings for a scan
  router.get('/:id/findings', async (c) => {
    const principal = getPrincipal(c)!;
    const scanId = c.req.param('id');

    if (!(await scanInTenant(deps, principal, scanId))) return notFound(c);

    const result = await deps.orchestrator.getFindings(scanId);
    if (!result) return notFound(c);

    const bySeverity: Record<ScanSeverity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    const byTool: Record<string, number> = {};
    for (const finding of result.findings) {
      bySeverity[finding.severity] = (bySeverity[finding.severity] ?? 0) + 1;
      byTool[finding.tool] = (byTool[finding.tool] ?? 0) + 1;
    }

    const tenant = await deps.orchestrator.getScanTenant(scanId);
    await deps.audit.record({
      principal,
      action: 'findings.read',
      resourceType: 'scan',
      resourceId: scanId,
      outcome: 'success',
      projectId: tenant?.projectId ?? null,
      details: { total: result.count, format: 'json' },
      ...requestMetadata(c),
    });

    return c.json({
      scanId,
      status: result.status,
      findings: result.findings.map((finding) => ({
        tool: finding.tool,
        severity: finding.severity,
        title: finding.title,
        description: finding.description,
        file: finding.file,
        line: finding.line,
        ruleId: finding.ruleId,
        // The verdict, not only the severity: a consumer that reads a finding
        // without its state cannot tell "this runs from a route" from "nothing
        // analysed this place", and the difference is the product.
        state: finding.state,
      })),
      scanners: result.scanners,
      summary: {
        total: result.count,
        bySeverity,
        byTool,
      },
    });
  });

  // 6. GET /:id/sarif — SARIF 2.1.0 format export
  router.get('/:id/sarif', async (c) => {
    const principal = getPrincipal(c)!;
    const scanId = c.req.param('id');

    if (!(await scanInTenant(deps, principal, scanId))) return notFound(c);

    const result = await deps.orchestrator.getFindings(scanId);
    if (!result) return notFound(c);

    const mapSeverity = (severity: string): string => {
      switch (severity?.toLowerCase()) {
        case 'critical':
        case 'high':
          return 'error';
        case 'medium':
          return 'warning';
        default:
          return 'note';
      }
    };

    const sarif = {
      version: '2.1.0',
      $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
      runs: [{
        tool: {
          driver: {
            name: 'Arniko',
            version: releaseVersion(),
            informationUri: 'https://arniko.security'
          }
        },
        results: result.findings.map((f) => ({
          ruleId: `${f.tool}-${f.ruleId || 'UNKNOWN'}`,
          message: {
            text: f.description || f.title || 'No description provided'
          },
          level: mapSeverity(f.severity),
          locations: f.file ? [{
            physicalLocation: {
              artifactLocation: { uri: f.file },
              region: f.line ? { startLine: f.line } : undefined,
            }
          }] : undefined
        }))
      }]
    };

    const tenant = await deps.orchestrator.getScanTenant(scanId);
    await deps.audit.record({
      principal,
      action: 'findings.read',
      resourceType: 'scan',
      resourceId: scanId,
      outcome: 'success',
      projectId: tenant?.projectId ?? null,
      details: { total: result.count, format: 'sarif' },
      ...requestMetadata(c),
    });

    c.header('Content-Type', 'application/sarif+json');
    return c.json(sarif);
  });

  return router;
}

export const createArnikoRoutes = createScanRoutes;
export default createScanRoutes;
