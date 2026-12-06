/**
 * Arniko HTTP application.
 *
 * Everything the routes need is passed in, so the same application can run
 * against Postgres in a deployment and against PGlite in a test.
 */

import * as fs from 'fs';
import { fileURLToPath } from 'node:url';
import { Hono } from 'hono';
import { cors } from 'hono/cors';
import { prettyJSON } from 'hono/pretty-json';
import { Pool } from 'pg';
import type { ArnikoOrchestrator } from './orchestrator.js';
import { createScanRoutes } from './api/routes.js';
import { createDashboardRoutes } from './api/dashboard.js';
import { createUiRoutes } from './api/ui.js';
import { ArnikoDb } from './db/client.js';
import type { Authenticator } from './auth/authenticator.js';
import { credentialFromRequest, getPrincipal, requireAuth } from './auth/middleware.js';
import type { IdentityStore, TenancyDb } from './auth/store.js';
import type { ApiEnv } from './auth/types.js';
import type { AuditService } from './audit/auditService.js';
import { probeVexEngine } from './vex/index.js';
import { releaseVersion } from './version/release.js';
import { httpObservability } from './observability/http.js';
import { renderMetrics, refreshScannerAvailability } from './observability/instruments.js';
import { logger as rootLogger, type Logger } from './observability/logger.js';
import { describeScanners, summariseScanners } from './observability/scannerHealth.js';
import { handlePoolRequest } from './pool/serve.js';

export interface AppDependencies {
  orchestrator: ArnikoOrchestrator;
  /** Drizzle handle for tenancy and audit tables. Null only without a database. */
  db: TenancyDb | null;
  /** Raw-SQL client the dashboard aggregates and shield routes use. */
  arnikoDb: ArnikoDb;
  identity: IdentityStore | null;
  authenticator: Authenticator;
  audit: AuditService;
  allowedOrigins?: string[];
  /** Structured logger. Defaults to the process logger built from `ARNIKO_LOG_LEVEL`. */
  logger?: Logger;
  /**
   * Releases whatever this dependency set opened — database pools, the health
   * probe's connection. Shutdown calls it after the scans have drained.
   */
  close?: () => Promise<void>;
}

const DEFAULT_ORIGINS = ['http://localhost:5177', 'http://localhost:3010'];

/**
 * The commit this process is running, for `/health`.
 *
 * Read from the environment because a built image cannot read its own git
 * metadata: a CI job passes the SHA it built. `unknown` is the honest answer
 * when nobody did, not a plausible-looking placeholder.
 */
/**
 * Whether `/metrics` needs a credential.
 *
 * One rule, on one port: an install with no API keys — development, an
 * air-gapped box — reads metrics without a token, and an install that has auth
 * on does not publish even counts and label vocabularies to anyone who can
 * reach the port. Keyed off `ARNIKO_API_KEYS` specifically rather than "is a
 * database configured", because that is the switch an operator sets to mean
 * "this process is authenticated".
 */
export function metricsRequireAuth(
  env: NodeJS.ProcessEnv = process.env,
  authMode?: string
): boolean {
  if ((env.ARNIKO_API_KEYS ?? '').split(',').some((key) => key.trim().length > 0)) return true;
  // A database identity store is auth too: an install issuing keys from
  // `arniko_api_keys` has auth on even with the env allowlist unset, and its
  // metrics should not be the one open door on the port.
  return authMode === 'database' || authMode === 'database+env-allowlist' || authMode === 'env-allowlist';
}

function buildCommit(env: NodeJS.ProcessEnv = process.env): string {
  const value = env.ARNIKO_GIT_COMMIT ?? env.GIT_COMMIT ?? env.SOURCE_COMMIT;
  const trimmed = value?.trim();
  return trimmed && /^[0-9a-f]{7,40}$/i.test(trimmed) ? trimmed : 'unknown';
}

// Report what this build actually loaded, not what the project is meant to be. The Rust half of
// the label is real only when the napi addon was built and dlopens, so it is probed here; a
// missing engine shows up as a missing part of the label and as a reason, never as a claim.
const LOKAHI_GATE_PATH = fileURLToPath(new URL('../wasm/lokahi_gate.wasm', import.meta.url));

function describeEngine(): {
  label: string;
  detail: { typescript: string; rust_vex: unknown; lokahi_wasm: boolean };
} {
  const vex = probeVexEngine();
  const lokahiWasm = fs.existsSync(LOKAHI_GATE_PATH);
  const parts = ['typescript'];
  if (vex.available) parts.push(`rust-dtrack-rs@${vex.engine.engine_version}`);
  if (lokahiWasm) parts.push('lokahi-wasm');
  return {
    label: parts.join('+'),
    detail: {
      typescript: releaseVersion(),
      rust_vex: vex.available
        ? { engine: vex.path, info: vex.engine }
        : { available: false, reason: vex.reason, hint: vex.hint },
      lokahi_wasm: lokahiWasm,
    },
  };
}

/** The pool `/health` opens for itself. Closed by `closeHealthPool` at shutdown. */
let healthPool: InstanceType<typeof Pool> | null = null;

/**
 * Ends the health check's pool. Shutdown calls this after the scans have
 * drained; a health probe runs on its own one-connection pool so a busy
 * scanner burst cannot starve the check that reports the service alive.
 */
export async function closeHealthPool(): Promise<void> {
  const pool = healthPool;
  healthPool = null;
  if (pool) await pool.end();
}

/**
 * Where a scan's history is kept, and whether restarting the process would lose
 * it.
 *
 * `durable: false` is not an error. It is the quick-start deployment, and saying
 * so is the difference between a caller that knows to export what it needs and
 * one that finds out after a deploy.
 */
export function historyBackend(state: 'none' | 'ok' | 'unavailable'): {
  backend: 'postgres' | 'memory';
  durable: boolean;
  reason?: string;
} {
  if (state === 'none') {
    return {
      backend: 'memory',
      durable: false,
      reason:
        'neither ARNIKO_DATABASE_URL nor DATABASE_URL is set, so scans live in this process and do not survive a restart',
    };
  }
  if (state === 'unavailable') {
    return {
      backend: 'postgres',
      durable: false,
      reason: 'the database is unreachable, so a scan cannot be written down',
    };
  }
  return { backend: 'postgres', durable: true };
}

/**
 * Health checks read the database, not just the event loop: a deployment whose
 * tables are missing or unreachable answers 503 so the container reports
 * unhealthy instead of healthy with every database route failing.
 */
function createHealthCheck(
  authenticator: Authenticator,
  orchestrator: ArnikoOrchestrator,
  log: Logger
) {
  const getPool = (): InstanceType<typeof Pool> | null => {
    const url = process.env.ARNIKO_DATABASE_URL || process.env.DATABASE_URL;
    if (!url) return null;
    if (!healthPool) {
      healthPool = new Pool({ connectionString: url, max: 1, connectionTimeoutMillis: 2000 });
      // Postgres terminating an idle client emits 'error' on the pool. Without
      // a listener that event is unhandled and takes the whole process down.
      healthPool.on('error', (error) => {
        log.error('db.idle_client_error', { component: 'health', err: error });
      });
    }
    return healthPool;
  };

  return async () => {
    const auth = authenticator.status;
    const engine = describeEngine();
    const queue = orchestrator.stats();
    const scanners = summariseScanners(describeScanners());

    // The same vocabulary is exported as gauges, so a dashboard and a scrape
    // cannot disagree about which scanners are installed. A scrape refreshes
    // them too, so a deployment that never calls /health still exports them.
    refreshScannerAvailability();

    const body = {
      status: queue.draining ? 'draining' : 'ok',
      service: 'arniko',
      version: releaseVersion(),
      commit: buildCommit(),
      engine: engine.label,
      engine_detail: engine.detail,
      timestamp: new Date().toISOString(),
      database: 'none',
      // Where scan history lives, and whether it survives a restart. A server
      // that keeps history only in memory is a supported deployment for a
      // quick start and not for anything that outlives one process, so the
      // answer is reported rather than left to be discovered after a restart.
      history: historyBackend('none'),
      auth: { mode: auth.mode, production: auth.production },
      uptime_seconds: Math.round(process.uptime()),
      draining: queue.draining,
      // A scan is only "stuck" if work is waiting and nothing is running; both
      // numbers are here so a reader can tell that apart from a busy instance.
      queue: {
        scans_active: queue.activeScans,
        scanners_queued: queue.queuedScanners,
        scanners_running: queue.runningScanners,
      },
      scanners,
    };

    const pool = getPool();
    if (!pool) return { statusCode: 200 as const, body };
    body.database = 'configured';

    try {
      // The same column set scripts/init-database.mjs verifies: reachable is
      // not enough, the tables have to carry what the orchestrator writes.
      await pool.query(
        'SELECT id, user_id, organisation_id, project_id, target_type, target_id, tools, status, started_at, created_at, updated_at, duration_ms, error, completed_at, metadata FROM arniko_scans LIMIT 1'
      );
      await pool.query(
        'SELECT id, scan_id, tool, severity, created_at, title, description, remediation, evidence, location, cwe, owasp, metadata FROM arniko_findings LIMIT 1'
      );
      await pool.query('SELECT id, action, current_hash FROM arniko_audit_log LIMIT 1');
      return {
        statusCode: 200 as const,
        body: { ...body, database: 'ok', history: historyBackend('ok') },
      };
    } catch (error) {
      // The message can name the host, port, role and tables, and /health is
      // unauthenticated: log it, answer with a fixed string.
      log.error('health.database_check_failed', { component: 'health', err: error });
      return {
        statusCode: 503 as const,
        body: { ...body, status: 'degraded', database: 'unavailable', history: historyBackend('unavailable') },
      };
    }
  };
}

export function createApp(deps: AppDependencies): Hono<ApiEnv> {
  const app = new Hono<ApiEnv>();
  const log = deps.logger ?? rootLogger;

  // Before everything else, so every line written while this request runs —
  // including a scanner's — carries the same request id.
  app.use('*', httpObservability(log));
  app.use('*', prettyJSON());
  app.use(
    '/api/*',
    cors({
      origin: deps.allowedOrigins ?? process.env.ALLOWED_ORIGINS?.split(',') ?? DEFAULT_ORIGINS,
      credentials: true,
    })
  );

  // Authenticate every API request. Hono's CORS middleware answers preflight
  // requests before this runs, so a browser is never asked for a token to
  // perform an OPTIONS request.
  app.use('/api/*', requireAuth(deps.authenticator));

  // The output contract, at the identifier it names. The schema's `$id` is a
  // URN because no host Arniko controls serves it; this route is where the
  // bytes are, so an integrator can validate against the exact document a
  // profile of this build writes. Served before anything that could rewrite it.
  const schemaPath = fileURLToPath(new URL('../schema/findings-2.schema.json', import.meta.url));
  app.get('/schema/findings/2.json', (c) => {
    if (!fs.existsSync(schemaPath)) {
      return c.json({ error: 'the contract schema is missing from this installation', path: schemaPath }, 500);
    }
    return c.body(fs.readFileSync(schemaPath, 'utf8'), 200, {
      'content-type': 'application/schema+json; charset=utf-8',
      'cache-control': 'public, max-age=300',
    });
  });

  const health = createHealthCheck(deps.authenticator, deps.orchestrator, log);
  app.get('/health', async (c) => {
    const result = await health();
    return c.json(result.body, result.statusCode);
  });

  // Readiness, unlike liveness: a draining process answers 503 here so a load
  // balancer stops sending it work, while /health keeps answering 200 so the
  // container runtime does not kill the drain it just asked for.
  app.get('/ready', (c) => {
    if (deps.orchestrator.stats().draining) {
      return c.json({ status: 'draining' }, 503);
    }
    return c.json({ status: 'ready' }, 200);
  });

  // Prometheus scrape endpoint. It exposes counts and durations labelled by
  // route pattern and scanner name — never a scan id, a target path, a finding
  // or a credential — so it is open when the process has no auth configured and
  // behind the same bearer token as /api when it does.
  app.get('/metrics', async (c) => {
    if (metricsRequireAuth(process.env, deps.authenticator.status.mode)) {
      const token = credentialFromRequest(c);
      if (!token || !(await deps.authenticator.principalForToken(token))) {
        c.header('WWW-Authenticate', 'Bearer realm="arniko"');
        return c.json({ error: 'Unauthorized', message: 'Metrics require a bearer token' }, 401);
      }
    }
    return c.body(renderMetrics(), 200, {
      'Content-Type': 'text/plain; version=0.0.4; charset=utf-8',
      'Cache-Control': 'no-store',
    });
  });

  // The scan router is mounted once, at /api/arniko/scans. It used to be
  // mounted twice (also at /api/arniko), which duplicated every scan URL.
  app.route('/api/arniko/scans', createScanRoutes({
    orchestrator: deps.orchestrator,
    audit: deps.audit,
    identity: deps.identity,
  }));

  // createDashboardRoutes() registers '/dashboard/*' itself, so it is mounted
  // at the API root.
  app.route('/api/arniko', createDashboardRoutes({ db: deps.arnikoDb, audit: deps.audit }));

  // The dashboard, server-rendered. Mounted outside `/api` because a browser
  // asking for a page has to receive one: the API answers a JSON 401 to anything
  // without a bearer token, and a person at a browser cannot send one. The route
  // resolves the same authenticator from a form-posted cookie, and answers the
  // same 401 when there is no principal behind it.
  // A browser landing on the API root gets sent to the dashboard instead of
  // a bare 404 (audit F7). API clients never GET / expecting data.
  app.get('/', (c) => c.redirect('/ui'));

  app.route('/', createUiRoutes({
    orchestrator: deps.orchestrator,
    authenticator: deps.authenticator,
    audit: deps.audit,
  }));

  // Shield endpoints. Identity comes from the credential, never from a header.
  app.get('/api/arniko/shield/events', async (c) => {
    const principal = getPrincipal(c);
    if (!principal) return c.json({ error: 'Unauthorized' }, 401);
    const events = await deps.arnikoDb.getShieldEvents(principal.userId, 50);
    return c.json({ events, total: events.length });
  });
  // The two routes below answer `unknown`. They used to answer zeros, for every
  // organisation and every request, from no stored value at all — and a customer
  // dashboard renders a zero as a measurement. The counts exist on the dashboard
  // routes named in each reason, so a client that wants them reads them there.
  // `null` is not zero: it is the shape a client renders as a gap.
  app.get('/api/arniko/shield/metrics', (c) => {
    if (!getPrincipal(c)) return c.json({ error: 'Unauthorized' }, 401);
    return c.json({
      status: 'unknown' as const,
      reason:
        'this route does not compute shield totals; the counts are read from arniko_shield_events by GET /api/arniko/dashboard/shield/summary',
      totalRequests: null,
      blockedRequests: null,
      blockRate: null,
    });
  });
  app.get('/api/arniko/risk/:userId', (c) => {
    const principal = getPrincipal(c);
    if (!principal) return c.json({ error: 'Unauthorized' }, 401);
    // Another person's id answers exactly as an unknown one does.
    if (c.req.param('userId') !== principal.userId) {
      return c.json({ error: 'User not found' }, 404);
    }
    return c.json({
      status: 'unknown' as const,
      reason:
        'this route does not compute a risk score; a stored score is read from arniko_risk_scores by GET /api/arniko/dashboard/users/:userId/risk',
      overall: null,
      components: null,
      trend: null,
    });
  });

  // The pool's public tier, mounted read-only. It publishes a signed bundle's
  // records and nothing else: no write path, no fetcher, no argument built from a
  // stored string. The bundle directory is the deployment's own state, so a
  // server without one answers 503 rather than an empty, clean-looking list.
  const poolDir = process.env['ARNIKO_POOL_DIR'];
  // The keys this deployment trusts. Without one, `?verify=true` cannot pass a
  // silence through, because an unpinned root proves the bundle agrees with itself.
  const poolKeys = (process.env['ARNIKO_POOL_KEY'] ?? '')
    .split(',')
    .map((key) => key.trim())
    .filter(Boolean);
  if (poolDir) {
    app.all('/v1/live/*', (c) => {
      const url = new URL(c.req.url);
      const path = url.pathname.replace(/^\/v1\/live/, '') || '/';
      const query: Record<string, string | undefined> = {};
      url.searchParams.forEach((value, key) => {
        query[key] = value;
      });
      const response = handlePoolRequest(
        poolDir,
        {
          method: c.req.method,
          path,
          query,
          ...(c.req.header('if-none-match') ? { ifNoneMatch: c.req.header('if-none-match') as string } : {}),
        },
        { trustedKeys: poolKeys }
      );
      return c.body(response.body, response.status as 200, response.headers);
    });
  }

  return app;
}
