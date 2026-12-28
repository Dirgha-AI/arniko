/**
 * Project Arniko v2.0 — API Server
 * Hono.js REST server for AI & Supply-Chain Security Platform
 */

import * as fs from 'fs';
import * as path from 'path';
import { serve, type ServerType } from '@hono/node-server';
import { Pool } from 'pg';
import { drizzle } from 'drizzle-orm/node-postgres';

// Load .env if present using the built-in loadEnvFile API or a zero-dependency parser (fixes Issue #2)
try {
  const envPath = path.resolve(process.cwd(), '.env');
  if (fs.existsSync(envPath)) {
    if (typeof (process as any).loadEnvFile === 'function') {
      (process as any).loadEnvFile(envPath);
    } else {
      for (const line of fs.readFileSync(envPath, 'utf8').split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#')) continue;
        const eqIdx = trimmed.indexOf('=');
        if (eqIdx > 0) {
          const k = trimmed.slice(0, eqIdx).trim();
          const v = trimmed.slice(eqIdx + 1).trim().replace(/^['"]|['"]$/g, '');
          if (!(k in process.env)) process.env[k] = v;
        }
      }
    }
  }
} catch {
  // Ignore missing .env
}

import { createApp, closeHealthPool, type AppDependencies } from './app.js';
import { ArnikoOrchestrator } from './orchestrator.js';
import { openScanGraph } from './graph/scan.js';
import type { ReachabilityProvider as JudgeReachability } from './judge/types.js';
import { ArnikoDb } from './db/client.js';
import * as schema from './db/schema.js';
import { scanners as registeredScanners } from './scanners/index.js';
import { AuditService } from './audit/auditService.js';
import { authenticatorFromEnv } from './auth/authenticator.js';
import { IdentityStore, type TenancyDb } from './auth/store.js';
import { logger } from './observability/logger.js';
import {
  installGracefulShutdown,
  shutdownTimeoutFromEnv,
  type CloseableServer,
  type ShutdownHandle,
} from './observability/shutdown.js';

/**
 * The code graph for one scan target, or null when there is no code to graph.
 *
 * A container image, a model endpoint and an infrastructure descriptor have no
 * source tree, so there is nothing to index and no question to ask; only a
 * repository target gets a provider. `openScanGraph` writes the index outside
 * the scanned tree, so a read-only mount is a scan that analysed nothing rather
 * than a scan that failed.
 */
export function graphForScan(target: string, targetType: string): JudgeReachability | null {
  if (targetType !== 'repository') return null;
  return openScanGraph({ target });
}

/**
 * Build the application's dependencies from the environment.
 *
 * The database is optional only in development: without it, scans live in this
 * process's memory and tenancy resolves to the single built-in tenant.
 */
export function createDependencies(): AppDependencies {
  const connectionString = process.env.ARNIKO_DATABASE_URL || process.env.DATABASE_URL || '';
  let db: TenancyDb | null = null;
  let pool: Pool | null = null;
  if (connectionString) {
    pool = new Pool({
      connectionString,
      max: 20,
      idleTimeoutMillis: 30000,
      connectionTimeoutMillis: 2000,
    });
    pool.on('error', (error) => {
      logger.error('db.idle_client_error', { err: error });
    });
    db = drizzle(pool, { schema });
  }

  const orchestrator = new ArnikoOrchestrator(
    {
      concurrency: Number(process.env.ARNIKO_SCAN_CONCURRENCY) || 3,
      scanners: Object.fromEntries(
        Object.keys(registeredScanners).map((tool) => [tool, { enabled: true }])
      ),
      // A scan started over HTTP is a scan of a repository this process does not
      // know when it starts, so the graph is opened per request. Without it the
      // server reports no reachability state at all, which is the whole answer
      // for the deployment the testbed image serves.
      graphFor: graphForScan,
    },
    db ?? undefined
  );

  const arnikoDb = new ArnikoDb(connectionString);

  return {
    orchestrator,
    db,
    arnikoDb,
    identity: db ? new IdentityStore(db) : null,
    authenticator: authenticatorFromEnv(db),
    audit: new AuditService(db),
    close: async () => {
      // The orchestrator only ends a pool it opened itself, so this is a
      // no-op for the one passed above; the health probe's pool and the
      // dashboard client are this module's to close.
      await orchestrator.close();
      await arnikoDb.close();
      await closeHealthPool();
      if (pool) {
        const closing = pool;
        pool = null;
        await closing.end();
      }
    },
  };
}

const dependencies = createDependencies();

/**
 * The application, built from the environment at import time.
 *
 * Importing this module does not open a database connection or start a
 * listener; it is the handle tests and embedding code use to drive the routes
 * directly.
 */
export const app = createApp(dependencies);

/**
 * Attach SIGTERM/SIGINT handling to a running server.
 *
 * Exported so an embedder wrapping its own listener gets the same drain
 * behaviour; `startArnikoServer` calls it by default.
 */
export function attachGracefulShutdown(server: CloseableServer): ShutdownHandle {
  return installGracefulShutdown({
    logger,
    orchestrator: dependencies.orchestrator,
    server,
    closers: [{ name: 'dependencies', close: () => dependencies.close?.() ?? Promise.resolve() }],
    timeoutMs: shutdownTimeoutFromEnv(),
  });
}

/**
 * Start the HTTP server.
 *
 * In production this refuses to start without a credential: an unauthenticated
 * Arniko is not a configuration anyone should be able to deploy by accident.
 */
export async function startArnikoServer(
  port?: number,
  options: { gracefulShutdown?: boolean } = {}
): Promise<ServerType> {
  const report = await dependencies.authenticator.start();
  logger.info('server.auth_ready', { description: report.description });
  await dependencies.audit.start();

  const PORT = port ?? parseInt(process.env.ARNIKO_PORT || process.env.PORT || '3010', 10);
  const server = serve(
    {
      fetch: app.fetch,
      port: PORT,
    },
    (info) => {
      logger.info('server.listening', { port: info.port, url: `http://127.0.0.1:${info.port}` });
    }
  );

  if (options.gracefulShutdown !== false) attachGracefulShutdown(server);
  return server;
}

export { createApp };
export type { AppDependencies };

// Only start HTTP listener when executed directly (allows clean importing in tests/CLI)
const isDirectRun =
  process.argv[1] &&
  (process.argv[1].endsWith('server.js') || process.argv[1].endsWith('server.ts'));
if (isDirectRun) {
  startArnikoServer().catch((error: unknown) => {
    logger.error('server.start_failed', { err: error });
    process.exitCode = 1;
  });
}
