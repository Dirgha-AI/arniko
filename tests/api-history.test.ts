/**
 * The two routes that make the server usable as a server: a history a client can
 * page, and the contract document the CLI already writes.
 *
 * The orchestrator is stubbed here on purpose. These tests are about what the
 * route does with what it is given — which query it accepts, which it refuses,
 * and what it hands back — and the query itself has its own test against a real
 * database in `tests/scan-history.test.ts`.
 */

import { describe, expect, it, vi } from 'vitest';
import { Hono } from 'hono';
import { createScanRoutes } from '../src/api/routes.js';
import { historyBackend } from '../src/app.js';
import { HistoryCursorError } from '../src/orchestrator.js';
import { assertContractDocument } from '../src/contract/validate.js';
import type { ApiEnv, Principal } from '../src/auth/types.js';

const principal: Principal = {
  userId: 'user-1',
  userEmail: 'analyst@example.com',
  organisationId: 'org-1',
  organisationSlug: 'acme',
  role: 'admin',
  apiKeyId: null,
  defaultProjectId: 'project-1',
  credential: 'api-key',
};

const silentLogger = { debug() {}, info() {}, warn() {}, error() {}, child() { return silentLogger; } };

interface Stub {
  orchestrator: Record<string, unknown>;
  audit: { record: ReturnType<typeof vi.fn> };
}

function build(stub: Stub): Hono<ApiEnv> {
  const app = new Hono<ApiEnv>();
  app.use('*', async (c, next) => {
    c.set('principal', principal);
    await next();
  });
  app.route('/api/arniko/scans', createScanRoutes(stub as never));
  return app;
}

const headers = { 'content-type': 'application/json' };

describe('GET /api/arniko/scans — history', () => {
  it('forwards the page to the orchestrator and returns it unchanged', async () => {
    const scanHistory = vi.fn(async () => ({
      rows: [
        {
          scanId: 'scan-1',
          status: 'failed',
          targetType: 'repository',
          targetId: '/srv/code',
          projectId: 'project-1',
          createdAt: new Date('2026-11-20T10:00:00.000Z'),
          error: 'opengrep could not run',
          findings: null,
          nothingAnalysed: true,
          scanners: { completed: 0, skipped: 0, failed: 1 },
        },
      ],
      nextCursor: null,
    }));
    const app = build({ orchestrator: { scanHistory }, audit: { record: vi.fn() } });

    const response = await app.request('/api/arniko/scans?limit=5&status=failed', { headers });
    expect(response.status).toBe(200);
    expect(scanHistory).toHaveBeenCalledWith('org-1', { limit: 5, status: ['failed'] });

    const body = (await response.json()) as {
      scans: Array<{ findings: unknown; nothingAnalysed: boolean }>;
      nextCursor: string | null;
      organisationId: string;
    };
    // The null survives the round trip. A route that turned null into {} or 0
    // here would hand a client a clean result for a scan that never ran.
    expect(body.scans[0]!.findings).toBeNull();
    expect(body.scans[0]!.nothingAnalysed).toBe(true);
    expect(body.nextCursor).toBeNull();
    expect(body.organisationId).toBe('org-1');
  });

  it('pages by cursor and passes the cursor through', async () => {
    const scanHistory = vi.fn(async () => ({ rows: [], nextCursor: null }));
    const app = build({ orchestrator: { scanHistory }, audit: { record: vi.fn() } });

    const response = await app.request('/api/arniko/scans?cursor=abc123', { headers });
    expect(response.status).toBe(200);
    expect(scanHistory).toHaveBeenCalledWith('org-1', { limit: 20, cursor: 'abc123' });
  });

  it('answers 400 for a cursor it did not issue', async () => {
    const scanHistory = vi.fn(async () => {
      throw new HistoryCursorError('cursor is not a cursor this server issued');
    });
    const app = build({ orchestrator: { scanHistory }, audit: { record: vi.fn() } });

    const response = await app.request('/api/arniko/scans?cursor=garbage', { headers });
    expect(response.status).toBe(400);
    // Page one under a mistyped cursor would lose the caller's place silently.
    const body = (await response.json()) as { error: string; message: string };
    expect(body.error).toBe('Bad Request');
    expect(body.message).toMatch(/cursor/);
  });

  it.each(['0', '101', 'two'])('answers 400 for limit=%s', async (limit) => {
    const scanHistory = vi.fn(async () => ({ rows: [], nextCursor: null }));
    const app = build({ orchestrator: { scanHistory }, audit: { record: vi.fn() } });

    const response = await app.request(`/api/arniko/scans?limit=${limit}`, { headers });
    expect(response.status).toBe(400);
    expect(scanHistory).not.toHaveBeenCalled();
  });

  it('answers 400 for a status outside the vocabulary', async () => {
    const scanHistory = vi.fn(async () => ({ rows: [], nextCursor: null }));
    const app = build({ orchestrator: { scanHistory }, audit: { record: vi.fn() } });

    const response = await app.request('/api/arniko/scans?status=clean', { headers });
    expect(response.status).toBe(400);
    const body = (await response.json()) as { message: string };
    expect(body.message).toContain('unknown status clean');
    expect(scanHistory).not.toHaveBeenCalled();
  });
});

describe('historyBackend', () => {
  it('says plainly that an in-memory history does not survive a restart', () => {
    const backend = historyBackend('none');
    expect(backend).toMatchObject({ backend: 'memory', durable: false });
    expect(backend.reason).toMatch(/do not survive a restart/);
  });

  it('reports a postgres history as durable only once the database answered', () => {
    expect(historyBackend('ok')).toEqual({ backend: 'postgres', durable: true });
    // Configured but unreachable is not durable, and /health answers 503 beside it.
    expect(historyBackend('unavailable')).toMatchObject({ backend: 'postgres', durable: false });
  });
});

describe('GET /api/arniko/scans/:id/contract', () => {
  const details = {
    scanId: 'scan-2',
    status: 'failed' as const,
    targetId: '/srv/code',
    targetType: 'repository',
    findings: [],
    scanners: [
      {
        tool: 'opengrep',
        status: 'failed' as const,
        durationMs: 900,
        findings: 0,
        reason: 'binary missing from PATH',
        failureKind: 'internal' as const,
      },
    ],
    startedAt: new Date('2026-11-20T10:00:00.000Z'),
    completedAt: new Date('2026-11-20T10:00:01.000Z'),
    durationMs: 1000,
    error: 'opengrep could not run',
  };

  it('serves the contract document for a failed scan without claiming it completed', async () => {
    const app = build({
      orchestrator: {
        getScanTenant: vi.fn(async () => ({ organisationId: 'org-1', projectId: 'project-1' })),
        getScanDetails: vi.fn(async () => details),
      },
      audit: { record: vi.fn() },
    });

    const response = await app.request('/api/arniko/scans/scan-2/contract', { headers });
    expect(response.status).toBe(200);

    const document = (await response.json()) as Record<string, unknown> & {
      scan: { status: string; error?: string };
      scanners: Array<{ id: string; status: string }>;
    };
    // The same validator a consumer runs. A document that does not validate is
    // not a contract document, whatever else it is.
    assertContractDocument(document as never);

    expect(document.scan.status).toBe('failed');
    expect(document.scan.error).toBe('opengrep could not run');
    // The failed scanner is present and named, so a reader can see that nothing
    // examined the target rather than concluding it was clean.
    expect(document.scanners.find((entry) => entry.id === 'opengrep')).toMatchObject({ status: 'failed' });
  });

  it('carries the file census the scan recorded, and refuses one that does not add up', async () => {
    const recorded = {
      version: 1,
      kind: 'measured' as const,
      coverage: {
        seen: 4,
        indexed: 3,
        notAnalysed: [{ reason: 'parse_failure' as const, files: ['src/broken.c'], count: 1 }],
        graph: { status: 'ready' as const, reason: null },
      },
    };
    const served = build({
      orchestrator: {
        getScanTenant: vi.fn(async () => ({ organisationId: 'org-1', projectId: 'project-1' })),
        getScanDetails: vi.fn(async () => ({ ...details, analysis: recorded })),
      },
      audit: { record: vi.fn() },
    });
    const withCensus = await served.request('/api/arniko/scans/scan-2/contract', { headers });
    expect(withCensus.status).toBe(200);
    const document = (await withCensus.json()) as { coverage: { analysis: { seen: number; indexed: number } | null } };
    expect(document.coverage.analysis).toMatchObject({ seen: 4, indexed: 3 });
    assertContractDocument(document as never);

    // A short census would be rejected by the validator inside the normaliser, and
    // a 500 is a worse answer than an honest absence: the route serves the document
    // with no census and stays a document.
    const short = build({
      orchestrator: {
        getScanTenant: vi.fn(async () => ({ organisationId: 'org-1', projectId: 'project-1' })),
        getScanDetails: vi.fn(async () => ({
          ...details,
          analysis: { ...recorded, coverage: { ...recorded.coverage, notAnalysed: [] } },
        })),
      },
      audit: { record: vi.fn() },
    });
    const withoutCensus = await short.request('/api/arniko/scans/scan-2/contract', { headers });
    expect(withoutCensus.status).toBe(200);
    const fallback = (await withoutCensus.json()) as { coverage: { analysis: unknown } };
    expect(fallback.coverage.analysis).toBeNull();
    assertContractDocument(fallback as never);
  });

  it('says per finding that the reachability answer was not replayed, and where it lives', async () => {
    const app = build({
      orchestrator: {
        getScanTenant: vi.fn(async () => ({ organisationId: 'org-1', projectId: 'project-1' })),
        getScanDetails: vi.fn(async () => ({
          ...details,
          status: 'completed' as const,
          error: undefined,
          findings: [
            {
              tool: 'opengrep',
              severity: 'high',
              title: 'SQL injection',
              description: 'user input reaches a query',
              file: 'src/users.ts',
              line: 12,
              ruleId: 'sql-injection',
              state: 'unreachable',
            },
            {
              tool: 'trivy',
              severity: 'medium',
              title: 'Vulnerable package',
              description: 'libfoo 1.0',
              ruleId: 'CVE-2026-1',
              state: 'present',
            },
          ],
        })),
      },
      audit: { record: vi.fn() },
    });

    const response = await app.request('/api/arniko/scans/scan-2/contract', { headers });
    const document = (await response.json()) as {
      coverage: { analysis: unknown };
      findings: Array<{ state: string; stateSupport: { kind: string; ref: string } }>;
    };

    // No tree was walked for this document, and the coverage block says so
    // rather than reporting a complete analysis.
    expect(document.coverage.analysis).toBeNull();

    const located = document.findings.find((finding) => finding.stateSupport.kind === 'unanalysed')!;
    // The scan's own answer was `unreachable`. The document cannot carry that
    // without the path it requires, so it carries `unknown` and names where the
    // recorded answer is, instead of quietly claiming `present`.
    expect(located.state).toBe('unknown');
    expect(located.stateSupport).toMatchObject({ kind: 'unanalysed' });
    expect(located.stateSupport.ref).toContain('/api/arniko/scans/scan-2/findings');

    // A finding with no code location needs no analysis, so it keeps `present`.
    const unlocated = document.findings.find((finding) => finding.stateSupport.kind === 'presence_without_location')!;
    expect(unlocated.state).toBe('present');
    expect(unlocated.stateSupport.kind).toBe('presence_without_location');
  });

  it('does not report a running scan as completed', async () => {
    const app = build({
      orchestrator: {
        getScanTenant: vi.fn(async () => ({ organisationId: 'org-1', projectId: 'project-1' })),
        getScanDetails: vi.fn(async () => ({
          ...details,
          status: 'running' as const,
          completedAt: undefined,
          error: undefined,
          scanners: [],
        })),
      },
      audit: { record: vi.fn() },
    });

    const response = await app.request('/api/arniko/scans/scan-2/contract', { headers });
    expect(response.status).toBe(200);
    const document = (await response.json()) as { scan: { status: string } };
    expect(document.scan.status).toBe('running');
  });

  it('answers 404 for a scan in another organisation', async () => {
    const app = build({
      orchestrator: {
        getScanTenant: vi.fn(async () => ({ organisationId: 'org-2', projectId: 'project-9' })),
        getScanDetails: vi.fn(async () => details),
      },
      audit: { record: vi.fn() },
    });

    const response = await app.request('/api/arniko/scans/scan-2/contract', { headers });
    expect(response.status).toBe(404);
  });
});

// The logger shape is not part of this contract; keep the import used so a
// future edit cannot drop it silently.
void silentLogger;
