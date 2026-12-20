/**
 * The dashboard, over HTTP, against the routes the API already answers.
 *
 * The orchestrator is stubbed: these tests are about what a person's page says
 * given a scan record, which is the only thing the page decides. Every case here
 * is one of the two defects this surface exists to avoid — a scan whose analysis
 * is missing reading as a covered one, and a finding whose state nobody recorded
 * reading as a verdict. Both are asserted as text a reader sees, not as a field
 * that a template might drop.
 */

import { describe, expect, it, vi, beforeAll } from 'vitest';
import { Hono } from 'hono';
import { createUiRoutes } from '../src/api/ui.js';
import { Authenticator } from '../src/auth/authenticator.js';
import type { ApiEnv } from '../src/auth/types.js';
import { scanCensus } from '../src/coverage/census.js';
import { CENSUS_RECORD_VERSION } from '../src/coverage/census.js';
import type { Finding, ScanHistoryRow, ScanResult, FindingsResponse } from '../src/orchestrator.js';
import type { ScannerReport } from '../src/types/index.js';

const KEY = 'arniko-ui-test-key-0123456789';
const COOKIE = `arniko_ui_key=${KEY}`;

const scanners: ScannerReport[] = [
  { tool: 'opengrep', status: 'completed', durationMs: 1200, findings: 2 },
  { tool: 'trufflehog', status: 'completed', durationMs: 800, findings: 0 },
  { tool: 'trivy', status: 'failed', durationMs: 300, findings: 0, failureKind: 'timeout', reason: 'the image index took longer than 300s' },
];

const findings: Finding[] = [
  {
    tool: 'opengrep',
    severity: 'critical',
    title: 'SQL injection',
    description: 'A query built by concatenation.',
    message: 'SQL injection: A query built by concatenation.',
    file: 'src/db.ts',
    line: 42,
    ruleId: 'python.sql-injection',
    state: 'reachable',
    stateEvidence: {
      status: 'analysed',
      evidence: 'graph: a value path from an entry point to the sink was proven; path: handler (src/app.ts:12) → run (src/db.ts:40)',
    },
    evidence: 'query = "SELECT * FROM t WHERE id = " + req.query.id',
    remediation: 'Upgrade demo-pkg from 1.2.0 to 1.2.3 or later (first patched: 1.2.3).',
    fixes: [
      {
        remediationClass: 'upgrade',
        fixedVersion: '1.2.3',
        firstPatched: '1.2.3',
        upgradePath: [
          { from: '1.2.0', to: '1.2.1', delta: 'patch', satisfiesDeclaredRange: true },
          { from: '1.2.1', to: '1.2.3', delta: 'patch', satisfiesDeclaredRange: true },
        ],
        remediation: 'Upgrade demo-pkg from 1.2.0 to 1.2.3 or later (first patched: 1.2.3).',
        acceptanceReference: 'accept-risk:pkg:npm/demo-pkg@1.2.0:CVE-2026-9999',
        scope: 'runtime',
        devOnly: false,
        direct: true,
        declaredRange: '^1.2.0',
        satisfiesDeclaredRange: true,
      },
    ],
  },
  {
    tool: 'opengrep',
    severity: 'high',
    title: 'Weak hash',
    description: 'md5 over a password.',
    message: 'Weak hash',
    file: 'src/hash.ts',
    line: 7,
    ruleId: 'python.weak-hash',
    state: 'unknown',
    stateEvidence: { status: 'inconclusive', evidence: 'graph: inconclusive, no entry point reaches this function' },
  },
  {
    tool: 'opengrep',
    severity: 'medium',
    title: 'A finding the record does not describe',
    description: 'Written by an adapter that did not set a state.',
    message: 'unstated',
    file: 'src/odd.ts',
    line: 3,
  },
];

const ANALYSIS = {
  version: CENSUS_RECORD_VERSION,
  kind: 'measured' as const,
  coverage: {
    seen: 12,
    indexed: 11,
    notAnalysed: [{ reason: 'language_not_modelled' as const, files: ['firmware/motor_link.c'], count: 1 }],
    graph: { status: 'ready' as const, reason: null },
  },
};

interface RowInput {
  scanId: string;
  scanners: ScannerReport[];
  findings?: Finding[];
  analysis: unknown;
  status?: ScanHistoryRow['status'];
  targetId?: string;
  error?: string;
  nothingAnalysed?: boolean | null;
  policy?: Array<{ ruleId: string; action: 'suppress' | 'escalate'; matched: number }>;
}

function historyRow(input: RowInput): ScanHistoryRow {
  const findings = input.findings ?? [];
  const census = scanCensus({
    scanId: input.scanId,
    status: input.status ?? 'completed',
    targetType: 'repository',
    targetId: input.targetId ?? '/srv/code',
    scanners: input.scanners,
    findings,
    analysis: input.analysis,
    policy: input.policy ?? null,
  });
  const bySeverity: Record<string, number> = {};
  for (const finding of findings) bySeverity[finding.severity] = (bySeverity[finding.severity] ?? 0) + 1;
  return {
    scanId: input.scanId,
    status: input.status ?? 'completed',
    targetType: 'repository',
    targetId: input.targetId ?? '/srv/code',
    projectId: 'project-1',
    createdAt: new Date('2026-11-23T09:00:00.000Z'),
    startedAt: new Date('2026-11-23T09:00:00.000Z'),
    completedAt: new Date('2026-11-23T09:02:00.000Z'),
    durationMs: 120_000,
    error: input.error,
    findings: findings.length > 0 ? { total: findings.length, bySeverity } : null,
    nothingAnalysed: input.nothingAnalysed ?? null,
    scanners: {
      completed: input.scanners.filter((scanner) => scanner.status === 'completed').length,
      skipped: input.scanners.filter((scanner) => scanner.status === 'skipped').length,
      failed: input.scanners.filter((scanner) => scanner.status === 'failed').length,
    },
    census,
  };
}

/** Two rows: one ordinary scan, one whose census was never written. */
const ordinary = historyRow({ scanId: 'scan-1', scanners, findings, analysis: ANALYSIS });
const uncensused = historyRow({
  scanId: 'scan-2',
  scanners: [{ tool: 'bandit', status: 'completed', durationMs: 10, findings: 0 }],
  analysis: undefined,
});

const scanDetail: ScanResult = {
  scanId: ordinary.scanId,
  status: 'completed',
  targetId: '/srv/code',
  targetType: 'repository',
  findings,
  scanners,
  policy: [{ ruleId: 'fixtures-are-not-secrets', action: 'suppress', matched: 1 }],
  analysis: ANALYSIS,
  startedAt: new Date('2026-11-23T09:00:00.000Z'),
  completedAt: new Date('2026-11-23T09:02:00.000Z'),
  durationMs: 120_000,
};

const statedFindings: FindingsResponse = {
  scanId: ordinary.scanId,
  status: 'completed',
  findings,
  count: findings.length,
  scanners,
  risk: { score: 12, level: 'high', counts: { critical: 1, high: 1, medium: 1, low: 0, info: 0 }, sla: 'P2', bySla: {} } as never,
};

let app: Hono<ApiEnv>;
let audit: { record: ReturnType<typeof vi.fn> };
/** The organisation the env key resolves into, so the tenant check passes for the right reason. */
let homeOrganisation = '';

beforeAll(async () => {
  const authenticator = new Authenticator(null, { production: false, envApiKeys: [KEY] });
  await authenticator.start();
  homeOrganisation = (await authenticator.principalForToken(KEY))!.organisationId;
  audit = { record: vi.fn(async () => undefined) };
  const routes = createUiRoutes({
    orchestrator: {
      scanHistory: vi.fn(async () => ({ rows: [ordinary, uncensused], nextCursor: null })),
      getScanDetails: vi.fn(async (id: string) => (id === ordinary.scanId ? scanDetail : null)),
      getFindings: vi.fn(async (id: string) => (id === ordinary.scanId ? statedFindings : null)),
      getScanTenant: vi.fn(async (id: string) =>
        id === 'scan-1' ? { organisationId: homeOrganisation, projectId: 'p' } : { organisationId: 'other-org', projectId: 'p' }
      ),
    } as never,
    authenticator,
    audit: audit as never,
  });
  app = new Hono<ApiEnv>();
  app.route('/', routes);
});

async function html(path: string, init: RequestInit = {}): Promise<{ status: number; text: string; headers: Headers }> {
  const response = await app.request(path, init);
  return { status: response.status, text: await response.text(), headers: response.headers };
}

/** The token and cookie a browser gets from the login page, so a post can carry both. */
async function formToken(): Promise<{ token: string; cookie: string }> {
  const response = await html('/ui');
  const token = /name="csrf" value="([^"]+)"/.exec(response.text)?.[1] ?? '';
  const cookie = (response.headers.get('set-cookie') ?? '').split(';')[0] ?? '';
  return { token, cookie };
}

describe('the dashboard asks for a credential', () => {
  it('answers a login page, not scan data, without one', async () => {
    const response = await html('/ui');
    expect(response.status).toBe(200);
    expect(response.text).toContain('Sign in to the Arniko dashboard');
    expect(response.text).not.toContain('/srv/code');
    expect(audit.record).not.toHaveBeenCalled();
  });

  it('says the key it held was refused, and clears it', async () => {
    const response = await html('/ui', { headers: { cookie: 'arniko_ui_key=a-key-that-is-long-enough-but-wrong' } });
    expect(response.text).toContain('did not identify anyone');
    expect(response.headers.get('set-cookie')).toContain('Max-Age=0');
  });

  it('treats a cookie it cannot decode as no credential, not as a crash', async () => {
    const response = await html('/ui', { headers: { cookie: 'arniko_ui_key=%' } });
    expect(response.status).toBe(200);
    expect(response.text).toContain('Sign in to the Arniko dashboard');
  });

  it('sets an HttpOnly, same-site cookie when the key is good', async () => {
    const { token, cookie } = await formToken();
    const body = new URLSearchParams({ token: KEY, csrf: token });
    const response = await app.request('/ui/session', { method: 'POST', body, headers: { cookie } });
    expect(response.status).toBe(303);
    expect(response.headers.get('location')).toBe('/ui');
    const issued = response.headers.get('set-cookie') ?? '';
    expect(issued).toContain('arniko_ui_key=');
    expect(issued).toContain('HttpOnly');
    expect(issued).toContain('SameSite=Strict');
    expect(issued).toContain('Path=/ui');
  });

  it('refuses a bad key with 401 and no session cookie', async () => {
    const { token, cookie } = await formToken();
    const body = new URLSearchParams({ token: 'not-a-key-anyone-issued', csrf: token });
    const response = await app.request('/ui/session', { method: 'POST', body, headers: { cookie } });
    expect(response.status).toBe(401);
    expect(response.headers.get('set-cookie') ?? '').not.toContain('arniko_ui_key=');
    expect(await response.text()).toContain('did not identify anyone');
  });

  it('refuses a sign-in post that carries no token', async () => {
    const body = new URLSearchParams({ token: KEY });
    const response = await app.request('/ui/session', { method: 'POST', body });
    expect(response.status).toBe(403);
    expect(response.headers.get('set-cookie') ?? '').not.toContain('arniko_ui_key=');
    expect(await response.text()).toContain('did not come from this page');
  });

  it('refuses a sign-in post whose token is not the one this browser was given', async () => {
    const { cookie } = await formToken();
    const body = new URLSearchParams({ token: KEY, csrf: 'a-token-from-another-browser' });
    const response = await app.request('/ui/session', { method: 'POST', body, headers: { cookie } });
    expect(response.status).toBe(403);
    expect(response.headers.get('set-cookie') ?? '').not.toContain('arniko_ui_key=');
  });

  it('refuses a sign-out post without the token', async () => {
    const response = await app.request('/ui/logout', { method: 'POST', body: new URLSearchParams({}) });
    expect(response.status).toBe(403);
  });

  it('signs out when the token is right', async () => {
    const { token, cookie } = await formToken();
    const response = await app.request('/ui/logout', {
      method: 'POST',
      body: new URLSearchParams({ csrf: token }),
      headers: { cookie },
    });
    expect(response.status).toBe(303);
    expect(response.headers.get('set-cookie') ?? '').toContain('Max-Age=0');
  });

  it('accepts the bearer header too, for a scripted reader', async () => {
    const response = await html('/ui', { headers: { authorization: `Bearer ${KEY}` } });
    expect(response.status).toBe(200);
    expect(response.text).toContain('Coverage: 2 of 3 scanners completed');
  });
});

describe('the scan list', () => {
  it('shows the coverage line, the state counts and the failure beside them', async () => {
    const response = await html('/ui', { headers: { cookie: COOKIE } });
    expect(response.status).toBe(200);
    expect(response.text).toContain('Code: 11 of 12 source files analysed.');
    expect(response.text).toContain('1 not in a modelled language');
    expect(response.text).toContain('trivy (failed, timeout)');
    expect(response.text).toContain('Unknown 1');
    expect(response.text).toContain('No state recorded 1');
  });

  it('says at the top what the page cannot tell you', async () => {
    const response = await html('/ui', { headers: { cookie: COOKIE } });
    expect(response.text).toContain('What this page cannot tell you');
    expect(response.text).toContain('file census is not recorded');
    expect(response.text).toContain('reachability is unknown');
  });

  it('does not print a coverage line for a scan whose census was never written', async () => {
    const response = await html('/ui', { headers: { cookie: COOKIE } });
    // The row is present, and the sentence about it says the census is missing
    // rather than carrying a denominator it does not have.
    expect(response.text).toContain('The files this scan analysed are not recorded');
    expect(response.text).not.toContain('Code: 0 of 0 source files analysed.');
  });

  it('does not let a zero-finding scan with no census read as a clean one', async () => {
    const response = await html('/ui', { headers: { cookie: COOKIE } });
    // `scan-2` found nothing and its census was never written. A green "no
    // findings" badge there would be the false clean this page exists to avoid.
    expect(response.text).toContain('No finding, coverage not recorded');
  });

  it('does not let a scan whose findings a policy removed read as a quiet target', async () => {
    const suppressed = historyRow({
      scanId: 'scan-5',
      scanners: [{ tool: 'opengrep', status: 'completed', durationMs: 4, findings: 0 }],
      findings: [],
      analysis: ANALYSIS,
      policy: [{ ruleId: 'fixtures-are-not-secrets', action: 'suppress', matched: 3 }],
    });
    const routes = createUiRoutes({
      orchestrator: {
        scanHistory: vi.fn(async () => ({ rows: [suppressed], nextCursor: null })),
        getScanDetails: vi.fn(async () => null),
        getFindings: vi.fn(async () => null),
        getScanTenant: vi.fn(async () => null),
      } as never,
      authenticator: new Authenticator(null, { production: false, envApiKeys: [KEY] }),
      audit: audit as never,
    });
    const isolated = new Hono<ApiEnv>();
    isolated.route('/', routes);
    const body = await (await isolated.request('/ui', { headers: { cookie: COOKIE } })).text();

    expect(suppressed.census.findings.suppressed).toBe(3);
    expect(suppressed.census.line).toContain('3 removed by a policy rule (fixtures-are-not-secrets)');
    expect(body).toContain('No finding; 3 excluded by policy');
    expect(body).not.toContain('No findings recorded');
  });

  it('does not let a completed scan with a dead scanner read as a clean one', async () => {
    const response = await html('/ui', { headers: { cookie: COOKIE } });
    expect(response.text).toContain('Completed, partial coverage');
  });

  it('renders the sign-out form with a token of its own', async () => {
    const response = await html('/ui', { headers: { cookie: COOKIE } });
    const form = /<form method="post" action="\/ui\/logout"[^>]*><input type="hidden" name="csrf" value="([^"]+)"/.exec(response.text);
    expect(form).not.toBeNull();
    expect(form?.[1]?.length ?? 0).toBeGreaterThan(10);
  });

  it('records the read in the audit trail', async () => {
    audit.record.mockClear();
    await html('/ui', { headers: { cookie: COOKIE } });
    expect(audit.record).toHaveBeenCalledWith(expect.objectContaining({ action: 'scan.list', outcome: 'success' }));
  });

  it('refuses a limit it cannot honour', async () => {
    const response = await html('/ui?limit=500', { headers: { cookie: COOKIE } });
    expect(response.status).toBe(400);
    expect(response.text).toContain('must be an integer from 1 to 100');
  });
});

describe('the scan detail', () => {
  it('shows the proof behind a state, not only the state', async () => {
    const response = await html('/ui/scans/scan-1', { headers: { cookie: COOKIE } });
    expect(response.status).toBe(200);
    expect(response.text).toContain('Reachable');
    expect(response.text).toContain('path: handler (src/app.ts:12) → run (src/db.ts:40)');
    expect(response.text).toContain('from the analysis answer <code>analysed</code>');
  });

  it('renders a data-only fix suggestion with its path and acceptance reference', async () => {
    const response = await html('/ui/scans/scan-1', { headers: { cookie: COOKIE } });
    expect(response.text).toContain('Fix suggestion (upgrade)');
    expect(response.text).toContain('<code>1.2.3</code>');
    expect(response.text).toContain('1.2.0 to 1.2.1 (patch, in range)');
    expect(response.text).toContain('accept-risk:pkg:npm/demo-pkg@1.2.0:CVE-2026-9999');
  });

  it('shows the scanner evidence and the words for a finding the analysis could not decide', async () => {
    const response = await html('/ui/scans/scan-1', { headers: { cookie: COOKIE } });
    expect(response.text).toContain('graph: inconclusive, no entry point reaches this function');
    expect(response.text).toContain('Unknown');
    expect(response.text).toContain('SELECT * FROM t WHERE id =');
  });

  it('says a finding carries no verdict instead of implying one', async () => {
    const response = await html('/ui/scans/scan-1', { headers: { cookie: COOKIE } });
    expect(response.text).toContain('No state recorded');
    expect(response.text).toContain('No analysis answer was recorded for this place');
    expect(response.text).toContain('1 with no state');
  });

  it('names the file census, the failed scanner and what the policy removed', async () => {
    const response = await html('/ui/scans/scan-1', { headers: { cookie: COOKIE } });
    expect(response.text).toContain('firmware/motor_link.c');
    expect(response.text).toContain('the image index took longer than 300s');
    expect(response.text).toContain('fixtures-are-not-secrets');
    expect(response.text).toContain('this is the record that it was filtered rather than absent');
  });

  it('does not double-escape the values it renders as text', async () => {
    const response = await html('/ui/scans/scan-1', { headers: { cookie: COOKIE } });
    expect(response.text).not.toContain('&amp;lt;');
    expect(response.text).not.toContain('&lt;code&gt;');
  });

  it('carries the time of the evidence it shows', async () => {
    const response = await html('/ui/scans/scan-1', { headers: { cookie: COOKIE } });
    expect(response.text).toContain('Every answer on this page was recorded by this scan when it ran');
    expect(response.text).toContain('2026-11-23 09:02Z');
  });

  it('answers 404 for a scan in another organisation, without leaking its target', async () => {
    const response = await html('/ui/scans/scan-2', { headers: { cookie: COOKIE } });
    expect(response.status).toBe(404);
    expect(response.text).not.toContain('/srv/code');
  });
});

describe('a value from outside the page stays text', () => {
  it('escapes a target that carries markup', async () => {
    const hostile = historyRow({
      scanId: 'scan-3',
      targetId: '<script>alert(1)</script>',
      scanners: [{ tool: 'bandit', status: 'completed', durationMs: 1, findings: 0 }],
      analysis: ANALYSIS,
    });
    const routes = createUiRoutes({
      orchestrator: {
        scanHistory: vi.fn(async () => ({ rows: [hostile], nextCursor: null })),
        getScanDetails: vi.fn(async () => null),
        getFindings: vi.fn(async () => null),
        getScanTenant: vi.fn(async () => null),
      } as never,
      authenticator: new Authenticator(null, { production: false, envApiKeys: [KEY] }),
      audit: audit as never,
    });
    const isolated = new Hono<ApiEnv>();
    isolated.route('/', routes);
    const response = await isolated.request('/ui', { headers: { cookie: COOKIE } });
    const body = await response.text();
    expect(body).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(body).not.toContain('<script>alert(1)</script>');
  });
});
