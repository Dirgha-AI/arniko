/**
 * The evidence fields reaching the scan detail page from a real scan run (T-240 follow-up).
 *
 * `tests/api/ui-panels.test.ts` proves the panel renders what a record already
 * carries. This file proves the record carries it: a stub adapter returns a
 * `ScanResult` whose metadata names the scanner version, the run's VEX record
 * and its signed/verified state, and the orchestrator has to lift those onto
 * the scanner report and onto each finding's metadata — the two places the
 * panel (and the stored scan record) read. When the adapter records none of
 * it, the report carries none of it and the page says "Not recorded".
 *
 * The scan runs through the real orchestrator with `createScanner`
 * substituted, as in `tests/orchestrator-postscan.test.ts`; only the page
 * fetch is stubbed, as in `ui-panels.test.ts`.
 */

import { describe, expect, it, vi, beforeAll } from 'vitest';
import { Hono } from 'hono';
import { createUiRoutes } from '../../src/api/ui.js';
import { Authenticator } from '../../src/auth/authenticator.js';
import type { ApiEnv } from '../../src/auth/types.js';
import { buildContractDocument } from '../../src/contract/normalise.js';
import { CENSUS_RECORD_VERSION } from '../../src/coverage/census.js';
import { ArnikoOrchestrator, type ArnikoConfig, type ScanResult } from '../../src/orchestrator.js';
import type { Finding } from '../../src/orchestrator.js';
import type { ScannerReport } from '../../src/types/index.js';

const KEY = 'arniko-ui-evidence-test-key-0123456789';
const COOKIE = `arniko_ui_key=${KEY}`;

let authenticator: Authenticator;
let homeOrganisation = '';

beforeAll(async () => {
  authenticator = new Authenticator(null, { production: false, envApiKeys: [KEY] });
  await authenticator.start();
  homeOrganisation = (await authenticator.principalForToken(KEY))!.organisationId;
});

/** A stub adapter returning one fixed result, substituted for the real factory. */
class StubOrchestrator extends ArnikoOrchestrator {
  private readonly result: unknown;

  constructor(config: ArnikoConfig, result: unknown) {
    super(config, null as never);
    this.result = result;
  }

  protected override createScanner(): never {
    return { run: async () => this.result } as never;
  }
}

async function finish(orchestrator: ArnikoOrchestrator, scanId: string): Promise<ScanResult> {
  let details = await orchestrator.getScanDetails(scanId);
  for (let i = 0; i < 100 && details && details.status === 'running'; i++) {
    await new Promise((resolve) => setTimeout(resolve, 20));
    details = await orchestrator.getScanDetails(scanId);
  }
  return details!;
}

/** Runs one stubbed scan to completion and returns the record the orchestrator kept. */
async function runStubbedScan(result: unknown): Promise<ScanResult> {
  const config: ArnikoConfig = { scanners: { opengrep: { enabled: true } } };
  const orchestrator = new StubOrchestrator(config, result);
  const scanId = await orchestrator.startScan('user-1', 'repository', '/repo', ['opengrep']);
  return finish(orchestrator, scanId);
}

const FINDING = {
  id: 'f-1',
  tool: 'opengrep',
  severity: 'high',
  title: 'SQL injection',
  description: 'User input reaches a query.',
  location: { file: 'src/db.ts', line: 42 },
  ruleId: 'python.sql-injection',
  cwe: 'CWE-89',
  metadata: { purl: 'pkg:npm/lodash@4.17.21' },
};

/** The scan detail page rendered from the record a finished scan actually kept. */
async function detailPage(details: ScanResult): Promise<string> {
  const findings = details.findings;
  const scanners = details.scanners;
  const routes = createUiRoutes({
    orchestrator: {
      scanHistory: vi.fn(async () => ({ rows: [], nextCursor: null })),
      getScanDetails: vi.fn(async () => ({
        scanId: details.scanId,
        status: details.status,
        targetId: '/repo',
        targetType: 'repository',
        findings,
        scanners,
        analysis: {
          version: CENSUS_RECORD_VERSION,
          kind: 'measured' as const,
          coverage: {
            seen: 3,
            indexed: 3,
            notAnalysed: [],
            graph: { status: 'ready' as const, reason: null },
          },
        },
        startedAt: new Date('2026-11-23T09:00:00.000Z'),
        completedAt: new Date('2026-11-23T09:02:00.000Z'),
        durationMs: 120_000,
      })),
      getFindings: vi.fn(async () => ({
        scanId: details.scanId,
        status: details.status,
        findings,
        count: findings.length,
        scanners,
        risk: { score: 0, level: 'none', counts: {}, sla: 'P4', bySla: {} },
      })),
      getScanTenant: vi.fn(async () => ({ organisationId: homeOrganisation, projectId: 'p' })),
    } as never,
    authenticator,
    audit: { record: vi.fn(async () => undefined) } as never,
  });
  const app = new Hono<ApiEnv>();
  app.route('/', routes);
  const response = await app.request('/ui/scans/scan-1', { headers: { cookie: COOKIE } });
  expect(response.status).toBe(200);
  return response.text();
}

describe('a scan whose adapter records version, VEX and signed state', () => {
  it('persists them on the scanner report and the finding, and the panel renders them', async () => {
    const details = await runStubbedScan({
      status: 'completed',
      tool: 'opengrep',
      findings: [FINDING],
      metadata: {
        scannerVersion: '9.9.9',
        vex: { digest: 'sha256:runlevelvex', signed: true, verified: true },
      },
    });

    expect(details.status).toBe('completed');
    expect(details.scanners).toHaveLength(1);
    expect(details.scanners[0]).toMatchObject({
      tool: 'opengrep',
      version: '9.9.9',
      vexDigest: 'sha256:runlevelvex',
      signed: true,
      signatureVerified: true,
    });
    expect(details.findings[0]?.metadata?.['vex']).toMatchObject({
      digest: 'sha256:runlevelvex',
      signed: true,
      verified: true,
    });

    const html = await detailPage(details);
    expect(html).toContain('<code>9.9.9</code>');
    expect(html).toContain('<code>sha256:runlevelvex</code>');
    expect(html).toContain('Signed (verified)');
    expect(html).not.toContain('Not recorded for this scanner in this scan record.');
    expect(html).not.toContain('no VEX digest was stored for this finding');
    expect(html).not.toContain('Signed: not recorded');
  });

  it('badges a signed-but-unverified run as recorded, not verified, and never upgrades it', async () => {
    const details = await runStubbedScan({
      status: 'completed',
      tool: 'opengrep',
      findings: [FINDING],
      metadata: {
        toolVersion: '2.0.0',
        vex: { digest: 'sha256:onlysigned', signed: true },
      },
    });

    expect(details.scanners[0]).toMatchObject({
      tool: 'opengrep',
      version: '2.0.0',
      vexDigest: 'sha256:onlysigned',
      signed: true,
    });
    expect(details.scanners[0]).not.toHaveProperty('signatureVerified');

    const html = await detailPage(details);
    expect(html).toContain('<code>2.0.0</code>');
    expect(html).toContain('<code>sha256:onlysigned</code>');
    expect(html).toContain('Signed (recorded)');
    expect(html).not.toContain('Signed (verified)');
  });
});

describe('a scan whose adapter records none of it', () => {
  it('persists no version, VEX digest or signed state, and the panel says not recorded', async () => {
    const details = await runStubbedScan({
      status: 'completed',
      tool: 'opengrep',
      findings: [{ ...FINDING, metadata: undefined }],
    });

    expect(details.status).toBe('completed');
    const report = details.scanners[0] as ScannerReport;
    expect(report.version).toBeUndefined();
    expect(report.vexDigest).toBeUndefined();
    expect(report.signed).toBeUndefined();
    expect(report.signatureVerified).toBeUndefined();

    const html = await detailPage(details);
    expect(html).toContain('Not recorded for this scanner in this scan record.');
    expect(html).toContain('no VEX digest was stored for this finding');
    expect(html).toContain('Signed: not recorded');
    expect(html).not.toContain('Signed (recorded)');
    expect(html).not.toContain('Signed (verified)');
  });
});

describe('the contract document reads the recorded scanner version', () => {
  const finding = {
    tool: 'opengrep',
    severity: 'high',
    title: 'SQL injection',
    description: 'User input reaches a query.',
    message: 'SQL injection: User input reaches a query.',
  } as Finding;

  it('carries the version recorded on the scanner report when no scannerVersions input is given', () => {
    const document = buildContractDocument({
      scanId: 'scan-1',
      status: 'completed',
      findings: [finding],
      scanners: [
        { tool: 'opengrep', status: 'completed', durationMs: 10, findings: 1, version: '9.9.9' },
      ],
    });
    expect(document.scanners[0]).toMatchObject({ id: 'opengrep', version: '9.9.9' });
  });

  it('still prefers an explicit scannerVersions input over the report', () => {
    const document = buildContractDocument({
      scanId: 'scan-1',
      status: 'completed',
      findings: [finding],
      scanners: [
        { tool: 'opengrep', status: 'completed', durationMs: 10, findings: 1, version: '9.9.9' },
      ],
      scannerVersions: { opengrep: '8.8.8' },
    });
    expect(document.scanners[0]).toMatchObject({ id: 'opengrep', version: '8.8.8' });
  });

  it('records no version for a report that carries none', () => {
    const document = buildContractDocument({
      scanId: 'scan-1',
      status: 'completed',
      findings: [finding],
      scanners: [{ tool: 'opengrep', status: 'completed', durationMs: 10, findings: 1 }],
    });
    expect(document.scanners[0]?.version).toBeNull();
  });
});
