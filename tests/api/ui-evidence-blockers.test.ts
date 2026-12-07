/**
 * Regression tests for the T-338 hostile review (BLOCK on `integ/ef-2026-12-07`).
 *
 * Blocker 1: `signed` was inferred true from mere signature TEXT in adapter
 * metadata. Now only an explicit recorded boolean sets `signed`; text alone
 * records `signatureTextPresent`.
 * Blocker 2: the panel rendered "Signed (verified)" from a lone verification
 * boolean. Now that badge needs signed===true AND verified===true, both
 * explicitly recorded; a lone verification boolean renders honestly.
 *
 * Plus the cheap nits from the same review: generic `version` keys, a bare
 * `vex.verified`, run-VEX shadowing metadata signed/verified, the `unknown`
 * scanner fallback, `missingLike` matching "is not available", SARIF rule id
 * order vs `src/contract/sarif.ts`, and requested scanners counted from the
 * request rather than from reports present.
 */

import { describe, expect, it, vi, beforeAll } from 'vitest';
import { Hono } from 'hono';
import { createUiRoutes } from '../../src/api/ui.js';
import { Authenticator } from '../../src/auth/authenticator.js';
import type { ApiEnv } from '../../src/auth/types.js';
import { CENSUS_RECORD_VERSION } from '../../src/coverage/census.js';
import { ArnikoOrchestrator, type ArnikoConfig, type Finding, type ScanResult } from '../../src/orchestrator.js';
import type { ScannerReport } from '../../src/types/index.js';

const KEY = 'arniko-ui-blockers-test-key-0123456789';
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

interface PageInput {
  scanners: ScannerReport[];
  findings?: Finding[];
  requestedScanners?: string[];
}

function finding(overrides: Partial<Finding>): Finding {
  return {
    tool: 'opengrep',
    severity: 'high',
    title: 'A finding',
    description: 'Something the scanner reported.',
    message: 'A finding',
    file: 'src/db.ts',
    line: 42,
    state: 'present',
    ...overrides,
  };
}

/** The scan detail page for one stubbed record. */
async function detailPage(input: PageInput): Promise<string> {
  const findings = input.findings ?? [];
  const routes = createUiRoutes({
    orchestrator: {
      scanHistory: vi.fn(async () => ({ rows: [], nextCursor: null })),
      getScanDetails: vi.fn(async () => ({
        scanId: 'scan-1',
        status: 'completed',
        targetId: '/repo',
        targetType: 'repository',
        findings,
        scanners: input.scanners,
        requestedScanners: input.requestedScanners,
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
        scanId: 'scan-1',
        status: 'completed',
        findings,
        count: findings.length,
        scanners: input.scanners,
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

/** The page rendered from a record a finished stubbed scan actually kept. */
async function pageFromRun(details: ScanResult): Promise<string> {
  return detailPage({
    scanners: details.scanners,
    findings: details.findings,
    requestedScanners: details.requestedScanners,
  });
}

describe('BLOCKER 1: signature text alone never records signed', () => {
  it('text-only signature in run metadata does not set signed on the report or the findings', async () => {
    const details = await runStubbedScan({
      status: 'completed',
      tool: 'opengrep',
      findings: [FINDING],
      metadata: { signature: 'opaque-text-not-a-bool' },
    });

    const report = details.scanners[0] as ScannerReport;
    expect(report.signed).toBeUndefined();
    expect(report.signatureTextPresent).toBe(true);
    const vex = details.findings[0]?.metadata?.['vex'] as Record<string, unknown>;
    expect(vex).not.toHaveProperty('signed');
    expect(vex['signatureTextPresent']).toBe(true);

    const html = await pageFromRun(details);
    expect(html).toContain('Signature recorded');
    expect(html).not.toContain('Signed (recorded)');
    expect(html).not.toContain('Signed (verified)');
  });

  it('text-only signature inside a VEX record does not set signed either', async () => {
    const details = await runStubbedScan({
      status: 'completed',
      tool: 'opengrep',
      findings: [FINDING],
      metadata: { vex: { digest: 'sha256:textonly', signature: 'opaque-text-not-a-bool' } },
    });

    const report = details.scanners[0] as ScannerReport;
    expect(report.signed).toBeUndefined();
    expect(report.signatureTextPresent).toBe(true);
    expect(report.vexDigest).toBe('sha256:textonly');

    const html = await pageFromRun(details);
    expect(html).toContain('Signature recorded');
    expect(html).not.toContain('Signed (recorded)');
    expect(html).not.toContain('Signed (verified)');
  });
});

describe('BLOCKER 2: a lone verification boolean never renders "Signed (verified)"', () => {
  it('report signatureVerified alone renders verification recorded, signature not recorded', async () => {
    const html = await detailPage({
      scanners: [
        { tool: 'opengrep', status: 'completed', durationMs: 10, findings: 1, signatureVerified: true },
      ],
      findings: [finding({})],
    });

    expect(html).toContain('Verification recorded (signature not recorded)');
    expect(html).not.toContain('Signed (verified)');
    expect(html).not.toContain('Signed (recorded)');
  });

  it('finding metadata signatureVerified alone renders verification recorded, not signed', async () => {
    const html = await detailPage({
      scanners: [{ tool: 'opengrep', status: 'completed', durationMs: 10, findings: 1 }],
      findings: [finding({ metadata: { signatureVerified: true } })],
    });

    expect(html).toContain('Verification recorded (signature not recorded)');
    expect(html).not.toContain('Signed (verified)');
    expect(html).not.toContain('Signed (recorded)');
  });

  it('both explicit booleans still render Signed (verified)', async () => {
    const html = await detailPage({
      scanners: [
        {
          tool: 'opengrep',
          status: 'completed',
          durationMs: 10,
          findings: 1,
          signed: true,
          signatureVerified: true,
        },
      ],
      findings: [finding({})],
    });

    expect(html).toContain('Signed (verified)');
  });

  it('a bare vex.verified without an explicit signed field is not signature verification', async () => {
    const html = await detailPage({
      scanners: [{ tool: 'opengrep', status: 'completed', durationMs: 10, findings: 1 }],
      findings: [finding({ metadata: { vex: { verified: true } } })],
    });

    expect(html).not.toContain('Signed (verified)');
    expect(html).not.toContain('Verification recorded');
    expect(html).toContain('Signed: not recorded');
  });

  it('the orchestrator does not lift a bare vex.verified to signatureVerified without signed', async () => {
    const details = await runStubbedScan({
      status: 'completed',
      tool: 'opengrep',
      findings: [FINDING],
      metadata: { vex: { digest: 'sha256:bareverified', verified: true } },
    });

    const report = details.scanners[0] as ScannerReport;
    expect(report.signed).toBeUndefined();
    expect(report.signatureVerified).toBeUndefined();
  });
});

describe('nits from the same review', () => {
  it('a generic version metadata key is not accepted as the scanner version', async () => {
    const details = await runStubbedScan({
      status: 'completed',
      tool: 'opengrep',
      findings: [FINDING],
      metadata: { version: '9.9.9' },
    });

    expect((details.scanners[0] as ScannerReport).version).toBeUndefined();
    const html = await pageFromRun(details);
    expect(html).toContain('Not recorded for this scanner in this scan record.');
  });

  it('an explicit scannerVersion key with a non-version value is not recorded either', async () => {
    const details = await runStubbedScan({
      status: 'completed',
      tool: 'opengrep',
      findings: [FINDING],
      metadata: { scannerVersion: 'not a version!!' },
    });

    expect((details.scanners[0] as ScannerReport).version).toBeUndefined();
  });

  it('run-level metadata signed/verified complete a stamped VEX record instead of being shadowed by it', async () => {
    const details = await runStubbedScan({
      status: 'completed',
      tool: 'opengrep',
      findings: [FINDING],
      metadata: {
        signatureVerified: true,
        vex: { digest: 'sha256:merged', signed: true },
      },
    });

    expect(details.findings[0]?.metadata?.['vex']).toMatchObject({
      digest: 'sha256:merged',
      signed: true,
      verified: true,
    });
    const html = await pageFromRun(details);
    expect(html).toContain('Signed (verified)');
  });

  it('a finding with no recorded scanner renders not recorded, not the literal unknown', async () => {
    const html = await detailPage({
      scanners: [{ tool: 'opengrep', status: 'completed', durationMs: 10, findings: 1 }],
      findings: [finding({ tool: undefined as unknown as string })],
    });

    expect(html).not.toContain('<code>unknown</code>');
  });

  it('"is not available" does not invent a missing-binary verdict', async () => {
    const html = await detailPage({
      scanners: [
        {
          tool: 'trivy',
          status: 'skipped',
          durationMs: 0,
          findings: 0,
          reason: 'trivy is not available in this configuration',
        },
      ],
      findings: [],
    });

    expect(html).toContain('Did not run');
    expect(html).not.toContain('Missing — not installed');
  });

  it('the SARIF rule id follows the contract: CWE first, then the scanner rule', async () => {
    const html = await detailPage({
      scanners: [{ tool: 'opengrep', status: 'completed', durationMs: 10, findings: 1 }],
      findings: [
        finding({
          cwe: 'CWE-79',
          ruleId: 'xss.rule',
          metadata: { sarifRuleId: 'stored.stale-rule' },
        }),
      ],
    });

    expect(html).toContain('<code>CWE-79</code>');
    expect(html).not.toContain('stored.stale-rule');
  });

  it('requested scanners are counted from the request, and a requested-but-absent scanner is named', async () => {
    const html = await detailPage({
      scanners: [{ tool: 'opengrep', status: 'completed', durationMs: 10, findings: 1 }],
      findings: [finding({})],
      requestedScanners: ['opengrep', 'trivy'],
    });

    expect(html).toContain('1 of 2 requested scanner(s) ran to completion');
    expect(html).toContain('No report recorded');
    expect(html).toContain('Was requested for this scan but no scanner report is recorded for it');
  });
});
