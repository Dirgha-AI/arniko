/**
 * The two honesty panels on the scan detail page (T-240, A3 + A4).
 *
 * A3 — the per-finding evidence panel names the scanner, its version, the
 * SARIF rule id, the CycloneDX purl, the VEX digest and the signed indicator.
 * Each value is shown only when the scan record carries it; when it does not,
 * the panel says "Not recorded" rather than deriving a plausible stand-in.
 *
 * A4 — the "what was not checked" panel lists every requested scanner as ran,
 * missing, not run, or failed-to-complete, and closes by saying what the
 * record cannot say about scanners it never requested. Neither panel may
 * imply the whole target was checked.
 *
 * The orchestrator is stubbed, as in `tests/api-ui.test.ts`: these tests are
 * about what the page says given a scan record.
 */

import { describe, expect, it, vi, beforeAll } from 'vitest';
import { Hono } from 'hono';
import { createUiRoutes } from '../../src/api/ui.js';
import { Authenticator } from '../../src/auth/authenticator.js';
import type { ApiEnv } from '../../src/auth/types.js';
import { CENSUS_RECORD_VERSION } from '../../src/coverage/census.js';
import type { Finding } from '../../src/orchestrator.js';
import type { ScannerReport } from '../../src/types/index.js';

const KEY = 'arniko-ui-panels-test-key-0123456789';
const COOKIE = `arniko_ui_key=${KEY}`;

let authenticator: Authenticator;
let homeOrganisation = '';

beforeAll(async () => {
  authenticator = new Authenticator(null, { production: false, envApiKeys: [KEY] });
  await authenticator.start();
  homeOrganisation = (await authenticator.principalForToken(KEY))!.organisationId;
});

/** A measured census record: `seen` files, `indexed` of them read by the analysis. */
function measured(seen: number, indexed: number) {
  return {
    version: CENSUS_RECORD_VERSION,
    kind: 'measured' as const,
    coverage: {
      seen,
      indexed,
      notAnalysed:
        indexed < seen
          ? [{ reason: 'language_not_modelled' as const, files: ['firmware/motor_link.c'], count: seen - indexed }]
          : [],
      graph: { status: 'ready' as const, reason: null },
    },
  };
}

interface DetailInput {
  scanners: ScannerReport[];
  findings?: Finding[];
  analysis?: unknown;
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

/** The scan detail page for one stubbed scan. */
async function detailPage(input: DetailInput): Promise<string> {
  const findings = input.findings ?? [];
  const routes = createUiRoutes({
    orchestrator: {
      scanHistory: vi.fn(async () => ({ rows: [], nextCursor: null })),
      getScanDetails: vi.fn(async () => ({
        scanId: 'scan-1',
        status: 'completed',
        targetId: '/srv/code',
        targetType: 'repository',
        findings,
        scanners: input.scanners,
        analysis: input.analysis ?? null,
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

describe('A3: the per-finding evidence panel', () => {
  it('shows the recorded scanner, version, SARIF rule id, purl, VEX digest and signed state', async () => {
    const html = await detailPage({
      scanners: [
        { tool: 'opengrep', status: 'completed', durationMs: 10, findings: 1, version: '1.2.3' } as unknown as ScannerReport,
      ],
      findings: [
        finding({
          cwe: 'CWE-89',
          ruleId: 'python.sql-injection',
          metadata: {
            purl: 'pkg:npm/lodash@4.17.21',
            vexDigest: 'sha256:deadbeefcafe',
            signed: true,
          },
        }),
      ],
      analysis: measured(12, 11),
    });

    expect(html).toContain('Scanner version');
    expect(html).toContain('<code>1.2.3</code>');
    expect(html).toContain('SARIF rule id');
    // sarifRuleId in src/contract/sarif.ts puts the CWE first.
    expect(html).toContain('<code>CWE-89</code>');
    expect(html).toContain('CycloneDX purl');
    expect(html).toContain('<code>pkg:npm/lodash@4.17.21</code>');
    expect(html).toContain('VEX digest');
    expect(html).toContain('<code>sha256:deadbeefcafe</code>');
    expect(html).toContain('Signed (recorded)');
  });

  it('reads a nested VEX digest and a recorded signature', async () => {
    const html = await detailPage({
      scanners: [{ tool: 'opengrep', status: 'completed', durationMs: 10, findings: 1 }],
      findings: [
        finding({
          metadata: {
            vex: { digest: 'sha256:nestedvexdigest' },
            signature: 'sig-text-recorded-by-the-adapter',
          },
        }),
      ],
      analysis: measured(12, 11),
    });

    expect(html).toContain('<code>sha256:nestedvexdigest</code>');
    expect(html).toContain('Signature recorded');
  });

  it('reads version, VEX digest and signed state recorded on the scanner report itself', async () => {
    const html = await detailPage({
      scanners: [
        {
          tool: 'opengrep',
          status: 'completed',
          durationMs: 10,
          findings: 1,
          version: '7.7.7',
          vexDigest: 'sha256:reportvex',
          signed: true,
          signatureVerified: true,
        },
      ],
      findings: [finding({})],
      analysis: measured(12, 11),
    });

    expect(html).toContain('<code>7.7.7</code>');
    expect(html).toContain('<code>sha256:reportvex</code>');
    expect(html).toContain('Signed (verified)');
    expect(html).not.toContain('Not recorded for this scanner in this scan record.');
    expect(html).not.toContain('no VEX digest was stored for this finding');
    expect(html).not.toContain('Signed: not recorded');
  });

  it('badges a report that records unsigned as not signed, and unverified signed as recorded only', async () => {
    const unsigned = await detailPage({
      scanners: [
        { tool: 'opengrep', status: 'completed', durationMs: 10, findings: 1, signed: false },
      ],
      findings: [finding({})],
      analysis: measured(12, 11),
    });
    expect(unsigned).toContain('Not signed (recorded)');
    expect(unsigned).not.toContain('Signed (verified)');

    const signedOnly = await detailPage({
      scanners: [
        { tool: 'opengrep', status: 'completed', durationMs: 10, findings: 1, signed: true },
      ],
      findings: [finding({})],
      analysis: measured(12, 11),
    });
    expect(signedOnly).toContain('Signed (recorded)');
    expect(signedOnly).not.toContain('Signed (verified)');
  });

  it('says not recorded for every field the record does not carry, instead of inventing one', async () => {
    const html = await detailPage({
      scanners: [{ tool: 'opengrep', status: 'completed', durationMs: 10, findings: 1 }],
      findings: [finding({})],
      analysis: measured(12, 11),
    });

    expect(html).toContain('Not recorded for this scanner in this scan record.');
    expect(html).toContain('no package URL (purl) was stored for this finding');
    expect(html).toContain('no VEX digest was stored for this finding');
    expect(html).toContain('Signed: not recorded');
    expect(html).not.toContain('pkg:npm/');
    expect(html).not.toContain('Signed (recorded)');
  });

  it('escapes recorded evidence values instead of rendering them as markup', async () => {
    const html = await detailPage({
      scanners: [{ tool: 'opengrep', status: 'completed', durationMs: 10, findings: 1 }],
      findings: [
        finding({
          metadata: {
            purl: 'pkg:npm/<script>alert(1)</script>',
            vexDigest: '<img src=x onerror=alert(2)>',
          },
        }),
      ],
      analysis: measured(12, 11),
    });

    expect(html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(html).toContain('&lt;img src=x onerror=alert(2)&gt;');
    expect(html).not.toContain('<script>alert(1)</script>');
    expect(html).not.toContain('<img src=x onerror=alert(2)>');
  });
});

describe('A4: the what-was-not-checked panel', () => {
  it('names the missing, the not-run and the failed scanner, and what each one leaves unchecked', async () => {
    const html = await detailPage({
      scanners: [
        { tool: 'opengrep', status: 'completed', durationMs: 1200, findings: 1 },
        {
          tool: 'trufflehog',
          status: 'skipped',
          durationMs: 0,
          findings: 0,
          reason: 'trufflehog CLI not found (checked `trufflehog --version`); install from https://example.invalid/trufflehog',
        },
        { tool: 'bearer', status: 'skipped', durationMs: 0, findings: 0, reason: 'disabled in configuration' },
        {
          tool: 'trivy',
          status: 'failed',
          durationMs: 300,
          findings: 0,
          failureKind: 'timeout',
          reason: 'the image index took longer than 300s',
        },
      ],
      findings: [finding({ state: 'unknown' })],
      analysis: measured(12, 11),
    });

    expect(html).toContain('What was not checked');
    expect(html).toContain('1 of 4 requested scanner(s) ran to completion; 2 skipped; 1 failed.');
    expect(html).toContain('Ran to completion');
    expect(html).toContain('Missing — not installed');
    expect(html).toContain('Was not checked by this scan: this scanner did not run');
    expect(html).toContain('Did not run');
    expect(html).toContain('disabled in configuration');
    expect(html).toContain('Failed — did not complete');
    expect(html).toContain('Was not checked to completion: timeout');
    expect(html).toContain('the code analysis did not read 1 of 12 source files');
    expect(html).toContain('their reachability was not established');
    expect(html).toContain('What this panel cannot say.');
    expect(html).toContain('cannot say whether it was installed, missing, or never asked for');
    expect(html).toContain('not for the whole target');
    expect(html).not.toContain('fully covered');
  });

  it('still declines to claim the whole target when every requested scanner completed and every file was read', async () => {
    const html = await detailPage({
      scanners: [{ tool: 'opengrep', status: 'completed', durationMs: 10, findings: 0 }],
      findings: [],
      analysis: measured(3, 3),
    });

    expect(html).toContain('1 of 1 requested scanner(s) ran to completion; 0 skipped; 0 failed.');
    expect(html).toContain('read every source file the walk saw (3 of 3)');
    expect(html).toContain('What this panel cannot say.');
    expect(html).not.toContain('fully covered');
  });

  it('says the whole target is unchecked when the record carries no scanner reports', async () => {
    const html = await detailPage({
      scanners: [],
      findings: [],
      analysis: measured(3, 3),
    });

    expect(html).toContain('No scanner reports are recorded for this scan');
    expect(html).toContain('cannot say which scanners were installed, which were missing');
    expect(html).toContain('Treat the whole target as not checked by any scanner named here.');
  });

  it('says the file census is missing when the record does not carry one', async () => {
    const html = await detailPage({
      scanners: [{ tool: 'opengrep', status: 'completed', durationMs: 10, findings: 0 }],
      findings: [],
      analysis: undefined,
    });

    expect(html).toContain('the file census is not recorded');
    expect(html).toContain('cannot say which files the code analysis read or skipped');
  });
});
