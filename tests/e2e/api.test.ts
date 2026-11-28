/**
 * The HTTP surface, against the running container: refused without a credential,
 * a scan id with one, and a real scanner's finding read back by id.
 *
 * The server is the compose `arniko` service, which is the image under test with
 * NODE_ENV=production and a Postgres behind it. ARNIKO_E2E_API_URL and
 * ARNIKO_E2E_API_KEY are set by docker-compose.testbed.yml.
 */
import { describe, expect, it } from 'vitest';

const BASE = process.env['ARNIKO_E2E_API_URL'];
const API_KEY = process.env['ARNIKO_E2E_API_KEY'];
const TARGET = process.env['ARNIKO_E2E_TARGET'] ?? '/app/tests/e2e/fixtures/secrets';

const bearer = { authorization: `Bearer ${API_KEY ?? ''}`, 'content-type': 'application/json' };

interface ScanDetail {
  scanId: string;
  status: string;
  scanners?: Array<{ tool: string; status: string }>;
  findings?: Array<{ file?: string; location?: { file?: string }; title?: string; tool?: string; ruleId?: string }>;
}

describe.skipIf(!BASE || !API_KEY)('the scan API', () => {
  it('refuses an unauthenticated caller with 401 and a Bearer challenge', async () => {
    const coverage = await fetch(`${BASE}/api/arniko/scans/coverage`);
    expect(coverage.status, 'an unauthenticated coverage request was answered').toBe(401);
    expect(coverage.headers.get('www-authenticate') ?? '').toContain('Bearer');

    const scan = await fetch(`${BASE}/api/arniko/scans`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ targetType: 'repo', targetId: TARGET }),
    });
    expect(scan.status, 'an unauthenticated scan request was answered').toBe(401);
  }, 60_000);

  it('accepts an authenticated scan, then returns the real finding by scan id', async () => {
    const created = await fetch(`${BASE}/api/arniko/scans`, {
      method: 'POST',
      headers: bearer,
      body: JSON.stringify({ targetType: 'repo', targetId: TARGET, tools: ['betterleaks'] }),
    });
    const createdText = await created.text();
    expect(created.status, `POST refused: ${created.status} ${createdText}`).toBe(200);
    const body = JSON.parse(createdText) as { scanId?: string };
    expect(body.scanId, 'no scan id in the response').toMatch(/^[0-9a-f-]{36}$/);

    let detail: ScanDetail | null = null;
    for (let attempt = 0; attempt < 120; attempt++) {
      const read = await fetch(`${BASE}/api/arniko/scans/${body.scanId}`, { headers: bearer });
      expect(read.status, 'reading the scan back failed').toBe(200);
      detail = (await read.json()) as ScanDetail;
      if (detail.status === 'completed' || detail.status === 'failed') break;
      await new Promise((resolve) => setTimeout(resolve, 500));
    }

    expect(detail?.status, `the scan never finished: ${JSON.stringify(detail)}`).toBe('completed');
    expect(detail?.scanners?.find((report) => report.tool === 'betterleaks')?.status).toBe('completed');

    const findingsResponse = await fetch(`${BASE}/api/arniko/scans/${body.scanId}/findings`, { headers: bearer });
    expect(findingsResponse.status).toBe(200);
    const findingsBody = (await findingsResponse.json()) as
      | { findings?: ScanDetail['findings'] }
      | ScanDetail['findings']
      | null;
    const findings = Array.isArray(findingsBody) ? findingsBody : findingsBody?.findings ?? [];

    // The scan routes flatten a finding for the caller: the file is `file`,
    // with `location` kept on the richer document endpoints.
    expect(
      findings?.some((finding) => (finding.file ?? finding.location?.file)?.endsWith('config.ts')),
      `the API returned no finding for the planted key: ${JSON.stringify(findings)}`,
    ).toBe(true);
  }, 180_000);
});
