import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { ContractDocument } from '../src/contract/types.js';
import {
  buildScanMetrics,
  deliverScanMetrics,
  metricsEnabled,
  resolveMetricsPreference,
} from '../src/cli/metrics.js';

const cli = join(fileURLToPath(new URL('..', import.meta.url)), 'dist', 'cli.js');
const directories: string[] = [];
const servers: Server[] = [];
afterEach(async () => {
  vi.restoreAllMocks();
  while (directories.length) rmSync(directories.pop()!, { recursive: true, force: true });
  while (servers.length) await new Promise<void>((resolve) => servers.pop()!.close(() => resolve()));
});

function scanDocument(analysis: ContractDocument['coverage']['analysis'] = null): ContractDocument {
  return {
    coverage: { analysis },
    scanners: [
      { id: 'native', failureKind: 'timeout', status: 'failed', skipReason: null },
      { id: 'other', failureKind: null, status: 'skipped', skipReason: 'binary_missing' },
    ],
    states: { exploitable: 0, reachable: 0, present: 3, unreachable: 0, not_applicable: 0, unknown: 0 },
    findings: [
      { id: 'fnd_private_one', rule: 'secret-team-rule', state: 'present', suppression: { kind: 'baseline' } },
      { id: 'fnd_private_two', rule: 'secret-team-rule', state: 'present', suppression: null },
      { id: 'fnd_private_three', rule: 'second-private-rule', state: 'present', suppression: null },
    ],
    suppressions: { total: 1 },
  } as unknown as ContractDocument;
}

describe('metrics selection', () => {
  it('defaults off and gives an explicit selector precedence over either environment spelling', () => {
    expect(resolveMetricsPreference(null, {})).toBe('off');
    expect(resolveMetricsPreference(null, { ARNIKO_METRICS: 'auto' })).toBe('auto');
    expect(resolveMetricsPreference(null, { SEMGREP_SEND_METRICS: 'on' })).toBe('on');
    expect(resolveMetricsPreference('off', { ARNIKO_METRICS: 'on', SEMGREP_SEND_METRICS: 'auto' })).toBe('off');
  });

  it.each(['sometimes', '1', ''])('refuses malformed CLI metrics setting %j', (setting) => {
    expect(() => resolveMetricsPreference(setting, {})).toThrow(/auto, on or off/);
  });
  it('refuses malformed environment values instead of disabling errors silently', () => {
    expect(() => resolveMetricsPreference(null, { ARNIKO_METRICS: 'perhaps' })).toThrow(/auto, on or off/);
  });
  it.each([
    ['1', 'on'], ['true', 'on'], ['yes', 'on'], ['always', 'on'],
    ['0', 'off'], ['false', 'off'], ['no', 'off'], ['never', 'off'],
  ] as const)('maps compatibility value %s to %s', (setting, expected) => {
    expect(resolveMetricsPreference(null, { SEMGREP_SEND_METRICS: setting })).toBe(expected);
  });

  it('does not enable automatic metrics for local rules, and does for a connected context', () => {
    expect(metricsEnabled('off', { registryRules: true, authenticated: true })).toBe(false);
    expect(metricsEnabled('on', { registryRules: false, authenticated: false })).toBe(true);
    expect(metricsEnabled('auto', { registryRules: false, authenticated: false })).toBe(false);
    expect(metricsEnabled('auto', { registryRules: true, authenticated: false })).toBe(true);
    expect(metricsEnabled('auto', { registryRules: false, authenticated: true })).toBe(true);
    expect(metricsEnabled('auto', { registryRules: true, authenticated: true })).toBe(true);
  });
});

describe('aggregate metrics payload', () => {
  it('counts findings and suppressions, hashes rule ids, and classifies scanner outcomes', () => {
    const payload = buildScanMetrics({ document: scanDocument(), targetFiles: [], selectedTools: ['arniko-secrets'], engine: 'native', warnings: 2 });
    expect(payload.counts).toEqual({ findings: 3, ignored: 1, reported: 2 });
    expect(payload.states.present).toBe(3);
    expect(payload.rules.hashes).toEqual([
      `sha256:${createHash('sha256').update('secret-team-rule').digest('hex')}`,
      `sha256:${createHash('sha256').update('second-private-rule').digest('hex')}`,
    ].sort());
    expect(payload.rules.matched).toBe(2);
    expect(payload.features).toEqual(['arniko-secrets']);
    expect(payload.engine).toEqual({ requested: 'native', reported: 'arniko' });
    expect(payload.outcomes).toEqual({
      scannerFailures: { timeout: 1 }, scannerSkips: { binary_missing: 1 }, warnings: { scanner_accounting: 2 },
    });
  });

  it('reports per-language counts only when the accounting partitions the target set', () => {
    const analysis = {
      seen: 3, indexed: 2, graph: { status: 'ready', reason: null },
      notAnalysed: [{ reason: 'parse_failure', files: ['src/c.py'], count: 1 }],
    } as ContractDocument['coverage']['analysis'];
    const payload = buildScanMetrics({ document: scanDocument(analysis), targetFiles: ['src/a.ts', 'src/b.ts', 'src/c.py'], selectedTools: [], engine: 'native', warnings: 0 });
    expect(payload.languages).toEqual([
      { language: 'py', targeted: 1, parsed: 0 },
      { language: 'ts', targeted: 2, parsed: 2 },
    ]);
    expect(buildScanMetrics({ document: scanDocument(), targetFiles: ['src/a.ts'], selectedTools: [], engine: 'native', warnings: 0 }).languages)
      .toEqual([{ language: 'ts', targeted: 1, parsed: null }]);
  });

  it('keeps source, paths, finding ids, private rule ids and raw errors out of the payload', () => {
    const serialized = JSON.stringify(buildScanMetrics({ document: scanDocument(), targetFiles: ['/home/alice/repo/src/app.ts'], selectedTools: ['arniko-secrets'], engine: 'native', warnings: 0 }));
    for (const privateValue of ['fnd_private', '/home/alice', 'app.ts', 'secret-team-rule', 'second-private-rule', 'PRIVATE_SOURCE']) {
      expect(serialized).not.toContain(privateValue);
    }
    expect(Object.keys(JSON.parse(serialized))).not.toContain('target');
  });
});

describe('metrics transport', () => {
  const payload = buildScanMetrics({ document: scanDocument(), targetFiles: [], selectedTools: [], engine: 'native', warnings: 0 });
  const context = { registryRules: false, authenticated: false };

  it('does not call fetch when metrics are off or automatic metrics are local-only', async () => {
    const fetchImpl = vi.fn();
    expect((await deliverScanMetrics({ preference: 'off', context, endpoint: 'https://metrics.example.test', payload, fetchImpl })).sent).toBe(false);
    expect((await deliverScanMetrics({ preference: 'auto', context: { registryRules: false, authenticated: false }, endpoint: 'https://metrics.example.test', payload, fetchImpl })).sent).toBe(false);
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it('posts JSON without redirects and reports HTTP and transport failures without throwing', async () => {
    const fetchImpl = vi.fn<typeof fetch>().mockResolvedValue(new Response(null, { status: 202 }));
    expect(await deliverScanMetrics({ preference: 'on', context, endpoint: 'https://metrics.example.test/v1', payload, fetchImpl })).toEqual({ sent: true, status: 202 });
    expect(fetchImpl).toHaveBeenCalledWith('https://metrics.example.test/v1', expect.objectContaining({ method: 'POST', redirect: 'error' }));
    const init = fetchImpl.mock.calls[0]![1] as RequestInit;
    expect(init.headers).toEqual({ 'content-type': 'application/json' });
    expect(init.body).toBe(JSON.stringify(payload));
    fetchImpl.mockResolvedValue(new Response(null, { status: 503 }));
    expect(await deliverScanMetrics({ preference: 'on', context, endpoint: 'https://metrics.example.test', payload, fetchImpl })).toMatchObject({ sent: false, reason: 'http_503' });
    fetchImpl.mockRejectedValue(new Error('do not expose this raw error'));
    expect(await deliverScanMetrics({ preference: 'on', context, endpoint: 'https://metrics.example.test', payload, fetchImpl })).toMatchObject({ sent: false, reason: 'request_failed' });
  });

  it('fails closed for missing or invalid endpoints and aborts a hung request', async () => {
    const fetchImpl = vi.fn<typeof fetch>(async (_input: RequestInfo | URL, init?: RequestInit) => new Promise<Response>((_resolve, reject) => {
      init?.signal?.addEventListener('abort', () => reject(new Error('aborted')));
    }));
    expect(await deliverScanMetrics({ preference: 'on', context, endpoint: undefined, payload, fetchImpl })).toMatchObject({ sent: false, reason: 'endpoint_missing' });
    expect(await deliverScanMetrics({ preference: 'on', context, endpoint: 'file:///tmp/private', payload, fetchImpl })).toMatchObject({ sent: false, reason: 'endpoint_invalid' });
    expect(await deliverScanMetrics({ preference: 'on', context, endpoint: 'https://metrics.example.test', payload, fetchImpl, timeoutMs: 5 })).toMatchObject({ sent: false, reason: 'request_failed' });
    expect(fetchImpl).toHaveBeenCalledTimes(1);
  });
});

interface CliResult { status: number | null; stdout: string; stderr: string }
function runCli(args: string[], env: NodeJS.ProcessEnv = {}): Promise<CliResult> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cli, ...args], {
      env: { ...process.env, ARNIKO_DATABASE_URL: '', DATABASE_URL: '', ARNIKO_LOG_LEVEL: 'error', ARNIKO_METRICS: '', SEMGREP_SEND_METRICS: '', ...env },
    });
    let stdout = ''; let stderr = '';
    child.stdout.on('data', (chunk: Buffer) => { stdout += chunk.toString('utf8'); });
    child.stderr.on('data', (chunk: Buffer) => { stderr += chunk.toString('utf8'); });
    child.on('error', reject);
    child.on('close', (status) => resolve({ status, stdout, stderr }));
  });
}

describe('built CLI metrics', () => {
  it('refuses an invalid selection before a scanner runs', async () => {
    const result = await runCli(['scan', '--metrics=sometimes', '--target', '.']);
    expect(result.status).toBe(3);
    expect(result.stderr).toMatch(/--metrics/);
    expect(result.stderr).toMatch(/auto, on or off/);
  });

  it('sends only on opt-in and leaves JSON and exit codes unchanged when delivery fails', async () => {
    const root = mkdtempSync(join(tmpdir(), 'arniko-cli-metrics-'));
    directories.push(root);
    writeFileSync(join(root, 'app.ts'), 'export const value = 1;\n');
    let responseStatus = 202;
    const requests: string[] = [];
    const server = createServer((request, response) => {
      let body = '';
      request.on('data', (chunk) => { body += chunk; });
      request.on('end', () => { requests.push(body); response.writeHead(responseStatus).end(); });
    });
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const address = server.address();
    if (address === null || typeof address === 'string') throw new Error('test server has no port');
    const endpoint = `http://127.0.0.1:${address.port}/metrics`;
    const args = ['scan', '--target', root, '--tools', 'arniko-secrets', '--no-graph', '--fail-on', 'none', '--format', 'json'];
    const env = { ARNIKO_METRICS_URL: endpoint };

    const automatic = await runCli([...args, '--metrics=auto'], env);
    expect(automatic.status, automatic.stderr).toBe(0);
    expect(JSON.parse(automatic.stdout).schema).toBe('arniko.findings/2');
    expect(requests).toHaveLength(0);

    const sent = await runCli([...args, '--metrics=on'], env);
    expect(sent.status, sent.stderr).toBe(0);
    expect(JSON.parse(sent.stdout).schema).toBe('arniko.findings/2');
    expect(requests).toHaveLength(1);
    expect(JSON.parse(requests[0]!).schema).toBe('arniko.metrics/1');
    expect(requests[0]).not.toContain(root);

    responseStatus = 503;
    const unavailable = await runCli([...args, '--metrics=on'], env);
    expect(unavailable.status, unavailable.stderr).toBe(0);
    expect(JSON.parse(unavailable.stdout).schema).toBe('arniko.findings/2');
    expect(unavailable.stderr).toMatch(/Metrics: .*http_503/);
    expect(requests).toHaveLength(2);

    const disabled = await runCli([...args, '--metrics=off'], env);
    expect(disabled.status, disabled.stderr).toBe(0);
    expect(JSON.parse(disabled.stdout).schema).toBe('arniko.findings/2');
    expect(requests).toHaveLength(2);
  }, 30_000);
});
