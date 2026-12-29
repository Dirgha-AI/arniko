import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { ContractDocument } from '../src/contract/types.js';
import { fakeOpenGrep, scannerPathEnv } from './support/fake-opengrep.js';
import {
  buildScanMetrics,
  deliverScanMetrics,
  metricsEnabled,
  metricsFlagValue,
  resolveMetricsPreference,
} from '../src/cli/metrics.js';

const cli = join(fileURLToPath(new URL('..', import.meta.url)), 'dist', 'cli.js');
const knownToolIds = ['arniko-secrets', 'opengrep'];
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
    expect(metricsFlagValue(null)).toBe('auto');
    expect(metricsFlagValue('on')).toBe('on');
    expect(resolveMetricsPreference(null, {})).toBe('off');
    expect(resolveMetricsPreference(null, { ARNIKO_METRICS: 'auto' })).toBe('auto');
    expect(resolveMetricsPreference(null, { SEMGREP_SEND_METRICS: 'on' })).toBe('on');
    expect(resolveMetricsPreference(null, { SEMGREP_SEND_METRICS: '  ' })).toBe('off');
    expect(resolveMetricsPreference('off', { ARNIKO_METRICS: 'on', SEMGREP_SEND_METRICS: 'auto' })).toBe('off');
  });

  it.each(['sometimes', '1', ''])('refuses malformed CLI metrics setting %j', (setting) => {
    expect(() => metricsFlagValue(setting)).toThrow(/auto, on or off/);
  });

  it.each(['sometimes', '1', '0', 'true', 'false', 'yes', 'never'])('refuses legacy or malformed native setting %s', (setting) => {
    expect(() => resolveMetricsPreference(null, { ARNIKO_METRICS: setting, SEMGREP_SEND_METRICS: 'off' })).toThrow(/auto, on or off/);
  });

  it.each([
    ['1', 'on'], ['true', 'on'], ['yes', 'on'], ['always', 'on'],
    ['0', 'off'], ['false', 'off'], ['no', 'off'], ['never', 'off'],
  ] as const)('maps compatibility value %s to %s', (setting, expected) => {
    expect(resolveMetricsPreference(null, { SEMGREP_SEND_METRICS: setting })).toBe(expected);
  });

  it('requires both chosen registry rules and an explicitly authenticated context for auto', () => {
    expect(metricsEnabled('off', { registryRules: true, authenticated: true })).toBe(false);
    expect(metricsEnabled('on', { registryRules: false, authenticated: false })).toBe(true);
    expect(metricsEnabled('auto', { registryRules: false, authenticated: false })).toBe(false);
    expect(metricsEnabled('auto', { registryRules: true, authenticated: false })).toBe(false);
    expect(metricsEnabled('auto', { registryRules: false, authenticated: true })).toBe(false);
    expect(metricsEnabled('auto', { registryRules: true, authenticated: true })).toBe(true);
  });
});

describe('aggregate metrics payload', () => {
  it('projects an exact aggregate allowlist without private rule identifiers or document fields', () => {
    const document = scanDocument();
    Object.assign(document, { privateError: 'PRIVATE_SOURCE', repository: 'private/repository' });
    const payload = buildScanMetrics({
      document, targetFiles: ['/home/alice/repo/src/app.ts'], selectedTools: ['arniko-secrets'], knownToolIds, warnings: 2,
    });
    expect(payload).toEqual({
      schema: 'arniko.metrics/1',
      counts: { findings: 3, ignored: 1, reported: 2 },
      states: { exploitable: 0, reachable: 0, present: 3, unreachable: 0, not_applicable: 0, unknown: 0 },
      rules: { matched: 2 },
      features: ['arniko-secrets'],
      languages: [{ language: 'ts', targeted: 1, parsed: null }],
      outcomes: { scannerFailures: { timeout: 1 }, scannerSkips: { binary_missing: 1 }, warnings: { scanner_accounting: 2 } },
    });
    for (const privateValue of ['fnd_private', '/home/alice', 'secret-team-rule', 'second-private-rule', 'PRIVATE_SOURCE', 'private/repository']) {
      expect(JSON.stringify(payload)).not.toContain(privateValue);
    }
  });

  it('counts named rules rather than treating an absent rule id as a rule', () => {
    const document = scanDocument();
    document.findings.push(
      { ...document.findings[0]!, id: 'no-rule', rule: null, suppression: null },
      { ...document.findings[0]!, id: 'empty-rule', rule: '', suppression: null },
      { ...document.findings[0]!, id: 'blank-rule', rule: ' \t ', suppression: null },
    );
    document.states.present = 6;
    const payload = buildScanMetrics({ document, targetFiles: [], selectedTools: [], knownToolIds, warnings: 0 });
    expect(payload.rules).toEqual({ matched: 2 });
    expect(payload.counts).toEqual({ findings: 6, ignored: 1, reported: 5 });
  });

  it('emits only registered scanner ids, never arbitrary command-line text', () => {
    const payload = buildScanMetrics({
      document: scanDocument(), targetFiles: [], selectedTools: ['opengrep', '/home/alice/private-scanner'],
      knownToolIds, warnings: 0,
    });
    expect(payload.features).toEqual(['opengrep']);
    expect(JSON.stringify(payload)).not.toContain('/home/alice/private-scanner');
  });

  it('reports per-language counts only when the accounting partitions the target set', () => {
    const analysis = {
      seen: 3, indexed: 2, graph: { status: 'ready', reason: null },
      notAnalysed: [{ reason: 'parse_failure', files: ['src/c.py'], count: 1 }],
    } as ContractDocument['coverage']['analysis'];
    const payload = buildScanMetrics({ document: scanDocument(analysis), targetFiles: ['src/a.ts', 'src/b.ts', 'src/c.py'], selectedTools: [], knownToolIds, warnings: 0 });
    expect(payload.languages).toEqual([
      { language: 'py', targeted: 1, parsed: 0 },
      { language: 'ts', targeted: 2, parsed: 2 },
    ]);
    expect(buildScanMetrics({ document: scanDocument(), targetFiles: ['src/a.ts'], selectedTools: [], knownToolIds, warnings: 0 }).languages)
      .toEqual([{ language: 'ts', targeted: 1, parsed: null }]);
  });
});

describe('metrics transport', () => {
  const payload = buildScanMetrics({ document: scanDocument(), targetFiles: [], selectedTools: [], knownToolIds, warnings: 0 });
  const context = { registryRules: false, authenticated: false };

  it('does not call fetch or project when metrics are off or automatic metrics are local-only', async () => {
    const fetchImpl = vi.fn();
    const projection = vi.fn(() => payload);
    expect((await deliverScanMetrics({ preference: 'off', context, endpoint: 'https://metrics.example.test', payload: projection, fetchImpl })).sent).toBe(false);
    expect((await deliverScanMetrics({ preference: 'auto', context: { registryRules: false, authenticated: false }, endpoint: 'https://metrics.example.test', payload: projection, fetchImpl })).sent).toBe(false);
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(projection).not.toHaveBeenCalled();
  });

  it('posts JSON without redirects and reports HTTP and transport failures without throwing', async () => {
    const fetchImpl = vi.fn<typeof fetch>().mockResolvedValue(new Response(null, { status: 202 }));
    expect(await deliverScanMetrics({ preference: 'on', context, endpoint: 'https://metrics.example.test/v1', payload: () => payload, fetchImpl })).toEqual({ sent: true, status: 202 });
    expect(fetchImpl).toHaveBeenCalledWith('https://metrics.example.test/v1', expect.objectContaining({ method: 'POST', redirect: 'error' }));
    const init = fetchImpl.mock.calls[0]![1] as RequestInit;
    expect(JSON.parse(String(init.body))).toEqual(payload);
    expect(init.headers).toEqual({ 'content-type': 'application/json' });
    fetchImpl.mockClear();
    expect(await deliverScanMetrics({ preference: 'on', context, endpoint: 'https://metrics.example.test/v1', payload: () => payload, fetchImpl, authToken: ' configured-token ' })).toEqual({ sent: true, status: 202 });
    expect(fetchImpl.mock.calls[0]![1]?.headers).toEqual({ 'content-type': 'application/json', authorization: 'Bearer configured-token' });
    expect(JSON.stringify(await deliverScanMetrics({ preference: 'on', context, endpoint: 'https://user:secret@metrics.example.test', authToken: 'configured-token', payload: () => payload }))).not.toContain('configured-token');
    fetchImpl.mockResolvedValue(new Response(null, { status: 503 }));
    expect(await deliverScanMetrics({ preference: 'on', context, endpoint: 'https://metrics.example.test', payload: () => payload, fetchImpl })).toMatchObject({ sent: false, reason: 'http_503' });
    fetchImpl.mockRejectedValue(new Error('do not expose this raw error'));
    expect(await deliverScanMetrics({ preference: 'on', context, endpoint: 'https://metrics.example.test', payload: () => payload, fetchImpl })).toMatchObject({ sent: false, reason: 'request_failed' });
  });

  it('fails closed for missing or invalid endpoints, projection exceptions and a hung request', async () => {
    const fetchImpl = vi.fn<typeof fetch>(async (_input: RequestInfo | URL, init?: RequestInit) => new Promise<Response>((_resolve, reject) => {
      init?.signal?.addEventListener('abort', () => reject(new Error('aborted')));
    }));
    expect(await deliverScanMetrics({ preference: 'on', context, endpoint: undefined, payload: () => payload, fetchImpl })).toMatchObject({ sent: false, reason: 'endpoint_missing' });
    expect(await deliverScanMetrics({ preference: 'on', context, endpoint: 'file:///tmp/private', payload: () => payload, fetchImpl })).toMatchObject({ sent: false, reason: 'endpoint_invalid' });
    expect(await deliverScanMetrics({ preference: 'on', context, endpoint: 'https://metrics.example.test', payload: () => payload, fetchImpl, timeoutMs: 5 })).toMatchObject({ sent: false, reason: 'request_failed' });
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    expect(await deliverScanMetrics({ preference: 'on', context, endpoint: 'https://metrics.example.test', payload: () => { throw new Error('private projection failure'); }, fetchImpl }))
      .toEqual({ sent: false, reason: 'projection_failed' });
  });
});

interface CliResult { status: number | null; stdout: string; stderr: string }
/** Compare the complete result except per-run identity and measured durations. */
function withoutRunMetadata(stdout: string): string {
  const document = JSON.parse(stdout) as { scan: Record<string, unknown>; scanners: Array<Record<string, unknown>> };
  for (const key of ['id', 'startedAt', 'completedAt', 'durationMs']) delete document.scan[key];
  for (const scanner of document.scanners) delete scanner['durationMs'];
  return JSON.stringify(document);
}
function runCli(args: string[], env: NodeJS.ProcessEnv = {}): Promise<CliResult> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cli, ...args], {
      env: {
        ...process.env, ARNIKO_DATABASE_URL: '', DATABASE_URL: '', ARNIKO_LOG_LEVEL: 'error',
        ARNIKO_METRICS: '', SEMGREP_SEND_METRICS: '', ARNIKO_RULES_SOURCES: '', ARNIKO_ACCEPT_RULE_TERMS: '',
        OPENGREP_RULES: '', ARNIKO_REGISTRY_AUTHENTICATED: '', ...env,
      },
    });
    let stdout = ''; let stderr = '';
    child.stdout.on('data', (chunk: Buffer) => { stdout += chunk.toString('utf8'); });
    child.stderr.on('data', (chunk: Buffer) => { stderr += chunk.toString('utf8'); });
    child.on('error', reject);
    child.on('close', (status) => resolve({ status, stdout, stderr }));
  });
}

describe('built CLI metrics', () => {
  it('describes aggregates without promising hashed private rule identifiers', async () => {
    const help = await runCli(['scan', '--help']);
    expect(help.status, help.stderr).toBe(0);
    expect(help.stdout).toMatch(/sends only aggregate counts to the HTTP or HTTPS\s+endpoint configured by ARNIKO_METRICS_URL/);
    expect(help.stdout).not.toContain('hashed rule ids');
  });

  it('fails malformed selectors before a scanner, without blocking validation or confusing shield', async () => {
    const invalid = await runCli(['scan', '--metrics=sometimes', '--target', '.']);
    expect(invalid.status).toBe(3);
    expect(invalid.stderr).toMatch(/auto, on or off/);
    const legacyShield = await runCli(['shield', '--metrics', 'on', 'scan']);
    expect(legacyShield.status, legacyShield.stderr).toBe(2);
    expect(legacyShield.stderr).toContain('shield keeps no metrics');
    const root = mkdtempSync(join(tmpdir(), 'arniko-metrics-validation-'));
    directories.push(root);
    const absent = join(root, 'absent-rule.yml');
    const validated = await runCli(['scan', '--validate', absent], { ARNIKO_METRICS: 'not-a-mode' });
    expect(validated.status, validated.stderr).toBe(1);
    expect(validated.stderr, validated.stderr).toContain(absent);
    const explicit = await runCli(['scan', '--validate', 'other-absent-rule', '--target', absent]);
    expect(explicit.status, explicit.stderr).toBe(1);
    expect(explicit.stderr, explicit.stderr).toContain(absent);
    expect(explicit.stderr).not.toContain('other-absent-rule');
    const shield = await runCli(['shield', '--metrics']);
    expect(shield.status).toBe(2);
    expect(shield.stderr).toContain('shield keeps no metrics');
    expect((await runCli(['shield', '--metrics=on'])).status).toBe(3);
  });

  it('retains scan metrics when a global option precedes the command', async () => {
    const root = mkdtempSync(join(tmpdir(), 'arniko-metrics-global-option-'));
    directories.push(root);
    writeFileSync(join(root, 'app.ts'), 'export const value = 1;\n');
    const result = await runCli([
      '--max-log-list-entries', '5', 'scan', '--metrics=on', '--target', root,
      '--tools', 'arniko-secrets', '--no-graph', '--fail-on', 'none', '--format', 'json',
    ], { ARNIKO_METRICS_URL: 'http://127.0.0.1:1' });
    expect(result.status, result.stderr).toBe(0);
    expect(result.stderr).toContain('Metrics: not delivered (request_failed)');
    expect(JSON.parse(result.stdout).schema).toBe('arniko.findings/2');
  });

  it('scans a positional target even with a test-injected projection failure', async () => {
    const root = mkdtempSync(join(tmpdir(), 'arniko-metrics-target-'));
    directories.push(root);
    writeFileSync(join(root, 'app.ts'), 'export const value = 1;\n');
    const args = ['scan', '--metrics', root, '--tools', 'arniko-secrets', '--no-graph', '--fail-on', 'none', '--format', 'json'];
    const result = await runCli(args, { ARNIKO_METRICS_URL: 'http://127.0.0.1:1' });
    expect(result.status, result.stderr).toBe(0);
    expect(result.stderr).toContain(`Starting scan of ${root}`);
    expect(result.stderr).not.toContain('Metrics:');
    const failed = await runCli(args.map((arg) => arg === '--metrics' ? '--metrics=on' : arg), {
      ARNIKO_METRICS_URL: 'http://127.0.0.1:1', VITEST: 'true', ARNIKO_TEST_METRICS_PROJECTION_FAILURE: '1',
    });
    expect(failed.status, failed.stderr).toBe(0);
    expect(withoutRunMetadata(failed.stdout)).toBe(withoutRunMetadata(result.stdout));
    expect(JSON.parse(failed.stdout).schema).toBe('arniko.findings/2');
    expect(failed.stderr).toContain(`Starting scan of ${root}`);
    expect(failed.stderr).toContain('projection_failed');
  });

  it('honours automatic context and opt-in, preserves exact output under failures, and sends no private ids', async () => {
    const root = mkdtempSync(join(tmpdir(), 'arniko-cli-metrics-'));
    directories.push(root);
    writeFileSync(join(root, 'app.ts'), 'export const value = 1;\n');
    let responseStatus = 202;
    const requests: string[] = [];
    const receivedAuthorization: Array<string | undefined> = [];
    const server = createServer((request, response) => {
      receivedAuthorization.push(request.headers.authorization);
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

    const off = await runCli(args, { ARNIKO_METRICS_URL: endpoint });
    expect(off.status, off.stderr).toBe(0);
    const explicitTarget = await runCli(['scan', '--metrics', './ignored-positional', '--target', root, '--tools', 'arniko-secrets', '--no-graph', '--fail-on', 'none', '--format', 'json'], { ARNIKO_METRICS_URL: endpoint });
    expect(explicitTarget.status, explicitTarget.stderr).toBe(0);
    expect(withoutRunMetadata(explicitTarget.stdout)).toBe(withoutRunMetadata(off.stdout));
    expect(explicitTarget.stderr).toContain(`Starting scan of ${root}`);
    expect(requests).toHaveLength(0);

    const authenticatedWithoutRegistry = await runCli([...args, '--metrics=auto'], {
      ARNIKO_METRICS_URL: endpoint, ARNIKO_REGISTRY_AUTHENTICATED: '1', ARNIKO_RULES_SOURCES: 'semgrep-secrets', ARNIKO_ACCEPT_RULE_TERMS: 'semgrep-secrets',
    });
    expect(authenticatedWithoutRegistry.status, authenticatedWithoutRegistry.stderr).toBe(0);
    expect(JSON.parse(authenticatedWithoutRegistry.stdout).schema).toBe('arniko.findings/2');
    expect(requests).toHaveLength(0);

    const sent = await runCli([...args, '--metrics=on'], { ARNIKO_METRICS_URL: endpoint, ARNIKO_METRICS_TOKEN: 'test-only-token' });
    expect(sent.status, sent.stderr).toBe(0);
    expect(withoutRunMetadata(sent.stdout)).toBe(withoutRunMetadata(off.stdout));
    expect(requests).toHaveLength(1);
    expect(JSON.parse(requests[0]!)).toEqual({
      schema: 'arniko.metrics/1',
      counts: { findings: 0, ignored: 0, reported: 0 },
      states: { exploitable: 0, reachable: 0, present: 0, unreachable: 0, not_applicable: 0, unknown: 0 },
      rules: { matched: 0 },
      features: ['arniko-secrets'],
      languages: [{ language: 'ts', targeted: 1, parsed: null }],
      outcomes: { scannerFailures: {}, scannerSkips: {}, warnings: {} },
    });
    expect(receivedAuthorization).toEqual(['Bearer test-only-token']);
    expect(requests[0]).not.toContain(root);
    expect(sent.stdout + sent.stderr).not.toContain('test-only-token');

    responseStatus = 503;
    const unavailable = await runCli([...args, '--metrics=on'], { ARNIKO_METRICS_URL: endpoint });
    expect(unavailable.status, unavailable.stderr).toBe(0);
    expect(withoutRunMetadata(unavailable.stdout)).toBe(withoutRunMetadata(off.stdout));
    expect(unavailable.stderr).toMatch(/Metrics: .*http_503/);
    expect(requests).toHaveLength(2);

    const connectionFailure = await runCli([...args, '--metrics=on'], { ARNIKO_METRICS_URL: 'http://127.0.0.1:1' });
    expect(connectionFailure.status, connectionFailure.stderr).toBe(0);
    expect(withoutRunMetadata(connectionFailure.stdout)).toBe(withoutRunMetadata(off.stdout));
    expect(connectionFailure.stderr).toContain('request_failed');
    expect(requests).toHaveLength(2);

    const bin = fakeOpenGrep({ version: '2.0.0', results: [], errors: [], paths: { scanned: ['app.ts'] } });
    directories.push(bin);
    const registryArgs = ['scan', '--target', root, '--tools', 'opengrep', '--no-graph', '--fail-on', 'none', '--format', 'json', '--metrics=auto'];
    const registryEnv = {
      ARNIKO_METRICS_URL: endpoint, ARNIKO_RULES_SOURCES: 'semgrep-secrets', ARNIKO_ACCEPT_RULE_TERMS: 'semgrep-secrets',
      ...scannerPathEnv(bin),
    };
    const unauthenticated = await runCli(registryArgs, registryEnv);
    expect(unauthenticated.status, unauthenticated.stderr).toBe(0);
    expect(requests).toHaveLength(2);
    const automatic = await runCli(registryArgs, { ...registryEnv, ARNIKO_REGISTRY_AUTHENTICATED: '1' });
    expect(automatic.status, automatic.stderr).toBe(0);
    expect(requests).toHaveLength(3);
    expect(JSON.parse(requests[2]!).features).toEqual(['opengrep']);

    const unknownTool = '/home/alice/private-scanner';
    const unknown = await runCli(['scan', '--target', root, '--tools', `arniko-secrets,${unknownTool}`, '--no-graph', '--fail-on', 'none', '--format', 'json', '--metrics=on'], { ARNIKO_METRICS_URL: endpoint });
    expect(unknown.status, unknown.stderr).toBe(2);
    expect(requests).toHaveLength(4);
    expect(JSON.parse(requests[3]!).features).toEqual(['arniko-secrets']);
    expect(requests[3]).not.toContain(unknownTool);
  }, 60_000);
});
