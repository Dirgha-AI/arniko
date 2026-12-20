/**
 * The HTTP surface a caller actually hits, driven through the real Hono app:
 * create a scan, read it back, and get refused properly when the request is
 * wrong or unauthenticated.
 *
 * The no-database harness here is the same single-tenant configuration the
 * README's quick start runs, which is the path that answered 500 on a valid
 * POST: the scan-request validator wrote a 400 and returned nothing, and Hono
 * turned the leftover value into a Response with no status.
 */

import { afterAll, describe, expect, it } from 'vitest';
import { createApp } from '../src/app.js';
import { ArnikoOrchestrator } from '../src/orchestrator.js';
import { ArnikoDb } from '../src/db/client.js';
import { AuditService } from '../src/audit/auditService.js';
import { Authenticator } from '../src/auth/authenticator.js';
import { MIN_API_KEY_LENGTH } from '../src/auth/keys.js';
import { FINDING_STATES, type FindingState } from '../src/contract/types.js';

const API_KEY = 'integration-test-key-1234567';
const bearer = { authorization: `Bearer ${API_KEY}`, 'content-type': 'application/json' };

function buildApp() {
  const orchestrator = new ArnikoOrchestrator({ scanners: { opengrep: { enabled: true } }, concurrency: 1 });
  const app = createApp({
    orchestrator,
    db: null,
    arnikoDb: new ArnikoDb(''),
    identity: null,
    authenticator: new Authenticator(null, { production: false, envApiKeys: [API_KEY] }),
    audit: new AuditService(null),
    logger: { debug() {}, info() {}, warn() {}, error() {} } as never,
  });
  return { app, orchestrator };
}

const target = process.cwd();

describe('POST /api/arniko/scans and GET it back', () => {
  const { app, orchestrator } = buildApp();

  afterAll(async () => {
    await orchestrator.close();
  });

  it('creates a scan for the caller and returns it with its id', async () => {
    const response = await app.request('/api/arniko/scans', {
      method: 'POST',
      headers: bearer,
      body: JSON.stringify({ targetType: 'repo', targetId: target, tools: ['opengrep'] }),
    });

    expect(response.status).toBe(200);
    const body = (await response.json()) as { scanId: string; status: string; tools: string[] };
    expect(body.scanId).toMatch(/^[0-9a-f-]{36}$/);
    expect(body.status).toBe('running');
    expect(body.tools).toEqual(['opengrep']);

    // Reading it back is the second half of the contract. This asserts the
    // routing and the shape, not how fast a scanner finishes: a real opengrep on
    // PATH downloads rulesets and can run for minutes, and the orchestrator's
    // own tests already prove a scan reaches a terminal state.
    const read = await app.request(`/api/arniko/scans/${body.scanId}`, { headers: bearer });
    expect(read.status).toBe(200);
    const detail = (await read.json()) as { scanId: string; status: string; scanners: unknown[] };
    expect(detail.scanId).toBe(body.scanId);
    expect(['running', 'completed', 'failed']).toContain(detail.status);
    expect(Array.isArray(detail.scanners)).toBe(true);

    // Reading the findings of the same scan is the second half of the contract.
    const findings = await app.request(`/api/arniko/scans/${body.scanId}/findings`, { headers: bearer });
    expect(findings.status).toBe(200);
  });

  it('answers 400, not 500, when the request body does not match the schema', async () => {
    const response = await app.request('/api/arniko/scans', {
      method: 'POST',
      headers: bearer,
      // `codebase` is the orchestrator's target type, not the API's.
      body: JSON.stringify({ targetType: 'codebase', targetId: target, tools: ['opengrep'] }),
    });

    expect(response.status).toBe(400);
    const body = (await response.json()) as { error: Array<{ path: string[]; message: string }> };
    expect(body.error[0]?.path).toEqual(['targetType']);
  });

  it('refuses an api/llm target before starting a scan', async () => {
    const response = await app.request('/api/arniko/scans', {
      method: 'POST',
      headers: bearer,
      body: JSON.stringify({
        targetType: 'llm',
        targetId: 'http://169.254.169.254/latest/meta-data/',
        tools: ['opengrep'],
      }),
    });

    expect(response.status).toBe(400);
    const body = (await response.json()) as { error: string; message: string };
    expect(body.error).toBe('Bad Request');
    expect(body.message).toMatch(/loopback, private, link-local or metadata|https/);
  });

  it('answers 401 without a credential', async () => {
    const response = await app.request('/api/arniko/scans', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ targetType: 'repo', targetId: target }),
    });

    expect(response.status).toBe(401);
    expect(response.headers.get('www-authenticate')).toContain('Bearer');
  });
});

describe('API keys shorter than the verifier accepts', () => {
  it('refuses to boot, naming the rule, instead of answering 401 forever', async () => {
    const tooShort = 'k'.repeat(MIN_API_KEY_LENGTH - 1);
    const authenticator = new Authenticator(null, { production: false, envApiKeys: [tooShort] });

    await expect(authenticator.start()).rejects.toThrow(
      new RegExp(`shorter than ${MIN_API_KEY_LENGTH} characters`)
    );
  });

  it('accepts a key at the minimum length', async () => {
    const atMinimum = 'k'.repeat(MIN_API_KEY_LENGTH);
    const authenticator = new Authenticator(null, { production: false, envApiKeys: [atMinimum] });

    await expect(authenticator.start()).resolves.toMatchObject({ mode: 'env-allowlist', envKeys: 1 });
  });
});

/**
 * The findings payload carries a verdict, not only a severity.
 *
 * A consumer that reads a finding with no state cannot tell "an entry point
 * reaches this" from "nothing analysed this place", and that difference is the
 * product. The field is additive: the response keeps every field it had.
 */
describe('the findings payload', () => {
  it('carries each finding state', async () => {
    const orchestrator = {
      getScanTenant: async () => ({ organisationId: '6f1a4f5c-0d75-4f2f-9d3a-2c5b7e9a1001', projectId: null }),
      getFindings: async () => ({
        scanId: 'scan-1',
        status: 'completed',
        count: 1,
        findings: [
          {
            tool: 'opengrep',
            severity: 'high',
            title: 'Command injection',
            description: 'exec on request input',
            file: 'src/app.ts',
            line: 7,
            ruleId: 'CWE-78',
            state: 'reachable',
          },
        ],
        scanners: [],
      }),
    };
    const app = createApp({
      orchestrator: orchestrator as never,
      db: null,
      arnikoDb: new ArnikoDb(''),
      identity: null,
      authenticator: new Authenticator(null, { production: false, envApiKeys: [API_KEY] }),
      audit: new AuditService(null),
      logger: { debug() {}, info() {}, warn() {}, error() {} } as never,
    });

    const response = await app.request('/api/arniko/scans/scan-1/findings', { headers: bearer });
    expect(response.status, 'the route refused a tenant-matched read').toBe(200);
    const body = (await response.json()) as { findings: Array<Record<string, unknown>> };
    expect(body.findings[0]).toMatchObject({
      tool: 'opengrep',
      severity: 'high',
      file: 'src/app.ts',
      line: 7,
      state: 'reachable',
    });

    // The field is the contract's, not this route's own word for it. A payload
    // that invented a seventh state, or carried a severity under the name
    // `state`, would read as a verdict to every consumer that trusted it.
    const state = body.findings[0]?.state;
    expect(typeof state).toBe('string');
    expect(FINDING_STATES).toContain(state as FindingState);
  });
});
