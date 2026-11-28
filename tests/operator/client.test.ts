/**
 * The client's job is to make failure loud. Every test here is about what it
 * does with an answer that is not the answer it asked for: a 403, an empty body,
 * a list with no items, a socket that refuses. None of them may be returned as
 * "nothing to do", because "nothing to do" is what a healthy operator reports.
 */

import { describe, expect, it, vi } from 'vitest';
import {
  KubernetesApiError,
  configFromEnvironment,
  createClient,
  describeTransportFailure,
  type ApiResponse,
  type Transport,
} from '../../src/operator/client.js';

const config = { apiUrl: 'https://10.0.0.1:443', token: 'token', verifyTls: false };

const transportReturning = (response: ApiResponse) =>
  vi.fn<Transport>(async () => response) as unknown as Transport & ReturnType<typeof vi.fn>;

describe('createClient', () => {
  it('lists the resource at the namespaced path', async () => {
    const transport = transportReturning({ status: 200, body: JSON.stringify({ items: [] }) });
    const client = createClient(config, transport);
    const scans = await client.listScans('security');
    expect(scans).toEqual([]);
    expect((transport as unknown as ReturnType<typeof vi.fn>).mock.calls[0]).toEqual([
      config,
      'GET',
      '/apis/arniko.dirgha.ai/v1alpha1/namespaces/security/arnikoscans',
    ]);
  });

  it('replaces the status object rather than merging into it', async () => {
    const transport = transportReturning({ status: 200, body: '{}' });
    const client = createClient(config, transport);
    await client.patchStatus('security', 'app-scan', { phase: 'Failed', nextRunAt: null });

    const call = (transport as unknown as ReturnType<typeof vi.fn>).mock.calls[0]!;
    expect(call[1]).toBe('PATCH');
    expect(call[2]).toBe('/apis/arniko.dirgha.ai/v1alpha1/namespaces/security/arnikoscans/app-scan/status');
    expect(call[4]).toBe('application/json-patch+json');
    // A merge patch would keep every key this body omits, so a later run would
    // inherit the earlier run's lastRun and error.
    expect(JSON.parse(call[3] as string)).toEqual([
      { op: 'add', path: '/status', value: { phase: 'Failed', nextRunAt: null } },
    ]);
  });

  it('leaves no key of the previous status behind when the patch is applied', async () => {
    // Applies the body the way RFC 6902 says a server does, so the test fails if
    // the client ever sends a merge patch again.
    const previous = {
      phase: 'Failed',
      lastRun: { findings: { total: 0, bySeverity: { high: 1 } }, analysed: true, partial: true },
      nextRunAt: null,
      conditions: [{ type: 'ScanSucceeded', status: 'False', reason: 'ScanFailed' }],
    };
    const transport = transportReturning({ status: 200, body: '{}' });
    const client = createClient(config, transport);
    const next = {
      phase: 'Succeeded' as const,
      observedGeneration: 1,
      lastRun: {
        scanId: 'scan-1',
        startedAt: '2026-11-24T10:00:00.000Z',
        completedAt: '2026-11-24T10:00:05.000Z',
        durationMs: 5000,
        findings: { total: 0, bySeverity: {} },
        analysed: true,
        scanners: { completed: 1, skipped: 0, failed: 0 },
      },
      nextRunAt: null,
    };
    await client.patchStatus('security', 'app-scan', next);

    const body = JSON.parse((transport as unknown as ReturnType<typeof vi.fn>).mock.calls[0]![3] as string) as Array<{
      op: string;
      path: string;
      value: unknown;
    }>;
    const applied = JSON.parse(JSON.stringify(previous)) as Record<string, unknown>;
    for (const op of body) {
      expect(op).toMatchObject({ op: 'add', path: '/status' });
      applied['status'] = op.value as Record<string, unknown>;
    }

    const status = applied['status'] as Record<string, unknown>;
    expect(status).toEqual(next);
    expect(status['conditions']).toBeUndefined();
    expect((status['lastRun'] as Record<string, unknown>)['partial']).toBeUndefined();
  });

  it('throws on a non-2xx answer instead of returning an empty list', async () => {
    const transport = transportReturning({
      status: 403,
      body: JSON.stringify({ kind: 'Status', message: 'arnikoscans is forbidden' }),
    });
    const client = createClient(config, transport);
    await expect(client.listScans('security')).rejects.toThrow(KubernetesApiError);
    await expect(client.listScans('security')).rejects.toThrow(/answered 403/);
  });

  it('throws when the list has no items array, so an empty answer is not assumed', async () => {
    const transport = transportReturning({ status: 200, body: JSON.stringify({ kind: 'List' }) });
    const client = createClient(config, transport);
    await expect(client.listScans('security')).rejects.toThrow(/no items array/);
  });

  it('throws when a 2xx body is not JSON', async () => {
    const transport = transportReturning({ status: 200, body: '<html>proxy error</html>' });
    const client = createClient(config, transport);
    await expect(client.listScans('security')).rejects.toThrow(/not JSON/);
  });

  it('throws when the status patch is refused', async () => {
    const transport = transportReturning({ status: 409, body: 'conflict' });
    const client = createClient(config, transport);
    await expect(client.patchStatus('security', 'app-scan', { phase: 'Succeeded' })).rejects.toThrow(/answered 409/);
  });

  it('proves the credential against the resource the operator will read', async () => {
    const transport = transportReturning({ status: 200, body: JSON.stringify({ items: [] }) });
    const client = createClient(config, transport);
    await expect(client.whoAmI('security')).resolves.toContain('can list arnikoscans in security: 0 found');
    // Not a cluster-scoped probe: the namespaced Role in the manifests could
    // not list namespaces, so that check would fail on a correct install.
    const call = (transport as unknown as ReturnType<typeof vi.fn>).mock.calls[0]!;
    expect(call[2]).toBe('/apis/arniko.dirgha.ai/v1alpha1/namespaces/security/arnikoscans');
  });

  it('fails the identity check on 401', async () => {
    const transport = transportReturning({ status: 401, body: 'Unauthorized' });
    const client = createClient(config, transport);
    await expect(client.whoAmI('security')).rejects.toThrow(/answered 401/);
  });

  it('fails the identity check when the list has no items, rather than reporting an empty queue', async () => {
    const transport = transportReturning({ status: 200, body: JSON.stringify({ kind: 'List' }) });
    const client = createClient(config, transport);
    await expect(client.whoAmI('security')).rejects.toThrow(/no items array/);
  });
});

describe('configFromEnvironment', () => {
  it('builds the in-cluster address from the service environment', async () => {
    // No token file is mounted on this machine, so the token is supplied by
    // name and the CA is explicitly accepted as insecure.
    const built = configFromEnvironment({
      KUBERNETES_SERVICE_HOST: '10.96.0.1',
      KUBERNETES_SERVICE_PORT: '443',
      ARNIKO_KUBERNETES_TOKEN: 'abc',
      ARNIKO_KUBERNETES_CA: 'insecure',
    });
    expect(built.apiUrl).toBe('https://10.96.0.1:443');
    expect(built.token).toBe('abc');
    expect(built.verifyTls).toBe(false);
  });

  it('refuses when there is no API address', () => {
    expect(() => configFromEnvironment({})).toThrow(/no Kubernetes API address/);
  });

  it('refuses when there is no token rather than asking the API anonymously', () => {
    expect(() =>
      configFromEnvironment({
        KUBERNETES_SERVICE_HOST: '10.96.0.1',
        ARNIKO_KUBERNETES_TOKEN_FILE: '/nonexistent/token',
        ARNIKO_KUBERNETES_CA: 'insecure',
      })
    ).toThrow(/no service account token/);
  });

  it('refuses a missing CA rather than skipping verification silently', () => {
    expect(() =>
      configFromEnvironment({
        KUBERNETES_SERVICE_HOST: '10.96.0.1',
        ARNIKO_KUBERNETES_TOKEN: 'abc',
        ARNIKO_KUBERNETES_CA_FILE: '/nonexistent/ca.crt',
      })
    ).toThrow(/no cluster CA/);
  });
});

describe('describeTransportFailure', () => {
  it('names the address that refused, so the log line is actionable', () => {
    const message = describeTransportFailure(config, 'GET', '/apis/x', new Error('connect ECONNREFUSED 10.0.0.1:443'));
    // The URL parser drops a default port, and the point of the line is the host.
    expect(message).toContain('https://10.0.0.1');
    expect(message).toContain('ECONNREFUSED');
  });
});
