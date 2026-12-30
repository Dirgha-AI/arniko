/**
 * The command line around the operator. A flag that is silently ignored is how
 * an operator watches the wrong namespace, so every refusal here is deliberate.
 */

import { spawn, spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { parseOperatorFlags } from '../../src/operator/cli.js';

describe('parseOperatorFlags', () => {
  it('reads the flags a deployment sets', () => {
    const flags = parseOperatorFlags(['--namespace', 'security', '--interval', '60', '--api-url', 'https://10.0.0.1:443']);
    expect(flags.errors).toEqual([]);
    expect(flags).toMatchObject({ namespace: 'security', intervalSeconds: 60, apiUrl: 'https://10.0.0.1:443', once: false });
  });

  it('accepts -n as the namespace flag', () => {
    expect(parseOperatorFlags(['-n', 'security']).namespace).toBe('security');
  });

  it('requires a namespace, so the operator cannot default to cluster-wide', () => {
    const flags = parseOperatorFlags([]);
    expect(flags.errors).toContain('--namespace is required');
  });

  it('refuses an unknown flag rather than ignoring it', () => {
    const flags = parseOperatorFlags(['--namespace', 'security', '--namespaces', 'all']);
    // The stray value is a second unknown flag, which is what it is.
    expect(flags.errors).toEqual(['unknown flag --namespaces', 'unknown flag all']);
  });

  it('refuses a flag with no value', () => {
    const flags = parseOperatorFlags(['--namespace']);
    expect(flags.errors).toContain('--namespace needs a value');
    expect(flags.namespace).toBeNull();
  });

  it.each(['0', '-5', 'soon', '1.5'])('refuses --interval %s', (value) => {
    const flags = parseOperatorFlags(['--namespace', 'security', '--interval', value]);
    expect(flags.errors).toEqual([`--interval must be a whole number of seconds, got '${value}'`]);
  });

  it('reads --once and --insecure', () => {
    expect(parseOperatorFlags(['--namespace', 'security', '--once', '--insecure'])).toMatchObject({
      once: true,
      insecure: true,
      errors: [],
    });
  });

  it('reads --check as its own mode, so a probe never starts a reconcile pass', () => {
    const flags = parseOperatorFlags(['--namespace', 'security', '--check']);
    expect(flags.errors).toEqual([]);
    expect(flags).toMatchObject({ namespace: 'security', check: true, once: false });
  });

  it('refuses --check together with --once rather than picking one silently', () => {
    const flags = parseOperatorFlags(['--namespace', 'security', '--check', '--once']);
    expect(flags.errors).toContain('--check and --once cannot be combined');
  });
});

describe('arniko operator, as a user runs it', () => {
  // The handler can be perfect and the command still unreachable: the top-level
  // parser refuses an unknown flag before dispatch, and `--namespace` is unknown
  // to it. This drives the built binary, which is what a person types.
  const cli = join(fileURLToPath(new URL('../..', import.meta.url)), 'dist', 'cli.js');
  const run = (args: string[]) =>
    spawnSync(process.execPath, [cli, ...args], {
      encoding: 'utf8',
      env: {
        ...process.env,
        ARNIKO_KUBERNETES_API_URL: '',
        KUBERNETES_SERVICE_HOST: '',
        ARNIKO_KUBERNETES_TOKEN: '',
        ARNIKO_LOG_LEVEL: 'error',
      },
    });

  it('reaches its own parser rather than being refused as an unknown flag', () => {
    const result = run(['operator', '--namespace', 'security', '--once']);
    expect(result.stderr).not.toContain('Unknown option');
    // No cluster here, so the honest answer is the configuration refusal.
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('the Kubernetes configuration is incomplete');
  });

  it('prints its own usage for --help, and exits 0', () => {
    const result = run(['operator', '--help']);
    expect(result.status).toBe(0);
    expect(result.stdout).toContain('usage: arniko operator --namespace <ns>');
  });

  it('refuses a flag it does not know, and exits 2', () => {
    const result = run(['operator', '--namespace', 'security', '--watch-all']);
    expect(result.status).toBe(2);
    expect(result.stderr).toContain('unknown flag --watch-all');
  });

  it('prints --check in its usage, so the probe command is discoverable', () => {
    const result = run(['operator', '--help']);
    expect(result.stdout).toContain('--check');
  });
});

// A throwaway self-signed certificate for 127.0.0.1, generated for this test
// only. It names no service and secures nothing.
const TEST_CERT = `-----BEGIN CERTIFICATE-----
MIIBjjCCATSgAwIBAgIUNccuRHxEq5JH+eXfJ8fTxo3vETEwCgYIKoZIzj0EAwIw
FDESMBAGA1UEAwwJMTI3LjAuMC4xMB4XDTI2MTIzMDAxMDM1OFoXDTM2MTIyNzAx
MDM1OFowFDESMBAGA1UEAwwJMTI3LjAuMC4xMFkwEwYHKoZIzj0CAQYIKoZIzj0D
AQcDQgAE+2OzXmxCjyLMRX9XayMdqzhLpZtvA5S1kjQm688pwIZ+vWCAgzR/PAWA
o7Pqlo+wDFvcEEFXxNHL8uHV2eCv3KNkMGIwHQYDVR0OBBYEFD2mdy+cwFl/rJjD
iX0I0WsrLo4kMB8GA1UdIwQYMBaAFD2mdy+cwFl/rJjDiX0I0WsrLo4kMA8GA1Ud
EwEB/wQFMAMBAf8wDwYDVR0RBAgwBocEfwAAATAKBggqhkjOPQQDAgNIADBFAiBT
WksSvjibNiJvd5lH30R7ywnVqR46KzaTtoBaX4pcnAIhAP68c1+6LH7UwlVVXd93
LITIrC45DEhapasE+e1Hij5q
-----END CERTIFICATE-----
`;

const TEST_KEY = `-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgQNzW2mFW/8QD/M5k
pBwuBDetQzGjqMKL/vLXtBl4D1OhRANCAAT7Y7NebEKPIsxFf1drIx2rOEulm28D
lLWSNCbrzynAhn69YICDNH88BYCjs+qWj7AMW9wQQVfE0cvy4dXZ4K/c
-----END PRIVATE KEY-----
`;

describe('arniko operator --check, against a fake API server', () => {
  const cli = join(fileURLToPath(new URL('../..', import.meta.url)), 'dist', 'cli.js');

  const runAsync = (args: string[]) =>
    new Promise<{ status: number | null; stdout: string; stderr: string }>((resolve) => {
      const child = spawn(process.execPath, [cli, ...args], {
        env: {
          ...process.env,
          ARNIKO_KUBERNETES_API_URL: '',
          KUBERNETES_SERVICE_HOST: '',
          ARNIKO_KUBERNETES_TOKEN: '',
          ARNIKO_LOG_LEVEL: 'error',
        },
      });
      let stdout = '';
      let stderr = '';
      child.stdout.on('data', (chunk: Buffer) => (stdout += chunk.toString('utf8')));
      child.stderr.on('data', (chunk: Buffer) => (stderr += chunk.toString('utf8')));
      child.on('close', (status) => resolve({ status, stdout, stderr }));
    });

  const withApiServer = async (
    status: number,
    body: string,
    assert: (context: { requests: string[]; run: (args: string[]) => Promise<{ status: number | null; stdout: string; stderr: string }> }) => Promise<void>
  ) => {
    const requests: string[] = [];
    const server = createServer({ key: TEST_KEY, cert: TEST_CERT }, (request, response) => {
      requests.push(`${request.method} ${request.url}`);
      response.writeHead(status, { 'content-type': 'application/json' });
      response.end(body);
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const address = server.address();
    const port = typeof address === 'object' && address ? address.port : 0;
    const dir = mkdtempSync(join(tmpdir(), 'arniko-operator-check-'));
    const caFile = join(dir, 'ca.crt');
    writeFileSync(caFile, TEST_CERT);
    const run = (args: string[]) =>
      runAsync([
        ...args,
        '--api-url',
        `https://127.0.0.1:${port}`,
        '--token',
        'probe-token',
        '--ca-file',
        caFile,
      ]);
    try {
      await assert({ requests, run });
    } finally {
      server.close();
      rmSync(dir, { recursive: true, force: true });
    }
  };

  it('exits 0 after the identity call, and runs no reconcile pass', async () => {
    await withApiServer(200, JSON.stringify({ items: [] }), async ({ requests, run }) => {
      const result = await run(['operator', '--namespace', 'security', '--check']);
      expect(result.stderr).toBe('');
      expect(result.status).toBe(0);
      expect(result.stdout).toContain('can list arnikoscans in security: 0 found');
      expect(result.stdout).not.toContain('Watching');
      expect(requests).toEqual(['GET /apis/arniko.dirgha.ai/v1alpha1/namespaces/security/arnikoscans']);
    });
  });

  it('exits 1 when the API refuses the identity call, so the probe is not ready', async () => {
    await withApiServer(403, JSON.stringify({ kind: 'Status', message: 'forbidden' }), async ({ run }) => {
      const result = await run(['operator', '--namespace', 'security', '--check']);
      expect(result.status).toBe(1);
      expect(result.stderr).toContain('the check failed');
      expect(result.stderr).toContain('answered 403');
      expect(result.stdout).not.toContain('Watching');
    });
  });
});
