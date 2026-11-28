/**
 * The command line around the operator. A flag that is silently ignored is how
 * an operator watches the wrong namespace, so every refusal here is deliberate.
 */

import { spawnSync } from 'node:child_process';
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
});
