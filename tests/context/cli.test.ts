/**
 * `arniko context --target .` prints the topology, each service's exposure and
 * the factor a finding in that service's code would be scored with.
 */

import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { fixtureDirectory } from './helpers.js';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));

function runCli(args: string[]): { stdout: string; stderr: string; status: number | null } {
  const result = spawnSync('pnpm', ['exec', 'tsx', 'src/cli.ts', ...args], {
    cwd: repoRoot,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
  });
  return { stdout: result.stdout ?? '', stderr: result.stderr ?? '', status: result.status };
}

describe('arniko context', () => {
  it('prints the topology with the evidence behind each conclusion', () => {
    const { stdout, status } = runCli(['context', '--target', fixtureDirectory('compose-published')]);
    expect(status).toBe(0);
    expect(stdout).toContain('Services');
    expect(stdout).toContain('internet-facing');
    expect(stdout).toContain('1.00');
    expect(stdout).toContain('docker-compose.yml:5');
  });

  it('writes a JSON document with --format json', () => {
    const { stdout, status } = runCli(['context', '--target', fixtureDirectory('k8s-loadbalancer'), '--format', 'json']);
    expect(status).toBe(0);
    const document = JSON.parse(stdout) as {
      analysed: Array<{ manifest: string; kind: string }>;
      services: Array<{ id: string; exposure: { value: number; label: string; provenance: { measured: boolean } } }>;
    };
    expect(document.analysed.map((file) => file.manifest)).toEqual(['ingress.yaml', 'web.yaml']);
    expect(document.services[0]?.exposure).toMatchObject({
      value: 1,
      label: 'internet-facing',
      provenance: { measured: true },
    });
  });

  it('gives each finding the factor of the service that owns its file', () => {
    const directory = mkdtempSync(join(tmpdir(), 'arniko-context-cli-'));
    const findingsPath = join(directory, 'findings.json');
    writeFileSync(
      findingsPath,
      JSON.stringify({
        status: 'completed',
        findings: [
          { file: 'apps/edge/server.ts', line: 12, title: 'Open redirect', severity: 'medium' },
          { file: 'docs/notes.md', title: 'Secret in documentation', severity: 'high' },
        ],
      })
    );

    const { stdout, status } = runCli([
      'context',
      '--target',
      fixtureDirectory('mapping'),
      '--findings',
      findingsPath,
    ]);
    expect(status).toBe(0);
    expect(stdout).toContain('apps/edge/server.ts:12 → gateway  exposure 0.40 internal-no-auth-boundary');
    expect(stdout).toContain('docs/notes.md → no service claims this file  exposure 0.50 unknown');
  });
  it('resolves a finding whose path is absolute, as scanners report it', () => {
    const directory = mkdtempSync(join(tmpdir(), 'arniko-context-cli-abs-'));
    const findingsPath = join(directory, 'findings.json');
    const target = fixtureDirectory('mapping');
    writeFileSync(
      findingsPath,
      JSON.stringify({ findings: [{ file: join(target, 'apps/edge/server.ts'), line: 5, title: 'SSRF' }] })
    );

    const { stdout } = runCli(['context', '--target', target, '--findings', findingsPath]);
    expect(stdout).toMatch(/apps\/edge\/server\.ts:5 → gateway  exposure 0\.40/);
  });

  it('carries the resolved findings into the JSON document', () => {
    const directory = mkdtempSync(join(tmpdir(), 'arniko-context-cli-json-'));
    const findingsPath = join(directory, 'findings.json');
    writeFileSync(findingsPath, JSON.stringify({ findings: [{ file: 'libs/orders/a.ts', line: 1 }] }));

    const { stdout } = runCli([
      'context',
      '--target',
      fixtureDirectory('mapping'),
      '--findings',
      findingsPath,
      '--format',
      'json',
    ]);
    const document = JSON.parse(stdout) as {
      findings?: Array<{ service: string | null; factor: { value: number; label: string } }>;
    };
    expect(document.findings?.[0]).toMatchObject({ service: 'orders-api', factor: { value: 0.4 } });
  });
});
