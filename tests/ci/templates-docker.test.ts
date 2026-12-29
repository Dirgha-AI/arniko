import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, describe, expect, it } from 'vitest';
import { renderTemplate } from '../../src/ci/templates/index.js';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));
const cli = join(repoRoot, 'dist', 'cli.js');
const workdir = mkdtempSync(join(tmpdir(), 'arniko-template-docker-'));

afterAll(() => {
  rmSync(workdir, { recursive: true, force: true });
});

function run(args: string[]) {
  const result = spawnSync(process.execPath, [cli, ...args], {
    cwd: workdir,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
    env: { ...process.env, ARNIKO_DATABASE_URL: '', DATABASE_URL: '', ARNIKO_LOG_LEVEL: 'error' },
  });
  if (result.error) throw result.error;
  if (result.status === 1) console.error('DIAG_EXIT_1', JSON.stringify(args), JSON.stringify(result.stdout ?? ''), JSON.stringify(result.stderr ?? ''));
  return { status: result.status, stdout: result.stdout ?? '', stderr: result.stderr ?? '' };
}

describe('the direct Docker CI adapter template', () => {
  const rendered = renderTemplate('docker');

  it('names the file and runs the published image through node', () => {
    expect(rendered.name).toBe('docker');
    expect(rendered.file).toBe('arniko-ci-docker.sh');
    expect(rendered.content).toContain('ghcr.io/dirgha-ai/arniko:0.3.1');
    expect(rendered.content).toContain('--entrypoint node');
    expect(rendered.content).toContain('/app/dist/cli.js ci');
    expect(rendered.content).toContain('--fail-on');
  });

  it('names the boundary: no scanner binaries in the image, so no scanners is inconclusive', () => {
    expect(rendered.content).toContain('no scanner binaries');
    expect(rendered.content).toContain('inconclusive (exit 2)');
  });

  it('is a valid shell script', () => {
    const path = join(workdir, 'docker.sh');
    writeFileSync(path, rendered.content);
    const check = spawnSync('sh', ['-n', path], { encoding: 'utf8' });
    expect(check.status, check.stderr).toBe(0);
  });

  it('passes the caller policy and tools through', () => {
    const custom = renderTemplate('docker', { failOn: 'reachable:high', tools: ['opengrep'] });
    expect(custom.content).toContain('ARNIKO_FAIL_ON:-reachable:high');
    expect(custom.content).toContain('--tools opengrep');
  });

  it('refuses a schedule, because the adapter has no schedule trigger', () => {
    expect(() => renderTemplate('docker', { schedule: '0 3 * * *' })).toThrow(/no schedule trigger/);
  });

  it('prints the template from the CLI and refuses a near-miss name', () => {
    const ok = run(['ci', '--template', 'docker']);
    expect(ok.status).toBe(0);
    expect(ok.stdout).toContain('docker run');
    expect(ok.stderr).toContain('arniko-ci-docker.sh');
    const near = run(['ci', '--template', 'direct-docker']);
    expect(near.status).toBe(3);
    expect(near.stderr).toContain('unknown CI template');
  });
});
