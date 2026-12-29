import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, describe, expect, it } from 'vitest';
import { parse as parseYaml } from 'yaml';
import { renderTemplate } from '../../src/ci/templates/index.js';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));
const cli = join(repoRoot, 'dist', 'cli.js');
const workdir = mkdtempSync(join(tmpdir(), 'arniko-template-circleci-'));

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
  return { status: result.status, stdout: result.stdout ?? '', stderr: result.stderr ?? '' };
}

describe('the CircleCI template', () => {
  const rendered = renderTemplate('circleci');

  it('names the file and the job', () => {
    expect(rendered.name).toBe('circleci');
    expect(rendered.file).toBe('.circleci/config.yml');
    expect(rendered.content).toContain('version: 2.1');
    expect(rendered.content).toContain('cimg/node:22.20');
    expect(rendered.content).toContain('ARNIKO_BASE_REF');
    expect(rendered.content).toContain('store_artifacts');
    expect(rendered.content).toContain('arniko ci');
  });

  it('is valid YAML with the pinned install and the default policy', () => {
    const parsed = parseYaml(rendered.content) as {
      jobs: { arniko: { steps: unknown[] } };
      workflows: { arniko: { jobs: string[] } };
    };
    expect(parsed.jobs.arniko.steps.length).toBeGreaterThan(3);
    expect(parsed.workflows.arniko.jobs).toContain('arniko');
    expect(rendered.content).toContain('3c56d1e9b06733efcedd32ec8772032c4240e01f20c74c542c68a14dcbfcdd9a');
    expect(rendered.content).toContain('--fail-on exploitable:critical,reachable:critical');
  });

  it('passes the caller policy and tools through', () => {
    const custom = renderTemplate('circleci', { failOn: 'reachable:high', tools: ['opengrep'] });
    expect(custom.content).toContain('--fail-on reachable:high --tools opengrep');
  });

  it('refuses a schedule, because the configuration has no schedule trigger', () => {
    expect(() => renderTemplate('circleci', { schedule: '0 3 * * *' })).toThrow(/no schedule trigger/);
  });

  it('prints the template from the CLI and refuses a near-miss name', () => {
    const ok = run(['ci', '--template', 'circleci']);
    expect(ok.status).toBe(0);
    expect(ok.stdout).toContain('version: 2.1');
    expect(ok.stderr).toContain('.circleci/config.yml');
    const near = run(['ci', '--template', 'circle-ci']);
    expect(near.status).toBe(3);
    expect(near.stderr).toContain('unknown CI template');
  });
});
