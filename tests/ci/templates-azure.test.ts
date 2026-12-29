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
const workdir = mkdtempSync(join(tmpdir(), 'arniko-template-azure-'));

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

describe('the Azure Pipelines template', () => {
  const rendered = renderTemplate('azure');

  it('names the file and the pull request trigger', () => {
    expect(rendered.name).toBe('azure');
    expect(rendered.file).toBe('azure-pipelines.yml');
    expect(rendered.content).toContain('SYSTEM_PULLREQUEST_TARGETBRANCH');
    expect(rendered.content).not.toContain('$(System.PullRequest.TargetBranch)');
    expect(rendered.content).toContain('--scope head');
    expect(rendered.content).toContain('fetchDepth: 0');
    expect(rendered.content).toContain('PublishBuildArtifacts@1');
    expect(rendered.content).toContain('arniko ci');
  });

  it('is valid YAML with the pinned install and the default policy', () => {
    const parsed = parseYaml(rendered.content) as {
      pr: { branches: { include: string[] } };
      steps: Array<Record<string, unknown>>;
    };
    expect(parsed.pr.branches.include).toContain('main');
    expect(parsed.steps.length).toBeGreaterThan(3);
    expect(rendered.content).toContain('ARNIKO_SHA256: 3c56d1e9b06733efcedd32ec8772032c4240e01f20c74c542c68a14dcbfcdd9a');
    expect(rendered.content).toContain('--fail-on exploitable:critical,reachable:critical');
  });

  it('passes the caller policy and tools through', () => {
    const custom = renderTemplate('azure', { failOn: 'reachable:high', tools: ['opengrep'] });
    expect(custom.content).toContain('--fail-on reachable:high --tools opengrep');
  });

  it('refuses a schedule, because the pipeline has no schedule trigger', () => {
    expect(() => renderTemplate('azure', { schedule: '0 3 * * *' })).toThrow(/no schedule trigger/);
  });

  it('prints the template from the CLI and refuses a near-miss name', () => {
    const ok = run(['ci', '--template', 'azure']);
    expect(ok.status).toBe(0);
    expect(ok.stdout).toContain('azure-pipelines.yml');
    expect(ok.stderr).toContain('azure-pipelines.yml');
    const near = run(['ci', '--template', 'azure-pipelines']);
    expect(near.status).toBe(3);
    expect(near.stderr).toContain('unknown CI template');
  });
});
