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
const workdir = mkdtempSync(join(tmpdir(), 'arniko-template-gitlab-'));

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

describe('the GitLab CI/CD template', () => {
  const rendered = renderTemplate('gitlab');

  it('names the file and the merge request job', () => {
    expect(rendered.name).toBe('gitlab');
    expect(rendered.file).toBe('.gitlab-ci.yml');
    expect(rendered.content).toContain('arniko ci');
    expect(rendered.content).toContain('$CI_MERGE_REQUEST_TARGET_BRANCH_NAME');
    expect(rendered.content).toContain('merge_request_event');
    expect(rendered.content).toContain('reports:');
    expect(rendered.content).toContain('GIT_DEPTH: "0"');
    expect(rendered.content).toContain('git fetch --no-tags origin "$CI_MERGE_REQUEST_TARGET_BRANCH_NAME"');
  });

  it('is valid YAML with the pinned install and the default policy', () => {
    const parsed = parseYaml(rendered.content) as { arniko: { script: string[]; rules: Array<Record<string, string>> } };
    expect(parsed.arniko).toBeDefined();
    expect(rendered.content).toContain('ARNIKO_SHA256: 3c56d1e9b06733efcedd32ec8772032c4240e01f20c74c542c68a14dcbfcdd9a');
    expect(rendered.content).toContain('--fail-on exploitable:critical,reachable:critical');
  });

  it('passes the caller policy and tools through', () => {
    const custom = renderTemplate('gitlab', { failOn: 'reachable:high', tools: ['opengrep'] });
    expect(custom.content).toContain('--fail-on reachable:high');
    expect(custom.content).toContain('--tools opengrep');
  });

  it('adds a scheduled job that runs a full head scan when --schedule is given', () => {
    const scheduled = renderTemplate('gitlab', { schedule: '0 3 * * *' });
    const parsed = parseYaml(scheduled.content) as Record<string, unknown>;
    expect(parsed['arniko-scheduled']).toBeDefined();
    expect(scheduled.content).toContain('$CI_PIPELINE_SOURCE == "schedule"');
    expect(scheduled.content).toContain('--scope head');
    expect(scheduled.content).toContain('--base origin/$CI_DEFAULT_BRANCH');
    expect(scheduled.content).toContain('git fetch --no-tags origin "$CI_DEFAULT_BRANCH"');
    expect(scheduled.content).toContain('cron "0 3 * * *"');
  });

  it('refuses a schedule that never fires', () => {
    expect(() => renderTemplate('gitlab', { schedule: '0 0 30 2 *' })).toThrow(/no run in the next 366 days/);
  });

  it('prints the template from the CLI and refuses a near-miss name', () => {
    const ok = run(['ci', '--template', 'gitlab']);
    expect(ok.status).toBe(0);
    expect(ok.stdout).toContain('stages: [check]');
    expect(ok.stderr).toContain('.gitlab-ci.yml');
    const near = run(['ci', '--template', 'gitlab-ci']);
    expect(near.status).toBe(3);
    expect(near.stderr).toContain('unknown CI template');
  });
});
