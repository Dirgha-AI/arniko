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
const workdir = mkdtempSync(join(tmpdir(), 'arniko-template-schedule-'));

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

describe('the scheduled CI runs template', () => {
  const rendered = renderTemplate('schedule');

  it('names the file and the default daily schedule', () => {
    expect(rendered.name).toBe('schedule');
    expect(rendered.file).toBe('.github/workflows/arniko-schedule.yml');
    expect(rendered.content).toContain("cron: '0 3 * * *'");
    expect(rendered.content).toContain('workflow_dispatch:');
    expect(rendered.content).toContain('--scope head');
    expect(rendered.content).toContain('arniko ci');
  });

  it('names the boundary: scheduling is the provider, not a scanner scheduler', () => {
    expect(rendered.content).toContain('not a scanner-internal');
    expect(rendered.content).toContain('validated in UTC');
  });

  it('is valid YAML with the pinned install and the default policy', () => {
    const parsed = parseYaml(rendered.content) as {
      on: { schedule: Array<{ cron: string }> };
      jobs: { scan: { steps: unknown[] } };
    };
    expect(parsed.on.schedule[0]!.cron).toBe('0 3 * * *');
    expect(parsed.jobs.scan.steps.length).toBeGreaterThan(3);
    expect(rendered.content).toContain('ARNIKO_SHA256: 3c56d1e9b06733efcedd32ec8772032c4240e01f20c74c542c68a14dcbfcdd9a');
    expect(rendered.content).toContain('--fail-on exploitable:critical,reachable:critical');
  });

  it('takes the cron expression and passes the policy and tools through', () => {
    const custom = renderTemplate('schedule', { schedule: '15 4 * * 1', failOn: 'reachable:high', tools: ['opengrep'] });
    expect(custom.content).toContain("cron: '15 4 * * 1'");
    expect(custom.content).toContain('--fail-on reachable:high --tools opengrep');
  });

  it('refuses a cron that never fires and a malformed cron', () => {
    expect(() => renderTemplate('schedule', { schedule: '0 0 30 2 *' })).toThrow(/no run in the next 366 days/);
    expect(() => renderTemplate('schedule', { schedule: '0 3 * *' })).toThrow(/five fields/);
  });

  it('prints the template from the CLI, takes --schedule, and refuses a near-miss name', () => {
    const ok = run(['ci', '--template', 'schedule', '--schedule', '15 4 * * 1']);
    expect(ok.status).toBe(0);
    expect(ok.stdout).toContain("cron: '15 4 * * 1'");
    expect(ok.stderr).toContain('.github/workflows/arniko-schedule.yml');
    const bad = run(['ci', '--template', 'schedule', '--schedule', '0 0 30 2 *']);
    expect(bad.status).toBe(3);
    expect(bad.stderr).toContain('no run in the next 366 days');
    const near = run(['ci', '--template', 'scheduled']);
    expect(near.status).toBe(3);
    expect(near.stderr).toContain('unknown CI template');
  });
});
